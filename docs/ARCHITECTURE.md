# Pure v2 Architecture Specification

Pure v2 is a zero-framework, stdlib-Python and Unix-primitive control plane for running a persistent **Chief of Staff** agent alongside parallel subagents and tmux workers, reachable from both terminal and Discord.

---

## 1. System Topology

```mermaid
flowchart TD
    owner(["Owner (Discord / Terminal)"])

    subgraph discord_layer["Discord Bridge Layer"]
        gw["Discord Gateway (RFC 6455 WebSocket)"]
        bridge["chief-discord.service (pure-stdlib REST v10 + Gateway)"]
        gw <--> bridge
    end

    subgraph bus["Local Event Bus (0600 JSONL + inode/offset cursors)"]
        inbox["inbox.jsonl (inbound human messages)"]
        reports["worker-reports.jsonl (agent turn-ins)"]
        events["chief-events.jsonl (patrol + alerts)"]
    end

    subgraph pid1["PID 1 Isolated Core (OOMScoreAdjust=-900)"]
        core["chief-core.service -> chief-core supervisor"]
        sock["tmux -L chief (isolated server)"]
        guard["chief-guard (auto-resume supervisor)"]
        chief["Chief Agent (fast triage & delegation)"]
        wd["chief-watchdog.timer (60s health probe)"]
        core --> sock --> guard --> chief
        wd -.->|"health check / restart"| core
    end

    subgraph workspace["Workspace & Delegation Layer"]
        portal["assistant:1 portal (chief-portal)"]
        subs["Native Subagents (parallel research, edits, tests)"]
        workers["Persistent tmux Workers (agy / claude / codex)"]
        safe["agy-safe (quota & backup-key wrapper)"]
        portal -.->|"attach"| sock
        chief <--> subs
        chief <--> workers
        chief -.-> safe
    end

    subgraph timers["Maintenance & Resilience Timers (systemd --user)"]
        bak["chief-context-backup.timer (15m SQLite online snapshot)"]
        compact["chief-auto-compact.timer (every 4h Asia/Taipei idle compact)"]
        mw["agy-model-watch.timer (daily model & release radar)"]
        patrol["tmux-fleet-patrol.timer (fleet health patrol)"]
    end

    owner <==>|"text / voice / UI cards"| gw
    bridge -->|"enqueue"| inbox
    inbox -->|"wait-event (0.2s default)"| chief
    reports -->|"wait-event"| chief
    events -->|"wait-event"| chief
    workers -->|"report"| reports
    patrol --> events
    bak -.->|"backup + integrity_check"| chief
    compact -.->|"backup -> agy compact -> /compact"| sock
    mw -.->|"baseline diff"| chief
```

---

## 2. Unified Control Plane (`pure` CLI)

[`coo/bin/pure`](../coo/bin/pure) aggregates live health, backups, model metadata, and verification into a single stdlib CLI.

| Command | Purpose | Safety / Contract |
|---|---|---|
| `pure status [--json] [--quota]` | Parallel single-screen cockpit (Chief, Discord, Backup, Models/API, Host). | Read-only; masks conversation IDs; optional `--quota` live query. |
| `pure doctor [--fix]` | Runs `tmux-hub --doctor`, `sync-agent-rules.sh --check`, `chief-discord health`, and `patrol-check`. | Non-zero exit on any critical gate failure. |
| `pure test [--fast] [--ci]` | Unified suite: `py_compile`, `bash -n`, all component `--selftest`s, and `hygiene-check.sh`. | Hermetic `HOME` in `--ci`; runs directly in GitHub Actions. |
| `pure chief attach [--direct]` | Attaches via workspace portal (`assistant:1`) or directly to `tmux -L chief`. | Never kills or replaces the isolated server on detach. |
| `pure chief status` | JSON snapshot of Chief supervisor state and latest backup metadata. | Read-only. |
| `pure chief logs [--tail N]` | Inspects `journalctl -u chief-core.service`. | Read-only. |
| `pure chief backup [--no-remote] [--remote DEST] [--dest DIR]` | Runs online SQLite snapshot + brain/assistant copy + optional remote mirror. | Writes `0600` artifacts + `integrity_check`. |
| `pure chief restore <id\|latest> [--dry-run] [--dest DIR] [--target-root DIR]` | Verifies SQLite integrity and restores snapshot to target root. | `--dry-run` validates without mutating disk. |
| `pure chief compact [--dry-run] [--idle-mins N]` | Triggers `chief-auto-compact` idle compaction gates on demand. | Aborts before `/compact` if pane is busy, recent activity exists, or backup fails. |
| `pure chief restart --yes` | Restarts `chief-core.service`. | **Refused without `--yes`** to prevent accidental live interruption. |
| `pure models status\|check\|list` | Inspects cached baseline or checks official model/release updates. | Zero-noise: reports only on genuine diff. |
| `pure logs [--tail N] [--rotate] [--clear-stale]` | Inspects, rotates, or clears `~/.local/state/tmux-ai/errors.log`. | Keeps error bus bounded. |

---

## 3. State & Security Contract

All runtime state, credentials, and machine-specific configuration live **outside git** under strict POSIX permissions:

| Path | Mode | Contents |
|---|---|---|
| `~/.local/state/assistant/` | `0700` | Pinned Chief conversation ID and persistent memory state. |
| `~/.local/state/tmux-ai/` | `0700` | Event bus state, cursors (`0600`), and `errors.log` (`0600`). |
| `~/.local/state/pure/` | `0700` | `auto-compact-status.json` (`0600`) and control-plane state. |
| `~/.local/share/chief-discord/` | `0700` | Discord `inbox.jsonl` and live card registry (`fcntl.flock`-guarded). |
| `~/.config/pure/fleet-hosts.tsv` | `0600` | Private host inventory for `fleet --remote` (never committed). |
| `~/.config/pure/gemini-api.env` | `0600` | Optional fallback API key (never logged or echoed). |
| `~/.config/debian/.backups/` | `0700` | Timestamped backups created before dotfile overwrites. |

**Public Repository Hygiene Gate** ([`.github/scripts/hygiene-check.sh`](../.github/scripts/hygiene-check.sh)):
- Fails CI if any tracked text file contains RFC 1918 private IPv4 addresses (`10/8`, `172.16/12`, `192.168/16`), GitHub/Slack/AWS/Google/Discord token patterns, or private key blocks.
- Local overlays (`*.local.md`) are git-excluded and never synced into the public tree.

---

## 4. Failure-Recovery Matrix

| Failure Scenario | Detection | Automated Recovery | Verification / Guard |
|---|---|---|---|
| `kill -9` on Chief `agy` or `chief-guard` | `chief-core` polling loop detects dead `pane_pid` or missing session (`exit 1`). | PID 1 systemd restarts `chief-core.service` (`Restart=always`, `StartLimitIntervalSec=0`); auto-arm hook re-arms `wait-event --interval 0.2`. | `chief-core` isolated socket test + `chief-watchdog.timer` (60s). |
| Host OOM pressure | Linux OOM killer scores candidates. | `chief-core.service` runs with `OOMScoreAdjust=-900`, protecting Chief while non-critical workers absorb pressure. | `pure status` asserts `oom=-900`. |
| Workspace `tmux kill-server` | Default tmux socket disappears. | **Zero impact on Chief**: Chief runs on isolated `tmux -L chief`; `chief-portal` re-attaches when workspace returns. | Architectural isolation (`-L chief` vs default socket). |
| API quota exhaustion / rate limit | `agy-safe` detects quota/429 failure. | Controlled fallback to optional backup API key (`0600` env file) and cross-pool subagent tiering. | `agy-safe --selftest` + `pure status` key readiness indicator. |
| Discord Gateway disconnect / zombie socket | `HeartbeatTracker` flags 2 missed heartbeat ACKs. | Closes stale socket, reconnects with backoff, and replays/resumes cleanly without dropping `inbox.jsonl` cursors. | `chief-discord.py --selftest` (28+ offline checks). |
| Conversation DB corruption | SQLite `PRAGMA integrity_check` fails during backup or restore dry-run. | `chief-context-backup` refuses corrupt snapshots; `pure chief restore <id\|latest>` restores last verified online snapshot. | `chief-context-backup --selftest` + `pure --selftest` corrupt-DB negative test. |
| Mid-conversation auto-compaction risk | `chief-auto-compact` gates: ready prompt, inbox age >= `--idle-mins`, zero non-idle child procs under `agy`. | Skips compaction cleanly if busy/recent; aborts with non-zero rc and sends zero `/compact` if backup fails. | `chief-auto-compact --selftest` (positive + 4 negative cases). |
