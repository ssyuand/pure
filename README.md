# pure

**English** | [繁體中文](README.zh-TW.md)

[![CI](https://img.shields.io/github/actions/workflow/status/ssyuand/pure/ci.yml?branch=main&style=flat-square&label=CI&labelColor=1e1e2e&color=94e2d5)](https://github.com/ssyuand/pure/actions/workflows/ci.yml) ![Runtime deps: zero (stdlib)](https://img.shields.io/badge/Runtime%20Deps-zero%20%C2%B7%20stdlib-89dceb?style=flat-square&labelColor=1e1e2e) ![Cross-CLI SSOT: 4/4 harnesses](https://img.shields.io/badge/Cross--CLI%20SSOT-4%2F4%20harnesses-89b4fa?style=flat-square&labelColor=1e1e2e) ![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-cba6f7?style=flat-square&labelColor=1e1e2e) ![Platform: Linux · macOS · tmux](https://img.shields.io/badge/Platform-Linux%20%C2%B7%20macOS%20%C2%B7%20tmux-b4befe?style=flat-square&labelColor=1e1e2e) [![License: MIT](https://img.shields.io/badge/License-MIT-b4befe?style=flat-square&labelColor=1e1e2e)](LICENSE)

**Don't rely on AI memory or markdown rules — enforce operational invariants in deterministic Rust/Python guards, pre-tool hooks, timers, and fail-closed tests.**

`pure` is a suckless AI agent harness for multi-agent engineering: one cross-CLI rules SSOT (`AGENTS.md`), zero-dependency Rust (`pure-fsm` + `pure-discord` + `pure-cli`) and Python stdlib control-plane primitives, and a tmux-native runtime that keeps Antigravity, Claude Code, and Codex observable, steerable, and mechanically bounded. Code enforces everything that is mechanically decidable; humans keep judgment calls (spending money, external identity posting, architectural trade-offs).

No agent framework, no message broker, no database server: zero-crate Rust, Python stdlib, Bash, and Unix primitives (`tmux`, JSONL, `fcntl.flock`, systemd timers).

> 繁體中文摘要在文末 → [中文摘要](#中文摘要)

---

## Enforcement Core (What Runs in Code)

Markdown tells an agent what you *hope* it remembers. `pure` moves every mechanically decidable rule into deterministic guards with positive, negative, and mutation tests — and tracks what remains human-only in [`ENFORCEMENT.md`](coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md):

| Primitive | Enforces | Gate / Proof |
|---|---|---|
| [**`pure hygiene`**](coo/rust/pure-cli/src/hygiene.rs) | Blocks 17 secret, webhook, API-key (incl. Resend), private/CGNAT IP, debug-tag, PUA-glyph, and symlink patterns | Blocking `pre-push` + CI (`HYGIENE_OK files=N patterns=17`) |
| [**`pure-reply-lint`**](coo/rust/pure-reply-lint/) | Catches Simplified Chinese leaks, backticked URLs, pipe tables, sycophancy, and absolute claims with actionable ` \| fix=` hints | `reply-lint --selftest` + `ops-eval.py` |
| [**`pure-discord` strict-lint**](coo/rust/pure-discord/) | Always-on fail-closed embedded `pure-reply-lint` gate before send (ignores env overrides) | Rust unit tests (blocks violations, Unicode/fullwidth evasions, and malformed banned-terms config) |
| [**`agy-pre-tool-guard`**](coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py) | `PreToolUse` hook (`agy` + Claude Code + Codex): blocks secret literals on write/edit/`apply_patch`, lints `pure-discord send` (positional, heredoc, pipe, `<<<`, `< file`), enforces `protected-paths.json` (incl. `read_file`/`Read`, `cd`/`cwd` tracking, wrapper stripping, `nft -f/-i`, mutating `find`, quote-splits), and skips `blocked_bash_regexes` only on passive read-only/messaging verbs | `pre-tool-guard.py --selftest` + `ops-eval.py` (`agy-pre-tool-guard`, `pre-tool-guard-hardening`) |
| [**`ops-eval.py`**](coo/scripts/ops-eval.py) | 32 built-in regression checks in **~2–3 s**, plus optional out-of-git `~/.config/pure/eval-targets.json` (`required: true` by default; `json_equals`, `file_regex`, `file_not_regex`, `command_regex`, `symptom_map_valid`, `systemd_enabled`, `file_mode_max`) | Blocking `pre-push` + CI (`--ci`) |
| [**`check-test-ratchet.py`**](coo/scripts/check-test-ratchet.py) | Test-first commit ratchet: requires tests before impl (or inline Rust `#[cfg(test)]`) and blocks assertion removal | Blocking `pre-push` (no `--warn`) |
| [**`SYMPTOM-MAP.md`**](coo/gemini/plugins/syuan-core/docs/SYMPTOM-MAP.md) | Generic symptom -> root cause -> 1-line check -> fix -> guard template (host-specific maps stay out of public git) | `ops-eval.py` (`symptom-map-template-clean`) |
| [**`ENFORCEMENT.md`**](coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md) | Honest status matrix distinguishing `HARD-CHECKED`, `HELPER-READY`, and `POLICY-ONLY` rules plus the code-vs-human boundary | Audited on every guard change |

Host-specific bindings (protected paths/units/tables, `systemd_enabled` drift targets, private symptom maps) live strictly out-of-git in `~/.config/pure/` (`0600`) so the public repository stays generic and zero-leak. Start with [**docs/GUARD-SETUP.md**](docs/GUARD-SETUP.md) (templates in [`examples/`](examples/pure/)) and [**docs/DECISIONS.md**](docs/DECISIONS.md) (architectural trade-offs & rationale).

---

## Pure v1.0.0 Highlights

- **Unified zero-dependency Rust workspace**: single `Cargo.lock` and `target/` with shared `pure-common` — no external crates at runtime or build time.
- **`pure-discord` low-latency bridge**: persistent keep-alive HTTPS (`3.4x–3.8x` faster than cold `curl`), 7s self-healing typing refresh, semantic intake reactions, rolling 5-emoji recency buffer with persistent per-mood anti-repeat, smart 12s real-state silence-guard (60s cooldown), dynamic `X-RateLimit-Bucket` / `Reset-After` tracking, and Cloudflare HTML `429`/`1015` protection.
- **Fast default listener tuning**: `pure-watch wait-event --interval 0.05 --coalesce 0.35 --coalesce-max 1.0` paired with a concise, conversational `#chief` rhythm.
- **Native Rust control plane**: `pure-hub` (`--status` `18ms -> 7ms`), `pure hygiene`, `pure setup`, `pure-engine`, `pure-portal`, `pure-guards`, `pure-patrol`, `pure-agy-safe`, `pure-reflect`, `pure-watch`, `pure-watchdog`, and `pure-supervisor`.
- **Verified gates**: pure Rust CI (`.github/workflows/ci.yml`), `pure test --fast --ci` **22/22 PASS** (0 skip, 0 fail), and `pure doctor` **4/4 PASS**.

---

## Verified Numbers

Syntax checks, the full unified `pure test --ci` self-test suite, and a public-hygiene scan (no private IPs or credential-shaped strings) run on every push and pull request via [GitHub Actions](.github/workflows/ci.yml).

| Metric | Value | Reproduce |
|---|---|---|
| Unified control-plane test suite (positive + negative, hermetic CI) | **9 / 9 gates PASS** | `python3 coo/bin/pure test --ci` |
| Discord bridge self-test suite (offline, positive + negative cases, incl. #39 `reconciler_control_loop_drift_healing` & #40 `macos_launchd_label_mapping_and_log_tail_fallback`) | **40 / 40 PASS** | `python3 coo/debian/chief-discord.py --selftest` |
| Rust FSM v2 core (`pure-fsm`, edition 2024, zero external deps) | **20 / 20 unit + 1 / 1 `compile_fail` doctest PASS · 797 KB release binary** | `cargo test --manifest-path coo/rust/pure-fsm/Cargo.toml` |
| Rust Discord daemon (`pure-discord`, edition 2024, zero external crates) | **73 / 73 PASS (67 lib + 6 bin) · 0 clippy warnings · embedded `pure-reply-lint`** | `cargo test --manifest-path coo/rust/Cargo.toml -p pure-discord` |
| Cross-harness rule SSOT (Antigravity · Claude Code ×2 · Codex) | **4 / 4 linked, 0 drift** | `coo/debian/sync-agent-rules.sh --check` |
| Real-time progress watcher | **1.5 s poll / 2.0 s min PATCH interval**, zero LLM calls | `PROGRESS_WATCH_POLL_S`, `PROGRESS_WATCH_MIN_PATCH_S` |
| Event bus wakeup polling | **0.05 s default** (`wait-event --interval 0.05 --coalesce 0.35 --coalesce-max 1.0`) | `pure-watch` |
| Gateway liveness | zombie socket declared after **2 missed heartbeat ACKs** | `HeartbeatTracker` |
| Concurrency safety | cross-process registry locking via **`fcntl.flock`** | `chief-discord.py` registry lock |
| Third-party runtime dependencies | **0** (stdlib only, hand-rolled RFC 6455 WebSocket) | `grep -hE '^(import\|from) ' coo/debian/*.py` |

---

## Pure v2 Control Plane (`pure` CLI)

Pure v2 consolidates health monitoring, online context backups, idle compaction, model tracking, and full verification behind one zero-dependency CLI (`coo/bin/pure`). See [**docs/ARCHITECTURE.md**](docs/ARCHITECTURE.md) for the full topology diagram, state/security contract, and failure-recovery matrix.

| Command | Description |
|---|---|
| `pure status [--json] [--quota]` | Single-screen cockpit covering Chief PID/OOM, Discord Gateway, backup age/integrity, model baseline, and host health. |
| `pure doctor [--fix]` | Alignment gates: `tmux-hub --doctor`, `sync-agent-rules.sh --check`, `chief-discord health`, and `patrol-check`. |
| `pure test [--fast] [--ci]` | Runs `py_compile`, `bash -n`, `agy-safe`, `agy-model-watch`, `chief-context-backup`, `chief-auto-compact`, `chief-discord.py`, `pure --selftest`, and `hygiene-check.sh`. |
| `pure chief <attach\|status\|logs\|backup\|restore\|compact\|restart>` | Manages the isolated PID 1 `chief-core.service` (`tmux -L chief`), online SQLite snapshots, safe off-peak `/compact`, and `--yes`-guarded restarts. |
| `pure models <status\|check\|list>` | Tracks Antigravity model inventory and official release diffs with zero-noise reporting. |
| `pure logs [--tail N] [--rotate] [--clear-stale]` | Bounds and inspects `~/.local/state/tmux-ai/errors.log`. |
| [`pure-learn`](coo/rust/pure-learn/) | Zero-dependency Rust markdown doc digest & SHA-256 drift tracker that builds a redacted local overlay (`LEARNED-INDEX.local.md`, `0600` atomic write). |
| [`pure-watchdog`](coo/rust/pure-watchdog/) | Zero-token Rust 3-layer FSM watchdog (`HEALTHY`/`SUSPECT`/`HEALING`/`ALERTING`/`RECOVERED`) with L1 systemd, L2 effect probes, L3 debounced self-heal/alert cooldown, and atomic `0600` state/event logs. |

### Code-Level Enforcement Guardrails

Runtime rules are enforced directly in code rather than prose alone:

- **Single SSH `ControlMaster` reuse** ([`pure-guards`](coo/rust/pure-guards/)): multi-call Rust replacement for the retired `ssh-guard.sh`/`scp-guard.sh` scripts — intercepts SSH/SCP invocations, dynamically normalizes target host aliases from `~/.ssh/config`, and rejects `ControlMaster=no` / `ControlPath=none` overrides with exit code `2`.
- **Send-time secret leak gate** ([`chief-discord.py`](coo/debian/chief-discord.py)): `detect_send_secret_leaks()` runs fail-closed before any outbound Discord network or history call, blocking credential-shaped payloads before they leave the host.
- **CI wiring** ([`coo/bin/pure`](coo/bin/pure)): `pure test --fast --ci` exercises the fast self-test and hygiene gates in CI to prevent drift or accidental secret exposure.

---

## Architecture

```mermaid
flowchart TD
    owner(["Owner on Discord (mobile / desktop)"])

    subgraph bridge["chief-discord.py — pure-stdlib Discord bridge"]
        direction LR
        gw["Gateway WebSocket (RFC 6455, heartbeat, zombie detection)"]
        watch["Sticky progress cards (1.5 s poll / 2.0 s PATCH, 429-aware)"]
        ui["Buttons, selects, modals, zero-LLM commands"]
        gw ~~~ watch ~~~ ui
    end

    subgraph bus["pure-engine — zero-daemon Rust event bus"]
        direction LR
        inbox["JSONL inbox + (inode, offset) cursors"]
        state["Agent state detection + toasts"]
        patrol["Fleet patrol (systemd timers)"]
        inbox ~~~ state ~~~ patrol
    end

    subgraph runtime["Tiered hybrid multi-agent runtime"]
        direction LR
        chief["Chief agent (auto-resume via chief-guard)"]
        subs["Native subagents (fast, parallel)"]
        workers["Persistent tmux workers (agy / claude / codex)"]
        chief ~~~ subs ~~~ workers
    end

    subgraph rules["Rules SSOT — sync-agent-rules.sh --check"]
        direction LR
        master["AGENTS.md (this repo)"]
        harness["Antigravity · Claude Code · Codex"]
        master -->|"symlink"| harness
    end

    owner <==>|"text, voice, reactions, live cards"| bridge
    bridge <==>|"inbox enqueue / chief events"| bus
    bus <==>|"dispatch / report / verify"| runtime
    rules ==>|"one rulebook for every harness"| runtime
```

| Component | Role |
|---|---|
| [`chief-discord.py`](coo/debian/chief-discord.py) | Discord Gateway + REST v10 client written on `ssl`/`socket`/`urllib`. Two-way text, images, documents and voice messages (Gemini / Edge TTS), native buttons, string selects and dynamic modals, in-place live progress cards, zero-LLM diagnostics, token / API-key redaction in logs, errors and debug embeds. |
| [`pure-engine`](coo/rust/pure-engine/) | Zero-daemon Rust agent engine: detects `waiting / working / done / idle` per pane, cursor-based JSONL event bus between Chief, workers and Discord, `dispatch` / `verify` / `report` / `fleet` / `usage` subcommands (patrol/watch split into `pure-patrol` and `pure-watch`). |
| [`pure-tmux-mcp`](coo/rust/pure-tmux-mcp/) | Zero-dependency Rust MCP stdio server exposing tmux control (capture, send, dispatch, verify, fleet) to agent harnesses, with protected-pane guards. |
| [`tmux-hub`](coo/debian/tmux-hub) | Live `fzf --listen` project / window navigator and `--doctor --check` health audit (sync drift, rules SSOT, plugins, backups). |
| [`chief-guard`](coo/debian/chief-guard) | Single-instance supervisor that auto-resumes the Chief conversation after unexpected exits. |
| [`sync-agent-rules.sh`](coo/debian/sync-agent-rules.sh) | Symlinks one canonical `AGENTS.md` into every harness and proves zero drift with `--check`. |
| [`AGENTS.md`](coo/gemini/plugins/syuan-core/rules/AGENTS.md) | The global engineering standard every agent runs under: delegation tiers, positive + negative verification, git-first deploys, two-layer language separation. |

---

## Engineering Deep Dive & Tradeoffs

### Why stdlib Python + Unix primitives instead of an agent framework
Agent harnesses already provide planning, tool use and model routing. What they lack is **durable plumbing around them**: a human-reachable control channel, a crash-safe event log, and one rulebook shared across vendors. Those are plumbing problems, so they are solved with plumbing — `tmux` panes as process isolation, append-only JSONL as the bus, `fcntl.flock` as the lock manager, systemd user timers as the scheduler. Result: zero dependency drift, a single-file deploy per component, and failure modes that can be debugged with `tail`, `jq` and `tmux capture-pane`.

### HTTP 429 pacing and retry
Discord rate limits are per-route and bursty (reactions are especially tight). The REST layer parses `Retry-After`, `X-RateLimit-Reset-After` and the JSON `retry_after` body field, raises a typed error carrying the wait time, and callers back off instead of hammering. Multi-reaction sends are paced, and the progress watcher's own cadence (≥ 2.0 s between PATCHes) stays under the edit budget by construction.

### TOCTOU-safe live card gliding (no-clobber invariant)
Progress cards are edited in place and re-posted to stay at the bottom of the channel ("sticky glide"). A watcher thread and a `done`/`failed` transition from an agent can race. Every read-modify-write on the card registry runs under an exclusive `flock`, and the watcher **re-loads disk state immediately before each POST/PATCH** — if the card reached a terminal state mid-flight, the PATCH is aborted rather than resurrecting a stale `working` card. A dedicated negative self-test forces this race and asserts zero PATCHes.

### Zero-LLM telemetry
Health, tab state, quota usage and live progress are answered locally — `!usage`, `!health`, `!tabs`, `!ping` never touch a model. The progress watcher tails tmux panes and agent transcript JSONL (UTF-8-safe seeking), extracts the latest step, and streams it into the card at 1.5 s / 2.0 s cadence. Observability costs zero tokens and keeps working when model quota is exhausted.

### Crash-safe event bus
Readers persist `(inode, offset)` cursors, so restarts resume exactly where they stopped, log rotation is detected via inode change, and no message is processed twice or skipped.

### One rulebook, many harnesses
`AGENTS.md` is the only copy. Antigravity, Claude Code (`~/.claude/CLAUDE.md`, `~/CLAUDE.md`) and Codex (`~/.codex/AGENTS.md`) resolve to it via symlinks; `--check` fails on any drift or on a duplicate `~/.gemini/GEMINI.md`. Machine-local `*.local.md` overlays (git-ignored) carry personal or business-specific context without ever entering the public repo; a dangling overlay link is also reported as drift.

### Portable engineering playbooks (zero-dependency gates)
Six tool-agnostic, zero-dependency Markdown playbooks inspired by [`mattpocock/skills`](https://github.com/mattpocock/skills) live under `coo/gemini/plugins/syuan-core/skills/` and plug into any agent harness that can read plain text:

| Playbook | Gate |
|---|---|
| [`grill.md`](coo/gemini/plugins/syuan-core/skills/grill.md) | Frontier-first design grilling — ground workspace facts first, walk the decision tree one branch at a time with recommendations, probe invariants/failure modes, and emit a decision ledger. |
| [`diagnose.md`](coo/gemini/plugins/syuan-core/skills/diagnose.md) | Hard-gated bug diagnosis — require a failing repro command before editing, tag probes `[DEBUG-<tag>]`, prove fixes with positive + negative tests and a mutation sanity check, and grep debug tags to zero. |
| [`review.md`](coo/gemini/plugins/syuan-core/skills/review.md) | Dual-axis unblended code review — score **Standards** (hygiene, scope, safety, tests) and **Spec** (requirements, invariants, removals, real data) separately with severity labels; never average them. |
| [`handoff.md`](coo/gemini/plugins/syuan-core/skills/handoff.md) | Anti-staleness handoffs — ISO-8601 point-in-time snapshot timestamps, pointers over pasted blobs, explicit `[UNKNOWN]` markers, and a live re-grounding checklist before acting. |
| [`alert-triage.md`](coo/gemini/plugins/syuan-core/skills/alert-triage.md) | Quiet-alert triage gate — verify live state before escalating, auto-remediate real outages silently, and keep self-recovered blips out of owner chat. |
| [`deploy-gate.md`](coo/gemini/plugins/syuan-core/skills/deploy-gate.md) | Pre-deploy verification gate — check git HEAD/cleanliness, live traffic, positive/negative/mutation proofs, and rollback command before cutting over. |

---

## Discord Bridge FSM v2, Snapshots & Model Checker

`chief-discord.py` models chat/task lifecycle with a strict finite state machine (`CHAT_STATE_VERSION = 2`) backed by atomic persistence, idempotent replay, an exhaustive stdlib model checker, and a self-healing reconciler. Together, these guarantee that **interrupted tasks, sudden restarts, and duplicate retries always converge cleanly to the exact same state** without getting stuck, corrupting files, or losing track of active work.

| Mechanism | What It Does | Why It Matters |
|---|---|---|
| **Finite State Machine (FSM v2)** | Replaces error-prone boolean combinations with 6 legal states (`IDLE`, `RECEIVED`, `WORKING`, `NEED_INPUT`, `WARN`, `DONE`) and 24 explicit transition edges. | Invalid transitions immediately raise `ValueError`, eliminating impossible runtime states. |
| **Atomic Snapshot** (`state-snapshot.json`, `0600`) | Writes a crash-safe save point atomically (write + rename) alongside per-task tracking (`active_tasks`, cap 32). | A sudden kill or power loss never leaves a half-written corrupt file; on restart, the daemon loads the last valid snapshot directly and resumes cleanly. |
| **Idempotency** (`f(f(x)) = f(x)`) | Every event can carry a unique `event_id` tracked in `seen_event_ids` (cap 128). | Replaying the same event any number of times is a strict no-op on duplicates — exact same state and `seq`. |
| **Append-Only Event Log & Replay** (`state-events.jsonl`, `0600`) | Bounded rotating event log paired with pure `replay_state_events()`. | Rebuilds state deterministically from scratch for audits, debugging, and recovery. |
| **Exhaustive Model Checker** (`verify_chat_state_model()`) | Lightweight TLA+-style BFS checker run over the real transition table. | *Proves* all 6 states are reachable from `IDLE`, all can return to `IDLE` (no deadlocks), all 24 edges are deterministic & idempotent, and all 39 two-task concurrent interleavings never settle to `IDLE` while a task is still running. |
| **Self-Healing Reconciler** (`reconcile_chief_state()`) | Kubernetes-inspired `Observe -> Diff -> Act` control loop running every 30 s. | Detects drift or corruption in `presence.json` and atomically heals it back to match `state-snapshot.json` (SSOT), verified by selftest #39 (`reconciler_control_loop_drift_healing`). |

Additional operational guards:
- **Anti-stuck & concurrency hygiene**: `settle_state_on_send` avoids clobbering active concurrent tasks, a 30-minute stale `WORKING` watchdog transitions `working_timeout` to `WARN`, and `on_transition` listeners run strictly outside the state lock so slow side effects never block transitions.
- **Discord presence & topic sync**: drives Bot Presence (`OP 2 Identify` + `OP 3` `Watching`) and cooldown-throttled `#chief` channel topic sync (`seq#`, CST `HH:MM`, `PREV->STATE`, secret redaction).

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> RECEIVED
    IDLE --> WARN
    IDLE --> WORKING
    RECEIVED --> IDLE
    RECEIVED --> NEED_INPUT
    RECEIVED --> WARN
    RECEIVED --> WORKING
    WORKING --> DONE
    WORKING --> IDLE
    WORKING --> NEED_INPUT
    WORKING --> WARN
    WORKING --> WORKING
    NEED_INPUT --> DONE
    NEED_INPUT --> IDLE
    NEED_INPUT --> NEED_INPUT
    NEED_INPUT --> WARN
    NEED_INPUT --> WORKING
    WARN --> DONE
    WARN --> IDLE
    WARN --> NEED_INPUT
    WARN --> WARN
    WARN --> WORKING
    DONE --> IDLE
    DONE --> RECEIVED
```

```bash
python3 ~/.config/debian/chief-discord.py state [--json|--mermaid]
python3 ~/.config/debian/chief-discord.py status <working|warn|done> [--reason TEXT]
```

### Rust FSM v2 Core (`coo/rust/pure-fsm/`)

A standalone Rust port (`edition = "2024"`, zero external dependencies; `Cargo.lock` contains only `pure-fsm 0.1.0`) that promotes the FSM v2 invariants from runtime checks to compile-time guarantees.

- **Zero-cost Typestate Pattern**: `Machine<S>` encodes the current state via `PhantomData<S>` and zero-sized markers (`Idle`, `Received`, `Working`, `NeedInput`, `Warn`, `Done`). `size_of::<Machine<Idle>>() == size_of::<ChatSnapshot>()` (zero runtime memory overhead), and illegal jumps such as `Machine::<Idle>::new().finish(...)` are rejected at compile time with `E0599`.
- **RAII `TaskGuard`**: On early return or panic unwind, `Drop` automatically invokes `finish_task(..., ChatState::Warn, "task_dropped")`, guaranteeing zero leaked `active_tasks`.
- **Parity & verification**: `20 / 20` unit tests + `1 / 1` `compile_fail,E0599` doctest passing; release binary is **797 KB** (`815,848 bytes`, 0 errors, 0 warnings); `pure-fsm mermaid` matches `chief-discord.py state --mermaid` byte-for-byte.

```bash
cd coo/rust/pure-fsm
cargo test                      # 20/20 unit + 1/1 compile_fail,E0599 doctest
cargo build --release           # 797 KB (815,848 bytes) zero-dep binary
./target/release/pure-fsm verify   # ok=true states=6 edges=24 interleavings=39
./target/release/pure-fsm demo     # replay_match=true events=5
./target/release/pure-fsm mermaid  # byte-for-byte match with chief-discord.py
```

### Rust Discord Daemon (`coo/rust/pure-discord/`)

A zero-crate Rust daemon (`edition = "2024"`, local path dependencies on `pure-common`, `pure-fsm`, and embedded `pure-reply-lint`) implementing the live Discord Gateway, REST transport, atomic state persistence, and self-healing control loop without third-party dependencies. Runs as the live `chief-discord.service` daemon; legacy `chief-discord.py` remains in `coo/debian/` for reference/fallback selftests.

- `src/crypto.rs`: SHA-1, Base64, and `/dev/urandom` entropy for RFC 6455 handshakes.
- `src/lock.rs`: RAII `flock` cross-process locking.
- `src/json.rs`: zero-dependency RFC 8259 JSON parser.
- `src/config.rs`: config loading with redacted `Debug`/`Display` implementations.
- `src/store.rs`: atomic `0600` snapshot/events/presence/topic persistence, `reconcile_presence`, and `check_stale_working_state`.
- `src/discord.rs`: `CurlTransport` with stdin auth, `send`/`react`/`topic` REST operations.
- `src/ws.rs`: RFC 6455 codec and Gateway OP 1/2/3/6 frame builders.
- `src/gateway.rs`: `openssl s_client` TLS transport, `HeartbeatTracker`, and `GatewaySession`.
- `src/daemon.rs`: `SIGTERM`/`SIGINT` handling, ACL filter → `inbox.jsonl`, 30 s self-healing loop, and `health.json` output.

```bash
cd coo/rust/pure-discord
cargo clippy --all-targets -- -D warnings       # 0 warnings
cargo test --manifest-path coo/rust/Cargo.toml -p pure-discord  # 73/73 PASS (67 lib + 6 bin)
cargo build --release --manifest-path coo/rust/Cargo.toml -p pure-discord
./coo/rust/target/release/pure-discord daemon --dry-run
```

---

## Observability (`o11y`)

Every state transition, gateway tick, and operator action is observable locally with zero external monitoring stack (no Prometheus, Grafana, or Loki) and zero LLM tokens:

| Pillar | Mechanism | What It Exposes |
|---|---|---|
| **Logs** | Append-only redacted `state-events.jsonl` (`0600`, auto-rotated keeping **1000** lines once hitting **2000** lines or **512 KiB**), `journalctl --user -u chief-discord.service`, pure `replay_state_events()` | Bounded, secret-redacted audit trail of every FSM transition; deterministic replay rebuilds state from scratch for post-mortems and recovery. |
| **Metrics & Health** | Atomic redacted `health.json` (`0600`), `HeartbeatTracker` (missed `OP 11` ACK count, zombie declared after **2** missed ACKs), `state-snapshot.json` (`seq#`, `active_tasks`, `seen_event_ids`), `pure-discord state [--json\|--mermaid]` / `verify` / `reconcile`, `tmux-hub --doctor --check` | Zero-LLM liveness, gateway health, drift detection, and alignment audits; every persisted file enforces `0600` permissions and redacts tokens/keys before write. |
| **Traces / Correlation & Live Status** | `event_id` + `message_id` + monotonic `seq#` correlation across every transition, `#chief` Channel Topic (`seq#`, CST `HH:MM`, `PREV->STATE`, cooldown-throttled), Bot Presence (`OP 2 Identify` + `OP 3` `Watching`), and 3-stage message reactions (`💭` → `⚙️`/`⚠️` → `👌`) | End-to-end correlation from incoming Discord message through FSM transitions to outbound status surfaces, visible in real time on desktop or mobile. |

```bash
# Inspect live state, FSM invariants, and drift
./target/release/pure-discord state --json      # snapshot + seq# + active_tasks
./target/release/pure-discord state --mermaid   # live state graph
./target/release/pure-discord verify            # exhaustive FSM model check
./target/release/pure-discord reconcile         # Observe -> Diff -> Act presence heal

# Logs & host-level health
journalctl --user -u chief-discord.service -n 50 --no-pager
~/.config/debian/tmux-hub --doctor --check      # SUMMARY ... fail=0
```

---

## Repository Layout

```text
pure/
├── launch.sh                      # one-command bootstrap (tools, system tuning, dotfiles, agent stack)
├── docs/ARCHITECTURE.md           # Pure v2 topology, control plane, security & failure-recovery spec
├── pkg.txt                        # CLI / dev toolchain packages
└── coo/
    ├── rust/                      # zero-dependency Rust workspace (pure-discord, pure-engine, pure-tmux-mcp, pure-hub, pure-reply-lint, pure-alert-poller, …)
    ├── debian/                    # agent harness + tmux workbench (deployed to ~/.config/debian)
    │   ├── chief-discord.py       # legacy Python Discord bridge reference (+ --selftest)
    │   ├── tmux-hub               # navigator + --doctor health audit
    │   ├── chief-core             # isolated -L chief PID 1 supervisor + auto-arm hook
    │   ├── chief-guard            # Chief auto-resume supervisor
    │   ├── chief-auto-compact     # safe off-peak idle compaction (+ --selftest)
    │   ├── agy-model-watch        # daily model/release baseline radar (+ --selftest)
    │   ├── agy-safe               # quota & backup-key wrapper (+ --selftest)
    │   ├── sync-agent-rules.sh    # rules SSOT sync / --check
    │   └── *.service, *.timer     # systemd user/system units (bridge, patrol, backup, compact)
    ├── macos/                     # launchd plist templates (chief-discord, patrol, proactive)
    ├── gemini/plugins/syuan-core/ # global agent rules (AGENTS.md) as an Antigravity plugin
    ├── bin/
    │   ├── pure                   # unified Pure v2 control-plane CLI
    │   ├── chief                  # workspace portal launcher (assistant:1)
    │   ├── chief-context-backup   # online SQLite + brain + assistant backup/restore
    │   └── chief-watch            # blocking wait-for-event helper
    ├── windows/                   # Windows 11 terminal bootstrap (Alacritty + AltSnap)
    └── custom/, alacritty.toml …  # editor, terminal and font configuration
```

## Quick Start

```bash
git clone https://github.com/ssyuand/pure.git ~/pure && cd ~/pure

./launch.sh --dotfiles   # agent stack + tmux workbench + rules SSOT only (no sudo)
./launch.sh              # full Ubuntu 24.04/26.04 bootstrap: toolchain + SSD/IO/CPU tuning + dotfiles
./launch.sh --desktop    # additionally: alacritty, fcitx5, fonts, NvChad

# verify
~/.config/debian/sync-agent-rules.sh --check       # RULES_CHECK_OK linked=4/4
python3 ~/.config/debian/chief-discord.py --selftest
~/.config/debian/tmux-hub --doctor --check         # SUMMARY ... fail=0
```

Secrets (Discord bot token, TTS keys) are installed via `chief-discord.py install-token --stdin` / `install-gemini-key --stdin` into `0600` files outside the repo. Machine-specific hosts for `fleet --remote` live in `~/.config/pure/fleet-hosts.tsv` (never committed). `./launch.sh --pack-memory` creates a `0600` backup of local agent memory and host config for machine migration.

**Customize reply tone & structure**: copy [`coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example`](coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example) to `~/.gemini/config/plugins/syuan-core/rules/VOICE.local.md` (git-ignored) and edit language, structure, domain context, and guardrails.

Workbench keys: `Alt+s` live project / window hub · `Alt+a` floating Chief popup · `Alt+1..9` jump to window.

### macOS

Only `./launch.sh --dotfiles` is supported on macOS; the full bootstrap, `--desktop` and `--recorder` rely on apt/systemd and exit with a hint instead. `--pack-memory` works as on Linux.

```bash
brew install tmux fzf fd bat ripgrep flock python ffmpeg   # Homebrew python is 3.12+ (system 3.9 is too old); ffmpeg is used by voice & --selftest
git clone https://github.com/ssyuand/pure.git ~/pure && cd ~/pure
./launch.sh --dotfiles

# add ~/.local/bin to your shell PATH (macOS defaults to zsh; --dotfiles does not edit ~/.zshrc)
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc

# verify
~/.config/debian/sync-agent-rules.sh --check       # RULES_CHECK_OK linked=4/4
python3 ~/.config/debian/chief-discord.py --selftest
~/.config/debian/tmux-hub --doctor --check         # SUMMARY ... fail=0
pure test --fast
```

- Instead of systemd units, `--dotfiles` renders `coo/macos/*.plist` into `~/Library/LaunchAgents/com.pure.{chief-discord,tmux-fleet-patrol,chief-proactive}.plist`, preferring a `python3` ≥ 3.12 from `PATH`, `/opt/homebrew/bin/python3`, or `/usr/local/bin/python3`. They are written but not loaded.
- Optional Discord bridge: install your bot token with `python3 ~/.config/debian/chief-discord.py install-token --stdin` (writes `0600` outside the repo) before bootstrapping `com.pure.chief-discord`.
- Load: `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pure.chief-discord.plist` (same for the other two). Unload: `launchctl bootout gui/$(id -u)/com.pure.chief-discord`. Inspect: `launchctl print gui/$(id -u)/com.pure.chief-discord`.
- Logs: `~/.local/state/tmux-ai/launchd/<job>.log`.
- Optional auto-sync: `coo/macos/com.pure.auto-sync.plist` (not installed automatically) runs `coo/bin/pure-sync` every 15 minutes to fast-forward a clean `~/pure` from `origin/main`.
- `sync-agent-rules.sh` moves an existing regular file (for example your own `~/.claude/CLAUDE.md`) to `<file>.bak.<timestamp>` before replacing it with the symlink on both Linux and macOS.
- If you use bash and source `~/.config/debian/bashrc`, add `export DISABLE_AUTO_TMUX=1` to skip auto-attaching to `assistant` on new terminal tabs.

### Windows 11 terminal bootstrap

Idempotent, no UAC: borderless Catppuccin Alacritty with direct SSH, Cascadia Mono, and AltSnap rebound to the `Win` key so it never collides with tmux `Alt` bindings.

```powershell
# remote one-liner (set the SSH target first, or you will be prompted)
$env:PURE_SSH_HOST = "<host-or-ssh-alias>"; irm https://raw.githubusercontent.com/ssyuand/pure/main/coo/windows/setup.ps1 | iex

# from a clone
powershell -NoProfile -ExecutionPolicy Bypass -File .\coo\windows\setup.ps1 -SshHost <host> -SshUser <user> [-FullDecorations]
```

The SSH target is validated (rejects option-injection and TOML-breaking characters) and resolved before any install starts.

## License

[MIT](LICENSE) © 2026 syuan

---

## 中文摘要

`pure` 的核心主張：**不靠 AI 記憶或 Markdown 規範，而是把可機械判定的營運不變量下沉到確定性的 Rust／Python 守關、PreToolUse hook、定時器與 fail-closed 測試**；把真正需要判斷力的決策（花錢、真實身分對外發布、架構取捨）留給人類。

- **確定性守關核心**：`pure hygiene`（17 條規則，含 Resend API key、私有／CGNAT IP、webhook 與 symlink）、`pure-reply-lint`（附 `fix=` 修正提示、Unicode/全形正規化與 fail-closed `rc=2`）、`pure-discord` 內嵌必開 fail-closed strict-lint、`agy-pre-tool-guard`（支援 `read_file`/`Read` 與選配 `~/.config/pure/protected-paths.json`）、`ops-eval.py`（32 項內建檢查＋選配 `eval-targets.json`）、`check-test-ratchet.py`（blocking `pre-push` 測試先行棘輪），並於 `ENFORCEMENT.md` 誠實標示 `HARD-CHECKED`／`HASH-LOCK + RUBRIC-SELFTEST ONLY`／`HELPER-READY`／`POLICY-ONLY` 邊界；設定教學見 [`docs/GUARD-SETUP.zh-TW.md`](docs/GUARD-SETUP.zh-TW.md)，架構決策與取捨見 [`docs/DECISIONS.md`](docs/DECISIONS.md)
- **跨 CLI 規則單一真理來源**：一份 `AGENTS.md` 同時餵給 Antigravity、Claude Code、Codex，`sync-agent-rules.sh --check` 驗證 4/4 零飄移；個人化與主機專屬設定走不進 git 的 `~/.config/pure/`（`0600`）與 `*.local.md` 疊加層
- **零相依 Rust（`pure-fsm` + `pure-discord` + `pure-cli`）與純 Python 標準庫 Discord 指揮中心**：自寫 RFC 6455 WebSocket，雙向文字／圖片／語音、原生按鈕／選單／Modal、即時置底進度卡（1.5 秒輪詢、2 秒節流、零 LLM 成本）、FSM v2 狀態機（原子快照、冪等事件重放、防卡死 watchdog、窮舉模型檢查器與 30 秒自我修復 Reconciler）
- **併發與限流**：`fcntl.flock` 跨行程鎖、HTTP 429 `Retry-After` 退避、送出前重讀狀態的 no-clobber 防競態
- **tmux 原生多 Agent 執行環境**：Chief 主控＋原生 subagent＋常駐跨模型 tmux worker，JSONL 事件匯流排以 `(inode, offset)` 游標保證不漏不重
- **一鍵建置與持續整合**：`./launch.sh` 建好 Ubuntu 工具鏈與 Agent 工作台；每次 push／PR 由 GitHub Actions 與本機 `pre-push` 跑語法檢查、回歸評估、測試棘輪與公開倉庫衛生掃描
