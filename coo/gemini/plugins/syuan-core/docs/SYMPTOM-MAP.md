# Symptom Map Template (Generic — Cross-System Quick Lookup)

Copy this file into your private ops repo (e.g. `docs/SYMPTOM-MAP.md`) and point `~/.config/pure/learn-sources.json` + `~/.config/pure/eval-targets.json` at it. Keep private hostnames, vendor names, and IPs out of public repositories (`<HOST_A>`, `<EXIT_HOST>`, `[REDACTED]`).

---

## `pure` / `chief` (Generic Harness)

| Symptom | Root Cause | 1-Line Check | Fix | Hard Guard |
|---|---|---|---|---|
| `chief-discord` is `READY` (green dot) while owner messages sit unread | `pure-watch wait-event` stopped; daemon previously only checked WS heartbeats and kept `online` presence | `~/.local/bin/pure-discord health --json` (`listener_alive`, `deaf`) | Wait for safe `chief-core` auto-arm or re-arm `pure-watch wait-event` manually; do NOT blind-paste mid-turn | `pure-discord` 5s liveness loop (`dnd` + 25s alert, `idle` at 60s empty inbox, `stalled` at 120s) + `watchdog.json` `chief-listener` |
| Truncated boot/arm prompt after restart | Ad-hoc cutover script waited only for `pgrep` + fixed `sleep` and sent keys before TUI rendered | `journalctl --since "10 min ago" \| grep -E 'chief-core\|auto-arm'` | Wait for ready marker (`for shortcuts`) or rely on `chief-core` auto-arm loop | `pure-supervisor` / `coo/debian/chief-core` `pane_safe_for_auto_arm` |
| `chief-core` / `chief-watchdog` logs `reason=not_ready` during active turn | `pane_safe_for_auto_arm` checked `for shortcuts` before `esc to cancel` | `tmux -L chief capture-pane -p -t chief \| tail -n 5` | Expected skip while busy; check `esc to cancel` first | `pure-supervisor` unit test + `coo/debian/chief-core` |
| `pure-discord send` stalls 15–30s with `keep-alive HTTP timeout` | `KeepAliveTransport` retried `openssl s_client`, fell back to `curl`, and previously masked the curl error | `time ~/.local/bin/pure-discord send --dry-run "ping"` | Inspect surfaced curl error and retry / check network | `pure-discord` fallback error surfacing |
| `PROACTIVE_PULSE` fires with stale `mins_since_bot > 1000` | `pure-patrol` read only legacy `history.jsonl`; live daemon writes `inbox.jsonl` + `typing-stop.ts` | `systemctl --user status chief-proactive.timer` | Keep timer disabled unless needed; `pure-patrol` now merges live `inbox.jsonl` + `typing-stop.ts` | `pure-patrol` `check_pulse_source_freshness` (`stale_history_source`) + `ops-eval.py` |
| `pure-daily-digest` logs `WARN: missing source` | Local docs moved without updating `~/.config/pure/learn-sources.json` | `~/.local/bin/pure-learn --sync` | Update `learn-sources.json` paths | `ops-eval.py` `learn-sources-valid` |
| Simplified Chinese leak in TC reply (e.g. `其实`, `这个`, `运营`) | Model slipped into SC characters without pre-send check | `printf '其实測試\n' \| ~/.local/bin/reply-lint` | Follow `fix=` hint and rewrite in Traditional Chinese | `pure-reply-lint` `simplified_chinese` guard + `ops-eval.py` |
| Broken symlinks in `~/.local/bin` or stale backup binaries | Uninstalled toolchains or old update leftovers | `find ~/.local/bin ~/.config/debian ~/.config/systemd/user ~/.config/pure -xtype l` | Remove broken symlink / verified `.old` binary after zero-ref grep | `ops-eval.py` `broken-symlinks-zero` |
| Earlier owner requests / pending decisions forgotten after compaction or interruptions | Open commitments lived only in ephemeral chat context instead of a persistent append-only ledger | `python3 coo/scripts/pure-tasks.py list --open` | Record every request/blocker via `pure-tasks.py add`; close only with `--evidence` | `pure-tasks.py` evidence hard gate + `ops-eval.py` `pure-tasks-evidence-gate` |
| Architectural decision rationale, rejected alternatives, or wave-boundary caveats lost across pushes or incident triage | Decisions lived only in prose or chat without machine-validated schema, symptom linkage, or hook-driven lookup | `pure-adr lookup <symptom>` / `pure-adr check --repo .` | Create/render schema-checked JSON ADRs via `pure-adr new` / `pure-adr render` and split multi-surface pushes into waves | `pure-adr` + `coo/specs/adr-schema.v1.json` + `check-wave-guard.py` + `pre-push` + `ops-eval.py` (`adr-schema-system`) |

## `<your-service>` (Private Overlay Template)

| Symptom | Root Cause | 1-Line Check | Fix | Hard Guard |
|---|---|---|---|---|
| `<exact error / alert key>` | `<verified root cause or [UNKNOWN]>` | `<read-only 1-liner>` | `<minimal verified fix>` | `<unit test / eval-targets.json entry>` |

---

## Mistake -> Hard Check Loop

When any real incident or repeated mistake happens:
1. Add **one row** to your private `SYMPTOM-MAP.md` (exact symptom, verified root cause, 1-line check, fix, guard).
2. Convert every mechanical failure into a **code guard** (Rust linter/validator, watchdog probe, or unit test) with **positive + negative** cases — never leave it only as prose.
3. Add a fast assertion to `coo/scripts/ops-eval.py` (generic harness checks) or `~/.config/pure/eval-targets.json` (private host invariants) and re-run it (`<300ms`).
4. Remove superseded rows immediately when the underlying code path is retired.
