# Enforcement Matrix (Honest Status)

Every rule and operational safeguard is classified honestly as either **`HARD-CHECKED`** (verified by real code + positive & negative tests) or **`POLICY-ONLY`** (relies on agent/operator discipline; no OS/runtime hard block yet). Last updated: `2026-12-28`.

| Rule / Safeguard | Status | Enforced By / Proof | Why `POLICY-ONLY` (if applicable) |
|---|---|---|---|
| Simplified Chinese leak in TC replies (`其实`, `这个`, `运营`, etc.) | `HARD-CHECKED` | `pure-reply-lint` (`~/.local/bin/reply-lint`) + `ops-eval.py` (`reply-lint-sc-leak`) + 0 FP sweep across real TC docs | — |
| Reply style (`sycophancy`, `hype`, `absolute`, `rest_reminder`, `trivial_defer`, `backticked_url`, `markdown_table`) with `fix=` hints | `HARD-CHECKED` | `pure-reply-lint` + `ops-eval.py` (`reply-lint-selftest`, `reply-lint-style-guards`) | — |
| Zero secrets / webhooks / private & CGNAT IPs in `~/pure` | `HARD-CHECKED` | `pure hygiene` (16 patterns) + `ops-eval.py` (`symptom-map-complete-clean`) | — |
| Discord button labels strictly zero-emoji plain text | `HARD-CHECKED` | `pure-discord` `validate_label_no_emoji` | — |
| Chief deaf / `pure-watch` missing detection + honest OP 3 `dnd`/`idle` + 25s alert | `HARD-CHECKED` | `pure-discord` 5s liveness loop (`4e79501`) + `watchdog.json` `chief-listener` + `ops-eval.py` (`pure-discord-health`) | — |
| `pane_safe_for_auto_arm` checks `busy` (`esc to cancel`) before `not_ready` (`for shortcuts`) | `HARD-CHECKED` | `pure-supervisor` unit test + `coo/debian/chief-core` (`4e79501`) | — |
| `PROACTIVE_PULSE` staleness & live-source guard (`stale_history_source`) | `HARD-CHECKED` | `pure-patrol` (`dbb680f`) + `ops-eval.py` (`pure-patrol-stale-guard`) + `chief-proactive.timer` disabled | — |
| `learn-sources.json` zero missing doc paths & zero broken local symlinks | `HARD-CHECKED` | `ops-eval.py` (`learn-sources-valid`, `broken-symlinks-zero`) | — |
| Host-specific operator invariants (JSON values, no-poll guards, private symptom map) | `HARD-CHECKED` | `ops-eval.py` loading optional `~/.config/pure/eval-targets.json` (`0600`) | — |
| Test-first commit ratchet (`tests/` committed before impl, no weakening locked tests) | `HARD-CHECKED` | `coo/scripts/check-test-ratchet.py` (`--selftest` in `ops-eval.py`); on-demand for PR/branch ranges (`--base ... --head ...`) | Separate test files strictly checked; inline Rust `#[cfg(test)]` blocks inside impl files are not AST-parsed yet |
| `tasks.jsonl` commitment close requires non-empty `--evidence` | `HARD-CHECKED` | `coo/scripts/pure-tasks.py` (`set --status done\|dropped` exits `2` without `--evidence`) + `ops-eval.py` (`pure-tasks-evidence-gate`) | — |
| Unlogged actionable owner message detection (`inbox.jsonl` vs `tasks.jsonl` `src_msg`) | `HARD-CHECKED (heuristic filter)` | `pure-patrol` (`unlogged-tasks` + `patrol-check` every 10m via `tmux-fleet-patrol.timer`) + `ops-eval.py` (`pure-patrol-unlogged-tasks`) | Heuristic keyword/question filter skips short acks (`好`/`對`/`?`/`補`) and recent messages inside 15m grace; may miss terse imperatives or flag non-task questions |
| Git worktree / read-only subagent filesystem isolation | `POLICY-ONLY` | — | `agy` / `chief-guard` run on the host filesystem without OS mount/namespace sandboxing; `pure-guard` is strictly a single-instance `flock` launcher. Adding a regex check there would be fake theater. |
| Single writer per repo (`git worktree` for parallel edits) | `POLICY-ONLY` | — | Enforced by Chief dispatch discipline only; no cross-process repo lock daemon exists. |
| Owner payment / real-identity external posting escalation | `POLICY-ONLY` | — | Requires human authority; `scripts/xhs` blocks write actions locally, while external platforms rely on owner handoff. |
| Zero fabrication / `〔未知〕` labeling for unproven claims | `POLICY-ONLY` | — | Semantic honesty cannot be decided by regex alone (beyond `pure-reply-lint` flagging absolute terms like `100%`/`永不`). |
| Pushback once, then execute cleanly | `POLICY-ONLY` | — | Behavioral register rule, not mechanically checkable. |
| No blind `tmux send-keys` into booting Chief pane during ad-hoc cutovers | `POLICY-ONLY` | — | `chief-core` auto-arm is safe, but an ad-hoc `systemd-run` / shell command running `tmux send-keys` directly bypasses it. |
