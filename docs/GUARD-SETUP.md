# Guard Stack Setup Guide

[繁體中文](GUARD-SETUP.zh-TW.md) | **English** | [Decisions](DECISIONS.md) | [Enforcement Matrix](../coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md)

`pure` keeps machine-specific rules **out of git** under `~/.config/pure/` (`0600`) so the public repo stays safe to share. This guide explains the four config-driven guard layers in plain words, how to set them up in about three minutes, and how to fix common mistakes.

---

## 1. The 4 Config-Driven Guard Layers

| Layer | Config file (`~/.config/pure/`) | Enforced by | Failure mode | Why it behaves that way |
|---|---|---|---|---|
| **1. Pre-tool guard** | `protected-paths.json` | `pure-pre-tool-guard` (`coo/rust/pure-guards`, `agy` / Claude Code / Codex; in-process `pure-reply-lint` + opt-in Claude `--adr-context`) | **Fail-open** only on missing config; **fail-closed** on malformed/unreadable `protected-paths.json`, invalid regexes (on `run_command`), in-process `reply-lint` violation/config error, matched rules, and nested shell `depth > 2` | Unconfigured machines run cleanly, while a corrupted lock config, bad regex, or broken linter must never silently bypass protections. |
| **2. Output / banned-term linter** | `banned-terms.json` | `pure-reply-lint` (`reply-lint`) + embedded directly inside `pure-discord` | **Skip** when the default file does not exist; **fail-closed** (`rc=2`) on explicit `PURE_BANNED_TERMS_FILE` missing/empty/dir/malformed, or malformed default file | Unconfigured machines should work cleanly, while a typo in an explicit override or a corrupted ban list must never silently disable checks. |
| **3. Alert waivers** | `alert-waivers.json` | `pure-alert-poller` | **Fail-open** on missing/corrupt JSON, missing `reason`, missing `expires_at`, expired date, or `expires_at > 365 days` ahead | A bad or stale waiver must let real alerts come through instead of silently hiding an outage. |
| **4. Host regression evals** | `eval-targets.json` | `coo/scripts/ops-eval.py` | **Skip** when absent or in `--ci`; **fail-closed** when a target file is missing and `required` is omitted (defaults to `true`) | Missing production files should fail loudly by default unless you explicitly mark a target `"required": false`. |

### Why every rule carries `"reason"`

When a guard blocks an action, skips an alert waiver, or fails an eval, the message prints your `"reason"` verbatim. Future agents and operators should know **why** a lock exists before trying to change or work around it — instead of guessing from a bare regex or file path.

---

## 2. Three-Minute Setup

### Step 1: Copy starter templates (`0600`)

```bash
mkdir -p ~/.config/pure
chmod 700 ~/.config/pure

cp examples/pure/protected-paths.example.json ~/.config/pure/protected-paths.json
cp examples/pure/banned-terms.example.json    ~/.config/pure/banned-terms.json
cp examples/pure/alert-waivers.example.json   ~/.config/pure/alert-waivers.json
cp examples/pure/eval-targets.example.json    ~/.config/pure/eval-targets.json

chmod 600 ~/.config/pure/*.json
```

Edit each file to match your own services, paths, naming rules, and timers. Do **not** commit `~/.config/pure/*.json` to a public repo.

### Step 2: Build and install the guard binaries (Rust workspace)

```bash
cargo build --release --manifest-path coo/rust/Cargo.toml \
  -p pure-cli -p pure-guards -p pure-reply-lint -p pure-discord -p pure-alert-poller -p pure-hub -p pure-reflect -p pure-adr -p pure-fsm -p pure-tasks
mkdir -p ~/.local/bin
install -m 755 coo/rust/target/release/{pure,pure-guards,pure-pre-tool-guard,reply-lint,pure-discord,pure-alert-poller,pure-hub,pure-reflect,pure-adr,pure-fsm,pure-tasks,pure-task-dispatcher} ~/.local/bin/
```

### Step 3: Wire `PreToolUse` hooks

- **Antigravity (`agy`)**: `coo/gemini/plugins/syuan-core/hooks.json` is already wired to `~/.local/bin/pure-pre-tool-guard` (matching `run_command|write_file|edit_file|read_file`; no `--adr-context`).
- **Claude Code (`~/.claude/settings.json`)**: merge [`examples/hooks/claude-settings.PreToolUse.example.json`](../examples/hooks/claude-settings.PreToolUse.example.json) (`~/.local/bin/pure-pre-tool-guard --adr-context`).
- **Codex CLI (`~/.codex/hooks.json`)**: merge [`examples/hooks/codex-hooks.example.json`](../examples/hooks/codex-hooks.example.json) (`~/.local/bin/pure-pre-tool-guard`).

### Step 4: Verify everything works

```bash
~/.local/bin/pure-pre-tool-guard --selftest
~/.local/bin/pure-guards check-ci-pins --selftest
~/.local/bin/pure-guards check-worktree-isolation --selftest
python3 coo/scripts/check-test-ratchet.py --selftest
python3 coo/scripts/ops-eval.py
```

All five commands should exit `0`.

---

## 3. Running Regression Evals & Test-First Ratchet

- **`ops-eval.py`**: runs built-in positive/negative regression checks in ~2–3 seconds, plus every enabled entry in `~/.config/pure/eval-targets.json`. Pass `--ci` to skip host-local targets.
- **`check-test-ratchet.py --base <ref> --head HEAD`**: enforces test-first commits across a git range:
  - Standalone test commits must actually add real assertions (comment-only edits do not count).
  - Removing assertions or adding literal tautologies (`assert!(true)`, `assert True`) fails closed and **cannot** be waived with `Ratchet-Skip`.
  - Same-count assertion rewrites in standalone test files also fail unless explicitly justified with `Ratchet-Skip: <reason (>=12 chars)>`.
  - Install the local blocking hook with `ln -sf ../../coo/scripts/pre-push .git/hooks/pre-push`.

---

## 4. Troubleshooting FAQ

**Why did `pre-tool-guard` block my `echo` / `grep` / `pure-discord` command?**
Passive outer commands skip `blocked_bash_regexes` only when they contain **no** dynamic substitutions (`$(...)`, backticks, `<(...)`, `>(...)`, or subshells). If a blocked pattern sits inside an executable substitution, the guard extracts and checks the inner command. Quote plain text warnings in single quotes (`'...'`) so the shell will not execute them.

**Why did `pure-discord send` ignore `PURE_DISCORD_STRICT_LINT=0` or `PURE_BANNED_TERMS_FILE=...`?**
By design. `pure-discord` embeds `pure-reply-lint` directly and loads strictly `~/.config/pure/banned-terms.json`. Runtime env vars cannot downgrade or swap out the send-time gate; if those env vars are set, `pure-discord` prints a warning to stderr and ignores them.

**Why did `reply-lint` exit `2` instead of `0`?**
If `PURE_BANNED_TERMS_FILE` is set explicitly and points to a missing, empty, directory, or invalid JSON path — or if the default `~/.config/pure/banned-terms.json` exists but is empty or malformed — `reply-lint` fails closed with exit code `2`. Fix the JSON file or unset `PURE_BANNED_TERMS_FILE`.

**Why did my `alert-waivers.json` entry get ignored?**
Check four things: (1) `reason` must be non-empty, (2) `expires_at` is required in `YYYY-MM-DD` format and must be **at most 365 days** ahead of today (UTC), (3) `levels` defaults strictly to `["warn"]` — `critical`/`bad`/`error` alert through unless explicitly listed, and (4) invalid top-level JSON fails open with warnings on stderr.

**Why did `ops-eval.py` fail on a missing file in `eval-targets.json`?**
Targets default to `"required": true`. If a file is optional on some machines (such as a dev laptop), set `"required": false` so missing files report `SKIP` instead of `FAIL`.

**Why did `pure-hub --doctor --check` warn about a deleted binary?**
The doctor scans all `/proc/*/exe` symlinks under `~/.local/bin/` for `(deleted)` executables. This means a binary was replaced on disk while an older process is still running; restart that process when it is safe to pick up the new build.
