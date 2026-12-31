# Architectural Decisions Log (`DECISIONS.md`)

> Context in chat is ephemeral; durable rationale lives in the repo.
> Record every significant guard change or trade-off using these five required fields:
> **Decision / Change** · **Trade-off & Why (incl. rejected alternative)** · **Observed Positive Effect** · **Negative Optimization / Regression / Caveat** · **Enforced By**.

---

## Entry Template

```markdown
### YYYY-MM-DD — Short Title
- **Decision / Change**: What changed in concrete terms.
- **Trade-off & Why**: Why this option won, and what alternative was rejected.
- **Observed Positive Effect**: Verified command, test count, or measured improvement.
- **Negative Optimization / Regression / Caveat**: Honest downside, past regression, or remaining boundary.
- **Enforced By**: Exact `file:symbol`, unit test, or eval name.
```

---

## Guard Hardening Arc (2026-12)

### 2026-12-29 — Single-source deterministic Chat FSM v2 codegen & fail-closed doc-eval sync
- **Decision / Change**: Extract the duplicated Chat FSM v2 contract (states, limits, active-task priority, 24 edges, 16 event aliases, and canonical conformance vectors) into `coo/specs/chat-fsm.v2.json`, generate `coo/rust/pure-fsm/src/spec_gen.rs` and `coo/debian/chat_fsm_spec_gen.py` via zero-dep `coo/scripts/gen-fsm.py`, and wire fail-closed `--check` / `--selftest` / `--verify-conformance` (byte-for-byte Rust vs Python JSON equality) plus dynamic `docs-eval-sync` into `ops-eval.py`, `pre-push`, and Linux/macOS CI.
- **Trade-off & Why**: Rejected runtime JSON parsing inside `pure-fsm` (would break zero-dependency minimalism or add parser surface to a tiny crate), rejected bundling Discord UI copy into the FSM spec (keeps `pure-fsm` domain-pure), and rejected floating `rust-toolchain.toml` pins that could disrupt offline source-built toolchains.
- **Observed Positive Effect**: `gen-fsm.py --selftest` proves repeat-run equality, key/target-order permutation invariance, spec-mutation drift detection, target tamper detection, duplicate-key rejection, and 16 invalid-spec/graph-invariant rejections; `--verify-conformance` proves Rust `pure-fsm` and Python `chief-discord.py` match byte-for-byte across all 36 matrix edges, 26 parser inputs, 10 transition/dedup/rejection steps, 5 task-priority cases, and 7-event replay; `docs-eval-sync` blocks README count drift and retired script references automatically.
- **Negative Optimization / Regression / Caveat**: Editing `coo/specs/chat-fsm.v2.json` requires re-running `python3 coo/scripts/gen-fsm.py --write` and rebuilding `pure-fsm`. Non-deterministic external boundaries (LLM inference, live host probes, `apt-get install ffmpeg` in CI) remain explicitly outside codegen scope.
- **Enforced By**: `coo/specs/chat-fsm.v2.json`, `coo/scripts/gen-fsm.py`, `coo/rust/pure-fsm/src/lib.rs:conformance_report_json`, `coo/scripts/ops-eval.py:c_fsm_codegen_in_sync`, `coo/scripts/ops-eval.py:c_docs_eval_sync`, `coo/scripts/pre-push`, `.github/workflows/ci.yml`.

### 2026-12-29 — Embed `pure-reply-lint` inside `pure-discord` and ignore bypass env vars
- **Decision / Change**: Link `pure-reply-lint` directly into `pure-discord`, load strictly `~/.config/pure/banned-terms.json`, and ignore `PURE_DISCORD_STRICT_LINT`, `PURE_DISCORD_REPLY_LINT_BIN`, and `PURE_BANNED_TERMS_FILE` with a stderr warning.
- **Trade-off & Why**: Rejected shelling out to an external binary or honoring runtime env overrides because `PURE_DISCORD_REPLY_LINT_BIN=/bin/true`, `PURE_DISCORD_STRICT_LINT=0`, and swapping `PURE_BANNED_TERMS_FILE` completely bypassed strict-lint. Trade-off: changing `reply-lint` rules requires rebuilding `pure-discord`.
- **Observed Positive Effect**: `pure-discord` unit tests (`73/73`) verify violations and malformed configs fail closed and `PURE_BANNED_TERMS_FILE` cannot redirect the default loader.
- **Negative Optimization / Regression / Caveat**: Operators can no longer temporarily skip lint via env var for emergency sends; fix the message or edit the ban list instead.
- **Enforced By**: `coo/rust/pure-discord/src/main.rs:evaluate_embedded_reply_lint`, `coo/rust/pure-reply-lint/src/lib.rs:load_default_banned_terms_checked`, `reply_lint_spawn_err_and_embedded_gate_fail_closed`.

### 2026-12-29 — Fail closed on explicit `PURE_BANNED_TERMS_FILE` and check fenced/normalized text
- **Decision / Change**: Distinguish absent default config (skip cleanly) from explicit `PURE_BANNED_TERMS_FILE` (missing/empty/directory/malformed returns `Err`, `rc=2`). Check banned terms before `strip_fenced_blocks`, compact CJK terms across newlines and inline markdown (`*`, `_`, `` ` ``, `~`), fold all Unicode whitespace before `%`, strip combining marks/variation selectors/fillers, and normalize all 214 Kangxi radicals (`U+2F00..U+2FD5`).
- **Trade-off & Why**: Rejected keeping fenced blocks exempt for banned terms and rejected silent skip on missing explicit overrides, because both let forbidden terms or typoed configs slip through undetected. Cross-line/markdown compaction is restricted to CJK terms so ASCII word boundaries do not trigger false positives.
- **Observed Positive Effect**: `pure-reply-lint` `10/10` unit tests pass (covering NBSP, ideographic space, `100\n%`, combining marks, variation selector, Hangul filler, Braille blank, soft hyphen, Kangxi `U+2F08`, fenced blocks, cross-line splits, and `**` splits); `2100\n%` remains clean.
- **Negative Optimization / Regression / Caveat**: Updating the spec required changing the prior fenced-block expectation in `banned_terms_config_pos_neg_missing_mutation_and_validation`; documentation quoting a literal owner-banned term inside a code fence is now flagged intentionally.
- **Enforced By**: `coo/rust/pure-reply-lint/src/lib.rs:load_banned_terms_from_checked_mode`, `normalize_text`, `compact_for_banned_scan`, `round2_evasion_whitespace_combining_kangxi_fenced_and_crossline`, `ops-eval.py:c_reply_lint_normalization`.

### 2026-12-29 — Recurse into shell substitutions/subshells before `SAFE_REGEX_VERBS` exemption
- **Decision / Change**: Add `_extract_nested_shells` in `pre-tool-guard.py` to extract and recursively check `$(...)`, backticks, `<(...)`, `>(...)`, and command-position subshells `(...)` (up to `depth > 2`, fail-closed). Also handle `env -u/-C/--chdir/-S`, `nft --file=`, `pushd`, Node `fs` write/unlink verbs, `awk -i inplace`, `busctl` unit mutations, `PURE_BANNED_TERMS_FILE=`, and `os.getcwd()` fallback in `apply_patch`.
- **Trade-off & Why**: Rejected disabling `SAFE_REGEX_VERBS` entirely because quoting literal warnings inside `pure-discord send '...'`, `grep`, or `git log -S` would cause constant false positives. Single-quoted strings stay exempt inside `_extract_nested_shells` while unquoted and double-quoted substitutions always execute and are inspected.
- **Observed Positive Effect**: `pre-tool-guard.py --selftest` passes `bypass_deny=39 fp_allow=4` (all Round-2 bypasses caught, all 4 FP allows preserved).
- **Negative Optimization / Regression / Caveat**: **Round-1 regression caught in Round-2 audit**: Round 1 added `SAFE_REGEX_VERBS` to fix false positives, which accidentally skipped `blocked_bash_regexes` for `echo $(...)`, `pure-discord send $(...)`, and `grep foo <(...)`. Also guards agent `PreToolUse` calls only — direct human/root shells outside agent harnesses remain an OS permission boundary.
- **Enforced By**: `coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py:_extract_nested_shells`, `_strip_cmd_wrappers_ex`, `ops-eval.py:c_pre_tool_guard_hardening`.

### 2026-12-29 — Cap `alert-waivers.json` horizon to `<= 365` days and default `levels` to `["warn"]`
- **Decision / Change**: Require ISO `expires_at` within `MAX_WAIVER_HORIZON_DAYS = 365` of today (UTC) in `pure-alert-poller`, rejecting far-future dates such as `2099-12-31` (fail-open with warning). Keep omitted `levels` scoped strictly to `["warn"]`.
- **Trade-off & Why**: Rejected trusting arbitrary future dates because `2099-12-31` acts as a permanent mute, and rejected waiving all severities by default so critical thermal/hardware faults (`critical`/`bad`/`error`) never vanish silently. Extracted `parse_alert_waivers_json_with_today` so unit tests remain deterministic instead of drifting with wall-clock time.
- **Observed Positive Effect**: `pure-alert-poller` `4/4` unit tests pass (`today+365d` accepted; `today+366d` and `2099-12-31` rejected with explicit warnings).
- **Negative Optimization / Regression / Caveat**: Legitimate multi-year hardware quirks must be renewed annually; horizon uses host UTC date.
- **Enforced By**: `coo/rust/pure-alert-poller/src/lib.rs:MAX_WAIVER_HORIZON_DAYS`, `parse_alert_waivers_json_with_today`, `alert_waivers_level_scoping_and_required_expiry`.

### 2026-12-29 — Route `pure-reflect` output to `docs/INSIGHTS.local.md` (on-demand)
- **Decision / Change**: Change `default_insights_path()` from `rules/INSIGHTS.local.md` to `docs/INSIGHTS.local.md`.
- **Trade-off & Why**: Rejected keeping reflections in always-loaded `rules/` because accumulated operational reflections bloated every prompt and duplicated guidance already codified in guards.
- **Observed Positive Effect**: `pure-reflect` `4/4` unit tests pass; local duplicate `rules/INSIGHTS.local.md` merged into `docs/INSIGHTS.local.md` (`0600`) and removed.
- **Negative Optimization / Regression / Caveat**: **Past negative optimization**: writing to `rules/` silently increased baseline prompt size over time. Now agents must read `docs/INSIGHTS.local.md` on demand when reviewing lessons.
- **Enforced By**: `coo/rust/pure-reflect/src/lib.rs:default_insights_path`, `default_insights_path_targets_docs_not_rules`.

### 2026-12-29 — Scan all `/proc/*/exe` under `~/.local/bin/` in `pure-hub --doctor`
- **Decision / Change**: Replace the hardcoded 8-binary allowlist in `check_running_exe_deleted` with a prefix scan of every `/proc/*/exe` symlink under `~/.local/bin/`.
- **Trade-off & Why**: Rejected maintaining a manual binary list because every new tool (`agy`, `pure-watch`, `chief-guard`) silently slipped past stale-process checks.
- **Observed Positive Effect**: `pure-hub` `6/6` unit tests pass; doctor now truthfully surfaces live un-restarted `~/.local/bin/` binaries including `agy`.
- **Negative Optimization / Regression / Caveat**: May emit `[WARN]` for long-lived interactive sessions intentionally left un-restarted after an install; does not auto-kill processes.
- **Enforced By**: `coo/rust/pure-hub/src/doctor.rs:check_running_exe_deleted`, `running_exe_deleted_check_flags_stale_only`.

### 2026-12-29 — Out-of-git `~/.config/pure/*.json` with sanitized `examples/` + onboarding guides
- **Decision / Change**: Keep host-specific guard configs strictly out of git (`~/.config/pure/`, `0600`) and ship zero-secret starter templates under `examples/` plus plain-language `docs/GUARD-SETUP.md` and `docs/GUARD-SETUP.zh-TW.md`.
- **Trade-off & Why**: Rejected checking live host configs into git (secret/IP/topology leak risk) and rejected leaving schemas undocumented (poor onboarding for new users and future agents).
- **Observed Positive Effect**: Public repo stays `pure hygiene` clean while exposing valid, copy-pasteable JSON schemas for all 4 guard layers plus Claude Code and Codex hooks.
- **Negative Optimization / Regression / Caveat**: Example files are static snapshots; any schema change in Rust/Python must update `examples/` in lockstep.
- **Enforced By**: `examples/pure/*.example.json`, `examples/hooks/*.example.json`, `docs/GUARD-SETUP.md`, `docs/GUARD-SETUP.zh-TW.md`, `pure hygiene`.

### 2026-12-29 — What we deliberately did NOT copy from `@poteto/noodle`
- **Decision / Change**: Keep `pure` as a single-writer suckless Unix harness (Rust std/zero-crate + Python stdlib + JSONL + `flock` + `tmux` + systemd timers) instead of adopting `@poteto/noodle`-style heavy orchestration.
- **Trade-off & Why**: Explicitly rejected (1) 4x parallel blind builders (merge thrash and review bottleneck), (2) 3-OS VM merge queues (heavy infra cost for a lean repo), (3) blanket TLA+/Lean formalization beyond the compact BFS model checker already in `pure-fsm`, and (4) automated LLM A/B CI on small markdown tweaks (non-deterministic cost and noise).
- **Observed Positive Effect**: Full `ops-eval.py` suite runs in ~2–3 seconds with zero network calls, zero third-party runtime dependencies, and deterministic pass/fail signals.
- **Negative Optimization / Regression / Caveat**: Cross-OS bugs outside local Linux/macOS harnesses and semantic policy violations remain bounded by targeted tests and human review rather than automated VM fleets or LLM judges.
- **Enforced By**: `coo/scripts/ops-eval.py`, `coo/rust/pure-fsm`, `coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md`.

### 2026-12-31 — Pin Chief of Staff model explicitly in `chief-guard`
- **Decision / Change**: Always pass `--model <resolved_model>` from both Rust `pure-guard` (`chief-guard`) and legacy bash `coo/debian/chief-guard` on every boot (`-i`) and resume (`--conversation` / `--continue`) launch for both `agy-safe` and raw `agy`, defaulting to `gemini-4-neon-xhigh` (`DEFAULT_CHIEF_MODEL`). Resolution follows strict precedence (`--model` > `CHIEF_GUARD_MODEL` > `CHIEF_MODEL` > `~/.config/pure/chief-model` via `CHIEF_GUARD_MODEL_FILE` > default), re-resolving on every supervisor loop iteration with `O_NOFOLLOW | O_NONBLOCK`, regular-file verification, a `256`-byte read cap, `#` comment skipping, and option-injection rejection (`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`).
- **Trade-off & Why**: Rejected relying on `~/.gemini/antigravity-cli/settings.json` because global CLI settings are shared with ad-hoc sessions and weaker fallback defaults, allowing Chief restarts to silently downgrade models. Also rejected trusting raw env/file strings without validation because leading-dash payloads could inject CLI flags into `agy-safe`/`agy`. Trade-off: overriding Chief's default model requires editing `~/.config/pure/chief-model` (takes effect on next restart without recompile), setting `CHIEF_GUARD_MODEL`/`CHIEF_MODEL`, or passing `--model`.
- **Observed Positive Effect**: `pure-guard` passes `14/14` Rust tests (`8/8` in `w8_chief_model_pinning.rs` covering precedence, CRLF/comment parsing, symlink/FIFO/directory/oversize refusal, option-injection rejection, CLI exit-2 errors, and live config hot-reload), `clippy --all-targets -- -D warnings` is clean, and `test_w2d_scripts_plists_units.py` passes `17/17` including bash parity checks.
- **Negative Optimization / Regression / Caveat**: If upstream renames or deprecates `gemini-4-neon-xhigh`, operators must update `~/.config/pure/chief-model` or `DEFAULT_CHIEF_MODEL` because `chief-guard` intentionally overrides weaker `settings.json` defaults rather than falling back to them.
- **Enforced By**: `coo/rust/pure-guard/src/lib.rs:DEFAULT_CHIEF_MODEL`, `is_valid_model_id`, `read_configured_model`, `resolve_chief_model`, `build_child_args`, `coo/rust/pure-guard/src/main.rs`, `coo/rust/pure-guard/tests/w8_chief_model_pinning.rs`, `coo/debian/chief-guard`, `coo/scripts/test_w2d_scripts_plists_units.py:TestChiefGuardModelPinning`.

### 2026-12-31 — Require explicit YAML `trigger:` frontmatter on non-`AGENTS.md` plugin rules
- **Decision / Change**: Add YAML frontmatter (`trigger: always_on` + `description`) to `coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example`, set local standing overlays (`OWNER.local.md`, `VOICE.local.md`) to `trigger: always_on`, and set local on-demand reference/TODO files (`DOCS.local.md`, `TODO.local.md`) to `trigger: manual`, enforced by unit tests and local `ops-eval.py` invariants.
- **Trade-off & Why**: Antigravity loads `AGENTS.md` automatically by filename convention, whereas non-`AGENTS.md` plugin rule files without YAML `trigger:` frontmatter are skipped from `<user_rules>` across turns and compaction cycles. Rejected setting every local rule file to `always_on` (bloats every prompt with reference indexes and TODO lists) and rejected folding local overlays into public `AGENTS.md` (breaks public/private separation).
- **Observed Positive Effect**: `agy plugin validate ~/.gemini/config/plugins/syuan-core --json` exits 0 with `"rules": 5` and 0 errors; live `agy --print` verifies `<user_rules>` automatically loads `AGENTS.md`, `OWNER.local.md`, `VOICE.local.md`, and project `AGENTS.md`; `test_w2d_scripts_plists_units.py` (`TestPluginRuleFrontmatter`) locks all non-`AGENTS.md` files under `coo/gemini/plugins/syuan-core/rules/` (including `VOICE.local.md.example`), rejects duplicate keys/BOM/malformed frontmatter, and validates allowed trigger values (`always_on`, `model_decision`, `glob`, `manual`).
- **Negative Optimization / Regression / Caveat**: New non-`AGENTS.md` rule files added under `rules/` without YAML `trigger:` frontmatter will still be silently omitted until declared; public CI enforces tracked `rules/` templates while out-of-git local `*.local.md` files rely on `~/.config/pure/eval-targets.json` (`ops-eval.py`).
- **Enforced By**: `coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example`, `coo/scripts/test_w2d_scripts_plists_units.py:TestPluginRuleFrontmatter`, `~/.config/pure/eval-targets.json` (`owner-local-always-on`, `voice-local-always-on`, `docs-local-manual`, `todo-local-manual`, `syuan-core-plugin-valid`, `mode-chief-model`).

### 2026-12-31 — Enforce anti-AI-cliché guard (`ai_cliche`) in `pure-reply-lint`
- **Decision / Change**: Add a dedicated `"ai_cliche"` lint category and actionable `fix_hint` in `coo/rust/pure-reply-lint/src/lib.rs` (automatically inherited by `pure-discord`'s embedded fail-closed gate and `pre-tool-guard.py`), enforcing three zero-dependency checks on non-fenced, inline-code-stripped, normalized, URL-stripped (`http://`/`https://`/`file://`, terminating on whitespace, ASCII closers, and fullwidth CJK closing/clause delimiters) lines: (1) paired AI-template constructions (`具備將…轉化為…` gap `<= 24`, `不是…而是…` gap `<= 24`, `無論…皆…` gap `<= 20`) within a single CJK clause (split on `。！？；\n`) after whitespace/`Cf`/Kangxi compaction, (2) standalone corporate-assistant clichés (`溫馨提醒`, `貼心提醒`) in `RULES`, and (3) short (`<= 40` compact non-whitespace chars post-`strip_whitespace_and_cf`) parenthetical asides extracted via three O(n) UTF-8-safe stack passes (unified LIFO, strict fullwidth `（...）`, strict halfwidth `(...)`) containing 10 patronizing/lecturing cues (`別擔心`, `不用擔心`, `這很正常`, `沒關係`, `小提醒`, `白話來說`, `簡單來說`, `換句話說`, `意思就是`, `也就是說`).
- **Trade-off & Why**: Rejected blanket substring bans on words like `不是`, `而是`, `沒關係`, or `簡單來說` because they appear routinely in direct technical prose; scoping paired templates to bounded same-clause gaps and scoping patronizing cues strictly to short parentheticals preserves zero false positives on technical parentheticals (e.g. `（預設 Gemini Neon (XHigh)）`, `（58/58 PASS）`, `（原因：timeout 3s）`), single-half clauses, cross-sentence splits, bare `http`/`https`/`file` URLs, and backticked/fenced examples. Computed `strip_urls(&cleaned)` once per non-fenced line for `RULES`, `ai_cliche`, and `simplified_chinese` so bare URLs never false-positive while fullwidth CJK delimiters terminate URLs before trailing prose. Replaced single-stack paren truncation with three deduplicated stack passes so stray opposite-width delimiters (e.g. `（a) 別擔心）`) cannot bypass detection, and measured the 40-char cap on compacted chars so space-padding cannot evade it. Kept `ops-eval.py:c_reply_lint_style` decoupled from `ai_cliche` prior to release binary deployment so pre-deploy `ops-eval.py` stays green while `reply-lint --selftest` exercises all three sub-checks directly.
- **Observed Positive Effect**: `pure-reply-lint` passes `20/20` tests (`11` unit + `9` integration in `tests/w8_ai_cliche_guard.rs` covering positive TC prose, technical parentheticals, bare `http`/`https`/`file` URLs, fullwidth CJK URL delimiters, negative pairs/standalone/parentheticals, overlapping prefixes, multi-pair lines, CJK-space/space-padding/zero-width/combining/Kangxi evasions, stray opposite-width delimiters, exact gap/length boundaries, nested/unclosed/4-byte UTF-8 safety, and CLI stdin), `pure-discord` passes `156/156` tests with 0 template false positives, `clippy --all-targets -- -D warnings` is clean, and disabling `find_patronizing_parentheticals` empirically fails 2 unit + 4 integration tests.
- **Negative Optimization / Regression / Caveat**: Cross-line paired clichés split across a newline or parenthetical asides exceeding `40` compact chars are intentionally not flagged to keep false positives at zero; changing `pure-reply-lint` rules requires rebuilding and installing `~/.local/bin/reply-lint` and `~/.local/bin/pure-discord` to take effect live.
- **Enforced By**: `coo/rust/pure-reply-lint/src/lib.rs:RULES`, `AI_TEMPLATE_PAIRS`, `PATRONIZING_PAREN_CUES`, `strip_urls`, `find_ai_template_pairs`, `extract_parenthetical_spans`, `find_patronizing_parentheticals`, `fix_hint`, `run_selftest`, `coo/rust/pure-reply-lint/tests/w8_ai_cliche_guard.rs`, `coo/rust/pure-discord/src/main.rs:evaluate_embedded_reply_lint`.
