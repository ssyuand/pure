# Diagnose — Evidence-First Bug Diagnosis

Zero-dependency playbook for debugging non-trivial failures without shotgun edits or false-green tests.

## Phase 1 — Hard Gate (Reproduce First)
Before forming root-cause theories or editing production code:
- Name **one exact command you have already run** that fails on the bug (exit code, assertion, log line, or diff).
- Record the exact observed failure output.
- If the failure does not reproduce yet, stop theorizing and add scoped evidence collection until it does.

## Phase 2 — Isolate Root Cause
- Narrow the failing boundary (input, commit, layer, or config) via minimal repro or binary search.
- Tag every temporary instrumentation line or print statement with `[DEBUG-<tag>]` (for example `[DEBUG-auth42]`).
- Trace the real runtime path and data shape — never assume a field, flag, or state exists without observing it.

## Phase 3 — Minimal Fix + Dual Regression Tests
- Fix the root cause cleanly with the smallest surgical diff.
- Add or run both:
  1. **Positive test:** valid case passes with exact observed output.
  2. **Negative test:** the original failing/tampered/edge case is explicitly rejected.

## Phase 4 — Mutation Sanity Check
Prove every negative test actually tests what it claims:
- Verify the test's injected fault, revert, or tampered input **actually changed state** (check `git diff`, file hash/byte delta, or an explicit nonzero assertion).
- A silent no-op (wrong path, unmatched regex, unapplied patch, skipped test) must never pass as a valid red/green proof.

## Phase 5 — Cleanup & Verify
- Run `grep -rn '\[DEBUG-' .` (scoped to touched repos/paths) and confirm **zero remaining hits**.
- Remove any temporary repro files and run the full relevant test suite.
- Confirm `git status` contains only intended changes.

## Turn-In Format
- **Repro command (before → after):** `<cmd>` (`FAIL` → `PASS`)
- **Root cause:** one-to-two factual sentences with `file:line`
- **Fix & tests:** exact files changed + positive/negative results
- **Mutation check:** how the fault mutation was confirmed non-noop
- **Cleanup:** `[DEBUG-` grep hit count = `0`, temp files removed
