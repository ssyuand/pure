# Diagnose — Evidence-First Bug Diagnosis

Zero-dependency playbook for debugging non-trivial failures without shotgun edits or false-green tests.

## Phase 1 — Hard Gate (Reproduce First)
Before forming root-cause theories or editing production code:
- Run `pure-adr lookup <symptom>` (or `pure-adr context --path <file>`) first when the repo tracks `docs/adr/` or `SYMPTOM-MAP.md` so known root causes, rejected alternatives, caveats, and rollback steps surface immediately.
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

## Benchmark Gate (7 Questions — Perf / Latency / Bandwidth Claims)
Before reporting any speed, latency, throughput, or bandwidth win/loss, answer all 7 with evidence:
1. **Limiter:** what caps the path (CPU, I/O, lock, network, queue)?
2. **Tuning parity:** identical flags, build mode, and prod-like config on both sides?
3. **Physical limits:** plausible against hardware, RTT, or link ceilings?
4. **Error count:** printed alongside timing (`errors=0` or explicit rate)?
5. **Alternating runs:** `>=5` alternating `A,B,A,B` pairs, reporting median + min–max range?
6. **E2E share:** fraction of real end-to-end latency covered by this region?
7. **Timed work:** real work actually ran inside the timed region (no cache hit, lazy skip, or DCE)?

## Turn-In Format
- **Repro command (before → after):** `<cmd>` (`FAIL` → `PASS`)
- **Root cause:** one-to-two factual sentences with `file:line`
- **Fix & tests:** exact files changed + positive/negative results
- **Mutation check:** how the fault mutation was confirmed non-noop
- **Cleanup:** `[DEBUG-` grep hit count = `0`, temp files removed
- **Benchmark gate (if perf):** 7/7 answered with median (range) and `errors=N`
