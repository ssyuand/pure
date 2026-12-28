# Deploy Gate — Pre-Flight, Atomic Swap, and Verified Rollback

Zero-dependency playbook for shipping production changes with a proven rollback path.

## 1. Pre-Flight
- Verify clean working tree and that the target commit SHA is committed and pushed to remote.
- Check live traffic, active sessions, and current service health/PIDs before touching production.
- Check blast radius where grep stops: JSON wire formats, DB columns, cross-language readers, and 3 hops downstream.
- Prepare and verify the exact rollback command (previous commit SHA or backup config path) before proceeding.
- Proof Bar minimum: **Rung 4** (ran real code/check) pre-deploy, **Rung 5** (reproduced live) post-flight; drop unverified claims and record them under `Dropped`.

## 2. Execution
- Run a dry-run, syntax check, or config validation rehearsal wherever supported.
- Apply configuration or binary changes via atomic swap (temp file + rename, or clean versioned switch), then reload or restart the target service.
- Do not mix unrelated edits or ad-hoc live patches outside the deployed commit.

## 3. Post-Flight Smoke Check
Run real commands proving both directions:
1. **Positive check:** valid request/path succeeds with expected status, output, and active PID/uptime.
2. **Negative check:** invalid or malformed request/input is explicitly rejected (non-2xx / error / denied).

## 4. Rollback Rule
- If pre-flight mismatches reality, stop immediately and report `blocked`.
- If execution or either smoke check fails, execute the prepared rollback command right away, re-verify the restored service is healthy, and report the exact failing command and resulting state.

## Turn-In Summary
- **Deploy ref:** `<prev-sha>` → `<new-sha>` (clean, pushed)
- **Validation:** dry-run / syntax check output
- **Smoke checks:** positive (`PASS`/`FAIL`) + negative (`PASS`/`FAIL`)
- **Proof rung / Dropped:** Rung 4|5; dropped unverified items (or `none`)
- **State / rollback:** live PID & status (or rollback executed + verified)
