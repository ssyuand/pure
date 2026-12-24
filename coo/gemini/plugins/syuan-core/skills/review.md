# Review — Dual-Axis Unblended Acceptance Review

Zero-dependency playbook for independent diff and verification review before merging, deploying, or closing a task.

## Core Rule — Never Blend Verdicts
Evaluate **Standards** and **Spec** as two separate axes and report **two separate verdicts**. Never average them into a single score or vague "looks good":
- Clean code that misses a requirement → `Standards: PASS`, `Spec: FAIL`.
- Working feature with leaked secrets, untested guard, or dead clutter → `Standards: FAIL`, `Spec: PASS`.

## Axis A — Standards
Check engineering hygiene and maintainability:
- **Scope:** minimal, surgical diff; no unrelated churn or leftover debug probes (`[DEBUG-`).
- **Safety & hygiene:** zero secrets, tokens, private IPs, or personal identifiers; inputs and boundaries validated.
- **Conventions:** matches repository structure, naming, error handling, and docs/state updates.
- **Verification quality:** real commands executed (not code reading alone), covering positive, negative, and mutation sanity checks.
- **Cleanup:** temp files deleted, unused paths removed, clean working tree.

## Axis B — Spec
Check functional fidelity against the task brief:
- **Requirements:** every requested behavior is implemented and evidenced.
- **Invariants:** edge cases, failure modes, and cross-language callers stay intact.
- **Removals:** any deleted feature, phrase, or flag has an explicit "must not exist" regression check.
- **Non-goals:** nothing unrequested was quietly added or silently altered.
- **Real data:** logic matches actual live/fixture schemas (no guessed fields or interpolated fakes).

## Severity Labels
- `BLOCKER` — correctness, security, data-loss, or unmet core spec; blocks acceptance.
- `MAJOR` — missing negative test, fragile edge case, or clear convention violation; fix before merge.
- `MINOR` — small clarity or polish issue; non-blocking if noted.
- `NOTE` — observation or follow-up suggestion; no action required now.

## Output Template
```markdown
## Review Verdict
- **Standards:** PASS | FAIL
- **Spec:** PASS | FAIL

### Findings
- [SEVERITY] [Standards|Spec] `path/to/file:line` — concise finding and concrete fix.

### Verification Evidence
- `<command>` — exact observed result
```
