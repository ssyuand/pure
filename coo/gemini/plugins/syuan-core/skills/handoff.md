# Handoff — Anti-Staleness Session Handoff

Zero-dependency playbook for transferring work cleanly across sessions, agents, or contexts without carrying stale assumptions.

## Anti-Staleness Rules
1. **Timestamp every handoff** with an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
2. **Mark it as a point-in-time snapshot.** Branches move, services restart, and files change after handoff.
3. **Pointers over duplication.** Reference exact file paths, symbols, commit SHAs, and commands instead of pasting large logs, diffs, or full files.
4. **Verify live state before acting.** The receiving agent must re-check `git status -sb`, `HEAD`, and any referenced PIDs, ports, or services before editing or deploying.
5. **No sensitive data.** Never include credentials, tokens, private IPs, or personal identifiers.

## Template
```markdown
# Handoff — <short task title>

> **Snapshot:** `YYYY-MM-DDTHH:MM:SSZ` — point-in-time state only. Re-verify live `git status`, `HEAD`, PIDs, and services before acting.

## Objective & Done Criteria
- Goal: <1 line>
- Done when: <observable acceptance criteria>

## Pointers (No Pasted Blobs)
- Repo / branch / HEAD: `<path>` (`<branch>` @ `<sha>`)
- Key files / symbols: `path/to/file.py#symbol`
- Dirty / untracked files: `<list or "clean">`
- Logs / artifacts / issues: `<path or URL>`

## Verified State (Observed Only)
- `<command>` → `<exit code / key metric>`
- Unknown / unverified items: `[UNKNOWN]`

## Open Decisions & Blockers
- `<item>` — owner / impact

## First Next Action
- `<single concrete runnable command or decision>`

## Re-grounding Checklist (Run First)
- [ ] `git status -sb && git rev-parse --short HEAD`
- [ ] Check referenced services / PIDs / locks are still in the expected state
```
