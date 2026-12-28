"""Read-only cross-repo patrol workflow for agy `run_workflow`.

Pass `Args={"repos": [{"name": "repo-a", "path": "/abs/path", "public": true}, ...]}`
(or load your private list from `~/.config/pure/patrol-repos.json` before invoking).
Defaults to inspecting the current workspace only — zero private repo names hardcoded.

Strictly read-only: agents inspect git status, recent commits, test/eval health,
and secret/private-IP hygiene without modifying files or restarting services.
"""

import json
import os
import pathlib

CONFIG_PATH = pathlib.Path.home() / ".config/pure/patrol-repos.json"

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "repo": {"type": "string"},
        "head": {"type": "string"},
        "dirty": {"type": "boolean"},
        "hygiene_ok": {"type": "boolean"},
        "findings": {"type": "array", "items": {"type": "string"}},
        "status": {"type": "string", "enum": ["OK", "WARN", "BLOCKED"]},
    },
    "required": ["repo", "head", "dirty", "hygiene_ok", "findings", "status"],
}


def load_repos():
    raw_args = args if isinstance(args, dict) else {}
    if raw_args.get("repos"):
        return raw_args["repos"]
    if CONFIG_PATH.is_file():
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("repos"):
            return data["repos"]
    if WORKSPACES:
        p = WORKSPACES[0]
        return [{"name": pathlib.Path(p).name, "path": p, "public": False}]
    return []


def build_prompt(entry):
    vis = "PUBLIC (strict zero internal names/IPs/secrets)" if entry.get("public") else "PRIVATE"
    return (
        f"Read-only patrol of repository `{entry['name']}` at `{entry['path']}` ({vis}).\n"
        "DO NOT edit files, commit, push, delete anything, or restart services.\n"
        "Check:\n"
        "1. `git status -sb` and `git log -n 3 --oneline`.\n"
        "2. Secret/private-IP hygiene (run `pure hygiene` if available, else read-only scan).\n"
        "3. Any obvious broken relative links, failed local test command hints, or unpushed commits.\n"
        "Return a concise structured verdict via `finish`."
    )


async def run_patrol(scope):
    phase("Discover")
    repos = load_repos()
    if not repos:
        log("No repositories configured for patrol.")
        return {"repos": [], "ok": 0, "warn": 0, "blocked": 0}
    log(f"Patrolling {len(repos)} repo(s): {[r['name'] for r in repos]}")

    phase("Inspect")
    results = await parallel(
        repos,
        lambda entry: agent(
            build_prompt(entry),
            schema=REPORT_SCHEMA,
            role=f"Patrol {entry['name']}",
            type_name="research",
            model="flash",
        ),
    )

    phase("Aggregate")
    summary = {
        "total": len(results),
        "ok": sum(1 for r in results if r["status"] == "OK"),
        "warn": sum(1 for r in results if r["status"] == "WARN"),
        "blocked": sum(1 for r in results if r["status"] == "BLOCKED"),
        "tokens_total": tokens_used(scope)["total_tokens"],
        "results": results,
    }
    for r in results:
        log(f"[{r['status']}] {r['repo']} ({r['head']}) dirty={r['dirty']} findings={len(r['findings'])}")
    return summary


max_tokens = int((args or {}).get("max_tokens", 250000))
max_seconds = int((args or {}).get("max_seconds", 300))
try:
    patrol_summary = await with_budget(
        run_patrol,
        max_tokens=max_tokens,
        max_agents=max(2, len(load_repos()) + 1),
        max_seconds=max_seconds,
    )
    print(json.dumps(patrol_summary, ensure_ascii=False, indent=2))
except BudgetExceeded as exc:
    log(f"Patrol stopped by budget: {exc}")
    raise
