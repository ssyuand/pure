"""Read-only cross-repo patrol workflow for agy `run_workflow`.

Pass `Args={"repos": [{"name": "repo-a", "path": "/abs/path", "public": true}, ...]}`
(or load your private list from `~/.config/pure/patrol-repos.json` before invoking).
Defaults to inspecting the current workspace only — zero private repo names hardcoded.

Strictly read-only: agents inspect git status, recent commits, live repro checks
on HEAD (`ops-eval.py --ci`, `pure-discord health --json` where applicable),
and secret/private-IP hygiene without modifying files or restarting services.
"""

import json
import os
import pathlib
import subprocess

CONFIG_PATH = pathlib.Path.home() / ".config/pure/patrol-repos.json"

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "repo": {"type": "string"},
        "head": {"type": "string"},
        "dirty": {"type": "boolean"},
        "hygiene_ok": {"type": "boolean"},
        "verdict": {"type": "string", "enum": ["clean_on_head", "active_failure", "unverified"]},
        "repro_checks": {"type": "array", "items": {"type": "string"}},
        "findings": {"type": "array", "items": {"type": "string"}},
        "status": {"type": "string", "enum": ["OK", "WARN", "BLOCKED"]},
    },
    "required": ["repo", "head", "dirty", "hygiene_ok", "verdict", "repro_checks", "findings", "status"],
}


def run_readonly_live_probes():
    """Run fast, strictly read-only host probes to classify clean_on_head vs active_failure."""
    probes = []
    home = pathlib.Path.home()
    eval_script = home / "pure/coo/scripts/ops-eval.py"
    if eval_script.is_file():
        r = subprocess.run(
            ["python3", str(eval_script), "--ci"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        summary = (r.stdout.strip().splitlines() or ["no_output"])[-1]
        probes.append({"probe": "ops-eval --ci", "ok": r.returncode == 0, "summary": summary[:160]})
    discord_bin = home / ".local/bin/pure-discord"
    if discord_bin.is_file():
        r = subprocess.run(
            [str(discord_bin), "health", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        ok = False
        summary = f"rc={r.returncode}"
        try:
            data = json.loads(r.stdout)
            ok = not bool(data.get("deaf", False)) and data.get("state") == "READY"
            summary = f"state={data.get('state')} listener_alive={data.get('listener_alive')} deaf={data.get('deaf')}"
        except Exception:
            summary = (r.stdout or r.stderr).strip()[:120]
        probes.append({"probe": "pure-discord health", "ok": ok, "summary": summary})
    return probes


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
        "3. Repro-on-HEAD verification (read-only): if this repo has `coo/scripts/ops-eval.py`, run `python3 coo/scripts/ops-eval.py --ci`; "
        "otherwise run any existing fast read-only check/selftest (no writes, no network mutations).\n"
        "4. Classify `verdict` as `clean_on_head` (all checks green on HEAD), `active_failure` (concrete failing check/repro command), "
        "or `unverified` (no runnable read-only check). List exact commands in `repro_checks`.\n"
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
    live_probes = run_readonly_live_probes()
    live_ok = all(p["ok"] for p in live_probes) if live_probes else True
    summary = {
        "total": len(results),
        "ok": sum(1 for r in results if r["status"] == "OK"),
        "warn": sum(1 for r in results if r["status"] == "WARN"),
        "blocked": sum(1 for r in results if r["status"] == "BLOCKED"),
        "live_probes_ok": live_ok,
        "live_probes": live_probes,
        "tokens_total": tokens_used(scope)["total_tokens"],
        "results": results,
    }
    for p in live_probes:
        log(f"[PROBE:{'OK' if p['ok'] else 'FAIL'}] {p['probe']}: {p['summary']}")
    for r in results:
        log(f"[{r['status']}/{r['verdict']}] {r['repo']} ({r['head']}) dirty={r['dirty']} findings={len(r['findings'])}")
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
