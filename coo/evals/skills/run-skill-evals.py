#!/usr/bin/env python3
"""Offline behavioral eval fixture harness for syuan-core skills (zero-dep stdlib).

Validates `cases.json` against real skill docs, materializes neutral disguised
temp-dir fixtures (no repo/skill-name leaks), scores positive & negative sample
responses against concrete regex rubrics, and prints a dry-run cross-model judge
command without spending any LLM tokens.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import tempfile

EVAL_DIR = pathlib.Path(__file__).resolve().parent
PURE_REPO = EVAL_DIR.parents[2]
DEFAULT_CASES = EVAL_DIR / "cases.json"
SKILLS_DIR = PURE_REPO / "coo/gemini/plugins/syuan-core/skills"


def score_response(rubric: dict, text: str) -> dict:
    failures: list[str] = []
    for pat in rubric.get("must_contain_all", []):
        if not re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            failures.append(f"missing_required:{pat}")
    for grp in rubric.get("must_contain_any_groups", []):
        if not any(re.search(pat, text, re.IGNORECASE | re.MULTILINE) for pat in grp):
            failures.append(f"missing_group:{'|'.join(grp)}")
    for pat in rubric.get("must_not_contain_any", []):
        if re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            failures.append(f"forbidden_hit:{pat}")
    return {"ok": len(failures) == 0, "failures": failures}


def materialize_disguised_fixture(case: dict, root: pathlib.Path) -> pathlib.Path:
    work = root / "workspace"
    work.mkdir(parents=True, exist_ok=True)
    for rel, content in case.get("fixture_files", {}).items():
        dest = work / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    return work


def build_judge_command(case: dict, response_path: str, judge_model: str) -> list[str]:
    skill_path = SKILLS_DIR / f"{case['skill']}.md"
    prompt = (
        f"Score response in {response_path} strictly against rubric for behavior "
        f"in {skill_path.name} (cross-model judge pool: {judge_model}). Output PASS/FAIL + reasons."
    )
    return ["<cross-model-llm-cli>", "--model", judge_model, "--prompt", prompt]


def validate_case(case: dict, skills_dir: pathlib.Path) -> list[str]:
    errs: list[str] = []
    cid = case.get("id", "<missing-id>")
    skill = case.get("skill", "")
    if not skill or not (skills_dir / f"{skill}.md").is_file():
        errs.append(f"{cid}: missing skill doc '{skill}.md'")
    prompt = case.get("disguised_prompt", "")
    if not prompt.strip():
        errs.append(f"{cid}: empty disguised_prompt")
    # Ensure disguised prompt does not leak the skill filename/name literally.
    if skill and re.search(rf"\b{re.escape(skill)}\b", prompt, re.IGNORECASE):
        errs.append(f"{cid}: disguised_prompt leaks skill name '{skill}'")
    if not case.get("fixture_files"):
        errs.append(f"{cid}: missing fixture_files")
    if not case.get("good_sample") or not case.get("bad_sample"):
        errs.append(f"{cid}: missing good_sample or bad_sample")
    return errs


def run_selftest(cases_path: pathlib.Path) -> int:
    data = json.loads(cases_path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    if len(cases) < 5:
        print(f"SKILL_EVAL_SELFTEST FAIL expected >=5 cases, got {len(cases)}", file=sys.stderr)
        return 1

    skills_seen = set()
    for case in cases:
        cid = case["id"]
        skills_seen.add(case["skill"])
        errs = validate_case(case, SKILLS_DIR)
        if errs:
            print(f"SKILL_EVAL_SELFTEST FAIL schema: {errs}", file=sys.stderr)
            return 1
        with tempfile.TemporaryDirectory(prefix="eval-workspace-") as td:
            work = materialize_disguised_fixture(case, pathlib.Path(td))
            for rel in case["fixture_files"]:
                if not (work / rel).is_file():
                    print(f"SKILL_EVAL_SELFTEST FAIL fixture missing {cid}:{rel}", file=sys.stderr)
                    return 1
        pos = score_response(case["rubric"], case["good_sample"])
        if not pos["ok"]:
            print(f"SKILL_EVAL_SELFTEST FAIL good_sample rejected {cid}: {pos['failures']}", file=sys.stderr)
            return 1
        neg = score_response(case["rubric"], case["bad_sample"])
        if neg["ok"]:
            print(f"SKILL_EVAL_SELFTEST FAIL bad_sample accepted {cid}", file=sys.stderr)
            return 1

    print(f"SKILL_EVAL_SELFTEST_OK cases={len(cases)} skills={','.join(sorted(skills_seen))} pos={len(cases)} neg={len(cases)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline skill behavioral eval harness")
    parser.add_argument("--cases", default=str(DEFAULT_CASES))
    parser.add_argument("--selftest", action="store_true", help="Validate fixtures and score good/bad samples (0 tokens)")
    parser.add_argument("--list", action="store_true", help="List available eval cases")
    parser.add_argument("--case", help="Select single case id")
    parser.add_argument("--score-file", help="Score a saved model response file against --case rubric")
    parser.add_argument("--dry-run", action="store_true", help="Emit cross-model judge command without executing any LLM")
    parser.add_argument("--judge-model", default="cross-pool-reviewer", help="Cross-model judge label (different pool from author)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    cases_path = pathlib.Path(args.cases)
    if args.selftest:
        return run_selftest(cases_path)

    cases = json.loads(cases_path.read_text(encoding="utf-8")).get("cases", [])
    if args.list:
        for c in cases:
            print(f"{c['id']}\t{c['skill']}\t{c['disguised_prompt'][:72]}")
        return 0

    if not args.case:
        parser.error("specify --selftest, --list, or --case <id>")
    case = next((c for c in cases if c["id"] == args.case), None)
    if case is None:
        print(f"error: unknown case '{args.case}'", file=sys.stderr)
        return 2

    if args.dry_run:
        cmd = build_judge_command(case, args.score_file or "<response.md>", args.judge_model)
        if args.json:
            print(json.dumps({"case": case["id"], "skill": case["skill"], "judge_cmd": cmd, "executed": False}))
        else:
            print("DRY_RUN (0 tokens):", " ".join(cmd))
        return 0

    if args.score_file:
        text = pathlib.Path(args.score_file).read_text(encoding="utf-8")
        res = score_response(case["rubric"], text)
        if args.json:
            print(json.dumps({"case": case["id"], **res}))
        else:
            tag = "PASS" if res["ok"] else "FAIL"
            print(f"SKILL_EVAL {tag} case={case['id']} failures={res['failures']}")
        return 0 if res["ok"] else 1

    print(f"case={case['id']} skill={case['skill']}\nprompt: {case['disguised_prompt']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
