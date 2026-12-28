#!/usr/bin/env python3
"""Unit & mutation tests for skill eval source_hash fixture lock (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

EVAL_DIR = pathlib.Path(__file__).resolve().parent
SCRIPT = EVAL_DIR / "run-skill-evals.py"
LIVE_CASES = EVAL_DIR / "cases.json"
LIVE_SKILLS = EVAL_DIR.parents[2] / "coo/gemini/plugins/syuan-core/skills"


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        text=True,
        capture_output=True,
        timeout=15,
    )


def make_fixture_case(skill_name: str, source_hash: str | None) -> dict:
    case: dict = {
        "id": f"case-{skill_name}",
        "skill": skill_name,
        "disguised_prompt": "Investigate why config parsing fails on zero input.",
        "fixture_files": {"cfg.py": "x = 1\n"},
        "rubric": {
            "must_contain_all": ["ok"],
            "must_contain_any_groups": [],
            "must_not_contain_any": ["bad"],
        },
        "good_sample": "ok result",
        "bad_sample": "bad result",
    }
    if source_hash is not None:
        case["source_hash"] = source_hash
    return case


class TestSourceHashLock(unittest.TestCase):
    def test_live_cases_hashes_match(self) -> None:
        res = run_cli("--check-hashes")
        self.assertEqual(res.returncode, 0, msg=f"stdout={res.stdout!r} stderr={res.stderr!r}")
        self.assertIn("SKILL_EVAL_HASHES_OK", res.stdout)

    def test_matching_hash_passes_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="skill-hash-pos-") as td:
            root = pathlib.Path(td)
            skills_dir = root / "skills"
            skills_dir.mkdir()
            skill_md = skills_dir / "alpha.md"
            skill_md.write_text("# Alpha\nRule 1.\n", encoding="utf-8")
            cases_file = root / "cases.json"
            cases_file.write_text(
                json.dumps({"version": 1, "cases": [make_fixture_case("alpha", sha256_file(skill_md))]}),
                encoding="utf-8",
            )
            res = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--check-hashes")
            self.assertEqual(res.returncode, 0, msg=f"stdout={res.stdout!r} stderr={res.stderr!r}")
            self.assertIn("SKILL_EVAL_HASHES_OK cases=1", res.stdout)

    def test_tampered_hash_fails_nonzero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="skill-hash-neg-tamper-") as td:
            root = pathlib.Path(td)
            skills_dir = root / "skills"
            skills_dir.mkdir()
            skill_md = skills_dir / "alpha.md"
            skill_md.write_text("# Alpha\nRule 1.\n", encoding="utf-8")
            bad_hash = "0" * 64
            self.assertNotEqual(bad_hash, sha256_file(skill_md))
            cases_file = root / "cases.json"
            cases_file.write_text(
                json.dumps({"version": 1, "cases": [make_fixture_case("alpha", bad_hash)]}),
                encoding="utf-8",
            )
            res = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--check-hashes")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("source_hash_drift", res.stderr)

    def test_missing_hash_fails_nonzero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="skill-hash-neg-missing-") as td:
            root = pathlib.Path(td)
            skills_dir = root / "skills"
            skills_dir.mkdir()
            (skills_dir / "alpha.md").write_text("# Alpha\nRule 1.\n", encoding="utf-8")
            cases_file = root / "cases.json"
            cases_file.write_text(
                json.dumps({"version": 1, "cases": [make_fixture_case("alpha", None)]}),
                encoding="utf-8",
            )
            res = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--check-hashes")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("missing_source_hash", res.stderr)

    def test_mutation_skill_edit_caught_and_record_restores(self) -> None:
        with tempfile.TemporaryDirectory(prefix="skill-hash-mut-") as td:
            root = pathlib.Path(td)
            skills_dir = root / "skills"
            shutil.copytree(LIVE_SKILLS, skills_dir)
            cases_file = root / "cases.json"
            shutil.copy2(LIVE_CASES, cases_file)

            r_ok = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--check-hashes")
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)

            target = skills_dir / "review.md"
            before = sha256_file(target)
            target.write_text(target.read_text(encoding="utf-8") + "\n<!-- drifted -->\n", encoding="utf-8")
            after = sha256_file(target)
            self.assertNotEqual(before, after, msg="mutation was a no-op")

            r_drift = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--check-hashes")
            self.assertNotEqual(r_drift.returncode, 0)
            self.assertIn("source_hash_drift", r_drift.stderr)
            self.assertIn("review", r_drift.stderr)

            r_st_drift = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--selftest")
            self.assertNotEqual(r_st_drift.returncode, 0)
            self.assertIn("source_hash_drift", r_st_drift.stderr)

            r_rec = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--record-hashes")
            self.assertEqual(r_rec.returncode, 0, msg=r_rec.stderr)

            r_restored = run_cli("--cases", str(cases_file), "--skills-dir", str(skills_dir), "--check-hashes")
            self.assertEqual(r_restored.returncode, 0, msg=r_restored.stderr)


if __name__ == "__main__":
    unittest.main()
