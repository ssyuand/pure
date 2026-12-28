#!/usr/bin/env python3
"""Test-First Commit Ratchet checker (pure Python stdlib).

Checks a git commit range (`--base <ref> --head <ref>`) to verify that when
implementation files change:
  1. Test files were introduced/updated in an earlier commit than the impl commit
     (`test_commit_before_impl`).
  2. Locked test files are NOT modified in the same commit as implementation
     (`tests_modified_with_impl`) or weakened afterwards (`test_assertions_removed`).
  3. If no test file is touched at all, fails with `no_test_first_commit` unless
     `--allow-no-tests` is explicitly passed.

Note: Rust inline `#[cfg(test)]` blocks inside implementation files are NOT
parsed separately; separate test files (`tests/`, `test_*`, `*_test.*`,
`*.spec.*`, `ops-eval.py`, `check-test-ratchet.py`) are tracked strictly.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

IMPL_EXTS = {".rs", ".py", ".js", ".ts", ".tsx", ".jsx", ".sh", ".go", ".c", ".cpp"}
ASSERT_RE = re.compile(
    r"\bassert\s+(?!\s*$)"
    r"|\b(?:assert_eq|assert_ne|assert)\s*!"
    r"|\bself\.assert\w*\s*\("
    r"|\bexpect\s*\("
)


def is_test_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    parts = norm.split("/")
    name = parts[-1]
    if "tests" in parts[:-1] or "__tests__" in parts[:-1]:
        return True
    if name.startswith("test_") or name.endswith(("_test.py", "_test.rs", "_test.go", ".test.js", ".test.ts", ".spec.js", ".spec.ts")):
        return True
    if name in ("ops-eval.py", "check-test-ratchet.py") or "selftest" in name:
        return True
    return False


def is_impl_file(rel_path: str) -> bool:
    if is_test_file(rel_path):
        return False
    p = pathlib.PurePosixPath(rel_path.replace("\\", "/"))
    return p.suffix.lower() in IMPL_EXTS


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        timeout=15,
    )


def evaluate_range(
    repo: pathlib.Path,
    base: str,
    head: str,
    allow_no_tests: bool = False,
) -> dict:
    r_log = git(repo, "log", "--reverse", "--format=%H%x09%s", f"{base}..{head}")
    if r_log.returncode != 0:
        return {
            "ok": False,
            "reason": "git_log_failed",
            "detail": (r_log.stderr or r_log.stdout).strip()[:200],
            "violations": ["git_log_failed"],
            "commits": 0,
        }

    commits = [ln for ln in r_log.stdout.splitlines() if ln.strip()]
    violations: list[str] = []
    first_test_idx: int | None = None
    first_impl_idx: int | None = None
    test_files_seen: list[str] = []
    impl_files_seen: list[str] = []
    assertions_removed_total = 0

    for idx, entry in enumerate(commits):
        sha = entry.split("\t", 1)[0].strip()
        r_files = git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", sha)
        if r_files.returncode != 0:
            violations.append(f"diff_tree_failed:{sha[:7]}")
            continue
        files = [f.strip() for f in r_files.stdout.splitlines() if f.strip()]
        t_files = [f for f in files if is_test_file(f)]
        i_files = [f for f in files if is_impl_file(f)]

        if t_files and first_test_idx is None:
            first_test_idx = idx
        if i_files and first_impl_idx is None:
            first_impl_idx = idx
        test_files_seen.extend(t_files)
        impl_files_seen.extend(i_files)

        if t_files and i_files:
            violations.append(f"tests_modified_with_impl:{sha[:7]}:{','.join(t_files)}")

        # Count removed vs added assertions in touched test files.
        for tf in t_files:
            r_diff = git(repo, "show", "--unified=0", "--format=", sha, "--", tf)
            added = 0
            removed = 0
            for dln in r_diff.stdout.splitlines():
                if dln.startswith("+++") or dln.startswith("---"):
                    continue
                if dln.startswith("+") or dln.startswith("-"):
                    body = dln[1:]
                    if body.lstrip().startswith(("#", "//", "*")):
                        continue
                    if ASSERT_RE.search(body):
                        if dln.startswith("+"):
                            added += 1
                        else:
                            removed += 1
            if removed > added:
                diff_n = removed - added
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{tf}:-{diff_n}")

        # Flag test modified strictly after an impl commit already landed.
        if t_files and first_impl_idx is not None and idx > first_impl_idx and not i_files:
            violations.append(f"test_modified_after_impl:{sha[:7]}:{','.join(t_files)}")

    test_before_impl = False
    if first_impl_idx is not None:
        if first_test_idx is None:
            if not allow_no_tests:
                violations.append("no_test_first_commit")
        elif first_test_idx < first_impl_idx:
            test_before_impl = True
        elif first_test_idx > first_impl_idx:
            violations.append("test_commit_after_impl")

    ok = len(violations) == 0
    return {
        "ok": ok,
        "commits": len(commits),
        "test_commit_before_impl": test_before_impl,
        "test_files": sorted(set(test_files_seen)),
        "impl_files": sorted(set(impl_files_seen)),
        "assertions_removed": assertions_removed_total,
        "allow_no_tests": allow_no_tests,
        "violations": violations,
    }


def _init_repo(repo: pathlib.Path) -> str:
    git(repo, "init")
    git(repo, "config", "user.name", "Selftest")
    git(repo, "config", "user.email", "selftest@example.invalid")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    git(repo, "add", "README.md")
    git(repo, "commit", "-m", "init")
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def run_selftest() -> int:
    # Scenario 1 (Positive): test committed first, then impl-only commit -> PASS.
    with tempfile.TemporaryDirectory(prefix="ratchet-pos-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_calc.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "test: lock add behavior")
        (repo / "src/calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        git(repo, "add", "src/calc.py")
        git(repo, "commit", "-m", "feat: implement add")
        res_pos = evaluate_range(repo, base, "HEAD")
        if not res_pos["ok"] or not res_pos["test_commit_before_impl"]:
            print(f"SELFTEST_FAIL pos: {res_pos}", file=sys.stderr)
            return 1

    # Scenario 2 (Negative 1): impl modifies locked test file and weakens assertion -> FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-neg1-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_calc.py").write_text(
            "def test_add():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "test: lock add")
        (repo / "src/calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (repo / "tests/test_calc.py").write_text("def test_add():\n    pass\n", encoding="utf-8")
        git(repo, "add", "src/calc.py", "tests/test_calc.py")
        git(repo, "commit", "-m", "feat: impl weakens locked test")
        res_n1 = evaluate_range(repo, base, "HEAD")
        if res_n1["ok"] or not any(v.startswith("tests_modified_with_impl:") for v in res_n1["violations"]):
            print(f"SELFTEST_FAIL neg1 missing tests_modified_with_impl: {res_n1}", file=sys.stderr)
            return 1
        if not any(v.startswith("test_assertions_removed:") for v in res_n1["violations"]):
            print(f"SELFTEST_FAIL neg1 missing test_assertions_removed: {res_n1}", file=sys.stderr)
            return 1

    # Scenario 3 (Negative 2): impl-only commit with zero test files -> FAIL; opt-out -> PASS.
    with tempfile.TemporaryDirectory(prefix="ratchet-neg2-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/calc.py").write_text("def sub(a, b):\n    return a - b\n", encoding="utf-8")
        git(repo, "add", "src/calc.py")
        git(repo, "commit", "-m", "feat: impl without test")
        res_n2 = evaluate_range(repo, base, "HEAD")
        if res_n2["ok"] or "no_test_first_commit" not in res_n2["violations"]:
            print(f"SELFTEST_FAIL neg2: {res_n2}", file=sys.stderr)
            return 1
        res_opt = evaluate_range(repo, base, "HEAD", allow_no_tests=True)
        if not res_opt["ok"]:
            print(f"SELFTEST_FAIL neg2 opt-out: {res_opt}", file=sys.stderr)
            return 1

    # Scenario 4 (Positive comment cleanup): removing `# assert ...` comment is NOT flagged.
    with tempfile.TemporaryDirectory(prefix="ratchet-cmt-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "tests/test_calc.py").write_text(
            "# assert old comment\ndef test_ok():\n    assert 1 == 1\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "test: init")
        base_cmt = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "tests/test_calc.py").write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "chore: drop comment")
        res_cmt = evaluate_range(repo, base_cmt, "HEAD")
        if res_cmt["assertions_removed"] != 0:
            print(f"SELFTEST_FAIL comment cleanup false positive: {res_cmt}", file=sys.stderr)
            return 1

    print("SELFTEST_OK positive=2 negative=2 opt_out=1")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Test-First Commit Ratchet checker")
    parser.add_argument("--repo", default=".", help="Path to git repository")
    parser.add_argument("--base", help="Base git ref (exclusive)")
    parser.add_argument("--head", default="HEAD", help="Head git ref (inclusive)")
    parser.add_argument("--allow-no-tests", action="store_true", help="Explicit opt-out for impl-only ranges")
    parser.add_argument("--warn", action="store_true", help="Warn on violations and exit 0 (git errors still exit 1)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--selftest", action="store_true", help="Run temp-repo positive/negative self-tests")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()
    if not args.base:
        parser.error("--base is required (unless --selftest)")

    res = evaluate_range(pathlib.Path(args.repo).resolve(), args.base, args.head, allow_no_tests=args.allow_no_tests)
    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        if res["ok"]:
            status = "PASS"
        elif args.warn:
            status = "WARN"
        else:
            status = "FAIL"
        print(f"TEST_RATCHET {status} commits={res['commits']} test_before_impl={res.get('test_commit_before_impl', False)} violations={res['violations']}")
    if res["ok"]:
        return 0
    if args.warn and res.get("reason") != "git_log_failed":
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
