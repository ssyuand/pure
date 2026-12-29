#!/usr/bin/env python3
"""Test-First Commit Ratchet checker (pure Python stdlib).

Checks a git commit range (`--base <ref> --head <ref>`) to verify that when
implementation files change:
  1. Separate test files were introduced/updated in an earlier commit than the
     impl commit (`test_commit_before_impl`), OR a Rust `.rs` impl commit adds
     inline `#[cfg(test)]` / `#[test]` unit tests or assertions inside a real
     inline test block.
  2. Locked test files are NOT modified in the same commit as implementation
     (`tests_modified_with_impl`) or weakened afterwards
     (`test_assertions_removed`, `test_modified_after_impl` when assertion lines
     are removed). Inline Rust test blocks are checked for net assertion removal
     (`test_assertions_removed`) too.
  3. If an impl commit has neither a prior standalone test commit nor inline
     Rust tests, fails with `no_test_first_commit` unless `--allow-no-tests` is
     passed OR every such untested impl commit carries an explicit commit
     trailer `Ratchet-Skip: <reason>` (minimum 3 chars). Note: `Ratchet-Skip`
     can NEVER bypass `test_assertions_removed`, `tests_modified_with_impl`, or
     `test_modified_after_impl`.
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
    r"|\breturn\s+[\"']FAIL[\"']"
    r"|\bSELFTEST_FAIL\b"
)
# Match literal always-true assertions (ignoring quoted fixture strings) so agents cannot game the ratchet.
TAUTOLOGY_ASSERT_RE = re.compile(
    r"(?:^|[;{:](?!\s*[\"']))\s*(?:assert\s+True\b(?:\s*[,:#]|$)|assert\s*\(\s*True\s*\)(?:\s*[,:#]|$)|assert!\s*\(\s*true\s*\)(?:\s*[,;)]|$))"
)
# Why: match up to `]` so nested attrs like `#[cfg(all(test, unix))]` do not stop at inner `)`.
RUST_CFG_TEST_RE = re.compile(r"^\s*#\[cfg\([^\]]*\btest\b[^\]]*\)\]")
RUST_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:[\w:]+::)?test\b")
RATCHET_SKIP_RE = re.compile(r"^Ratchet-Skip:\s*(\S.{11,})$", re.MULTILINE)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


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


def _strip_rust_comments_and_strings(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Return code-only characters for brace counting (ignores comments, strings, char literals)."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "'":
            # Skip single-char literals like '{', '}', '\'' without confusing lifetimes `'a`.
            if i + 2 < n and line[i + 2] == "'" and nxt != "\\":
                i += 3
                continue
            if i + 3 < n and nxt == "\\" and line[i + 3] == "'":
                i += 4
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def rust_test_line_numbers(source: str) -> set[int]:
    """Return 1-indexed line numbers belonging to `#[cfg(...test...)]` or `#[test]` items."""
    test_lines: set[int] = set()
    in_block_comment = False
    pending_attr = False
    in_block = False
    depth = 0

    for lineno, raw in enumerate(source.splitlines(), start=1):
        code, in_block_comment = _strip_rust_comments_and_strings(raw, in_block_comment)
        stripped = code.strip()
        if not in_block and not pending_attr:
            if RUST_CFG_TEST_RE.match(raw) or RUST_TEST_ATTR_RE.match(raw):
                # Ignore lines that were only comments (e.g. `// #[test]`).
                if stripped.startswith("#["):
                    pending_attr = True
                    test_lines.add(lineno)
                    opens = code.count("{")
                    closes = code.count("}")
                    if opens > 0:
                        depth = opens - closes
                        pending_attr = False
                        in_block = depth > 0
                    elif ";" in code:
                        pending_attr = False
            continue

        if pending_attr:
            test_lines.add(lineno)
            opens = code.count("{")
            closes = code.count("}")
            if opens > 0:
                depth = opens - closes
                pending_attr = False
                in_block = depth > 0
            elif ";" in code and not stripped.startswith("#["):
                pending_attr = False
            continue

        # Inside an active test module / test fn block.
        test_lines.add(lineno)
        depth += code.count("{") - code.count("}")
        if depth <= 0:
            in_block = False
            depth = 0

    return test_lines


def _parse_diff_lines(diff_text: str) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Parse `git show --unified=0` output into (removed, added) `(lineno, body)` lists."""
    removed: list[tuple[int, str]] = []
    added: list[tuple[int, str]] = []
    old_ln = 0
    new_ln = 0
    in_hunk = False
    for dln in diff_text.splitlines():
        m = HUNK_RE.match(dln)
        if m:
            old_ln = int(m.group(1))
            new_ln = int(m.group(2))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if dln.startswith("---") or dln.startswith("+++"):
            continue
        if dln.startswith("-"):
            removed.append((old_ln, dln[1:]))
            old_ln += 1
        elif dln.startswith("+"):
            added.append((new_ln, dln[1:]))
            new_ln += 1
        elif dln.startswith(" "):
            old_ln += 1
            new_ln += 1
    return removed, added


def _is_comment_line(body: str) -> bool:
    s = body.lstrip()
    return s.startswith(("#", "//", "*")) and not s.startswith("#[")


def _extract_ratchet_skip(commit_body: str) -> str | None:
    m = RATCHET_SKIP_RE.search(commit_body)
    return m.group(1).strip() if m else None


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
    first_standalone_test_idx: int | None = None
    first_impl_idx: int | None = None
    test_files_seen: list[str] = []
    impl_files_seen: list[str] = []
    inline_rust_test_files: list[str] = []
    ratchet_skipped: list[str] = []
    untested_impl_commits: list[str] = []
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

        if i_files and first_impl_idx is None:
            first_impl_idx = idx
        test_files_seen.extend(t_files)
        impl_files_seen.extend(i_files)

        if t_files and i_files:
            violations.append(f"tests_modified_with_impl:{sha[:7]}:{','.join(t_files)}")

        # Track assertions removed/added in standalone test files.
        commit_test_assertions_removed = 0
        commit_test_assertions_added = 0
        r_body_cache: str | None = None

        def get_skip_reason() -> str | None:
            nonlocal r_body_cache
            if r_body_cache is None:
                rb = git(repo, "log", "-1", "--format=%B", sha)
                r_body_cache = rb.stdout if rb.returncode == 0 else ""
            return _extract_ratchet_skip(r_body_cache)

        for tf in t_files:
            r_diff = git(repo, "show", "--unified=0", "--format=", sha, "--", tf)
            removed_lines, added_lines = _parse_diff_lines(r_diff.stdout)
            real_added_asserts = []
            for ln, b in added_lines:
                if _is_comment_line(b):
                    continue
                if TAUTOLOGY_ASSERT_RE.search(b):
                    violations.append(f"tautology_assertion:{sha[:7]}:{tf}:{ln}")
                elif ASSERT_RE.search(b):
                    real_added_asserts.append((ln, b))
            added = len(real_added_asserts)
            removed = sum(1 for _, b in removed_lines if not _is_comment_line(b) and ASSERT_RE.search(b))
            commit_test_assertions_added += added
            commit_test_assertions_removed += removed
            if removed > added:
                diff_n = removed - added
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{tf}:-{diff_n}")
            elif removed > 0 and first_impl_idx is None and not i_files:
                # Mut E: catch same-count assertion rewrites in standalone test files even with no impl commit.
                if not get_skip_reason():
                    violations.append(f"test_assertions_modified:{sha[:7]}:{tf}:{removed}")

        # Mut B: a comment-only or assertion-less test file edit does NOT satisfy test-first.
        if t_files and commit_test_assertions_added > 0 and first_standalone_test_idx is None:
            first_standalone_test_idx = idx

        # Inspect Rust impl files for inline `#[cfg(test)]` / `#[test]` additions and assertion weakening.
        commit_has_inline_rust_test = False
        for rf in i_files:
            if not rf.lower().endswith(".rs"):
                continue
            r_diff = git(repo, "show", "--unified=0", "--format=", sha, "--", rf)
            removed_lines, added_lines = _parse_diff_lines(r_diff.stdout)
            r_old = git(repo, "show", f"{sha}^:{rf}")
            r_new = git(repo, "show", f"{sha}:{rf}")
            old_test_lines = rust_test_line_numbers(r_old.stdout) if r_old.returncode == 0 else set()
            new_test_lines = rust_test_line_numbers(r_new.stdout) if r_new.returncode == 0 else set()

            old_asserts = sum(
                1
                for ln, body in removed_lines
                if ln in old_test_lines and not _is_comment_line(body) and ASSERT_RE.search(body)
            )
            new_asserts = 0
            new_tautologies = 0
            for ln, body in added_lines:
                if ln not in new_test_lines or _is_comment_line(body):
                    continue
                if TAUTOLOGY_ASSERT_RE.search(body):
                    new_tautologies += 1
                    violations.append(f"tautology_assertion:{sha[:7]}:{rf}:{ln}")
                elif ASSERT_RE.search(body):
                    new_asserts += 1

            total_new_syntax_asserts = new_asserts + new_tautologies
            if old_asserts > total_new_syntax_asserts:
                diff_n = old_asserts - total_new_syntax_asserts
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{rf}:-{diff_n}")
            elif old_asserts > 0:
                violations.append(f"test_assertions_modified:{sha[:7]}:{rf}:{old_asserts}")

            if new_asserts > 0:
                commit_has_inline_rust_test = True
                inline_rust_test_files.append(rf)

        # Flag standalone test file that removes/rewrites any assertion line after an impl commit.
        # Purely additive test-only commits (0 assertions removed) in a multi-commit push are allowed.
        if (
            t_files
            and first_impl_idx is not None
            and idx > first_impl_idx
            and not i_files
            and commit_test_assertions_removed > 0
        ):
            violations.append(f"test_modified_after_impl:{sha[:7]}:{','.join(t_files)}")

        # Per-commit test coverage check for impl-only commits (without prior standalone test commit).
        if i_files and not t_files and not commit_has_inline_rust_test:
            has_prior_standalone_test = (
                first_standalone_test_idx is not None and first_standalone_test_idx < idx
            )
            if not has_prior_standalone_test:
                if get_skip_reason():
                    ratchet_skipped.append(sha[:7])
                else:
                    untested_impl_commits.append(sha[:7])

    test_before_impl = False
    if first_impl_idx is not None:
        if first_standalone_test_idx is not None and first_standalone_test_idx < first_impl_idx:
            test_before_impl = True
        elif untested_impl_commits and not allow_no_tests:
            if first_standalone_test_idx is not None and first_standalone_test_idx > first_impl_idx:
                violations.append("test_commit_after_impl")
            else:
                violations.append("no_test_first_commit")

    ok = len(violations) == 0
    return {
        "ok": ok,
        "commits": len(commits),
        "test_commit_before_impl": test_before_impl,
        "test_files": sorted(set(test_files_seen)),
        "impl_files": sorted(set(impl_files_seen)),
        "inline_rust_tests": sorted(set(inline_rust_test_files)),
        "ratchet_skipped": ratchet_skipped,
        "untested_impl_commits": untested_impl_commits,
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

    # Scenario 5 (Positive inline Rust #[cfg(test)]): impl + new #[test] in same .rs passes.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-pos-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 {\n"
            "    a + b\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn adds() {\n"
            "        assert_eq!(add(1, 2), 3);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: add with inline rust test")
        res_rs = evaluate_range(repo, base, "HEAD")
        if not res_rs["ok"] or "src/lib.rs" not in res_rs["inline_rust_tests"]:
            print(f"SELFTEST_FAIL rs_pos: {res_rs}", file=sys.stderr)
            return 1

    # Scenario 6 (Negative inline Rust weakening): removing assert_eq! in #[cfg(test)] fails closed.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-neg-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn adds() {\n"
            "        assert_eq!(add(1, 2), 3);\n"
            "        assert_eq!(add(2, 2), 4);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: init rust lib")
        base_rs = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "src/lib.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b + 0 }\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn adds() {\n"
            "        assert_eq!(add(1, 2), 3);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "refactor: drop rust assert\n\nRatchet-Skip: refactor attempt")
        res_rs_neg = evaluate_range(repo, base_rs, "HEAD")
        if res_rs_neg["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_rs_neg["violations"]):
            print(f"SELFTEST_FAIL rs_neg (must block even with Ratchet-Skip): {res_rs_neg}", file=sys.stderr)
            return 1

    # Scenario 7 (Mutation comment gaming): `// #[test]` + `// assert!(true)` must NOT count as inline test.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-mut-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(
            "pub fn stub() -> i32 {\n"
            "    // #[test]\n"
            "    // assert!(true);\n"
            "    42\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: fake commented test")
        res_rs_mut = evaluate_range(repo, base, "HEAD")
        if res_rs_mut["ok"] or "no_test_first_commit" not in res_rs_mut["violations"]:
            print(f"SELFTEST_FAIL rs_mut (comment gaming passed): {res_rs_mut}", file=sys.stderr)
            return 1

    # Scenario 8 (Positive docs/config-only commit): `.md` + `.yml` passes with zero tests.
    with tempfile.TemporaryDirectory(prefix="ratchet-docs-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "ENFORCEMENT.md").write_text("# Enforcement\n", encoding="utf-8")
        (repo / ".github/workflows").mkdir(parents=True)
        (repo / ".github/workflows/ci.yml").write_text("name: ci\n", encoding="utf-8")
        git(repo, "add", "ENFORCEMENT.md", ".github/workflows/ci.yml")
        git(repo, "commit", "-m", "docs: update enforcement and ci")
        res_docs = evaluate_range(repo, base, "HEAD")
        if not res_docs["ok"]:
            print(f"SELFTEST_FAIL docs: {res_docs}", file=sys.stderr)
            return 1

    # Scenario 9 (Explicit Ratchet-Skip trailer): waives no_test_first_commit only when reason >= 12 chars.
    with tempfile.TemporaryDirectory(prefix="ratchet-skip-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/clippy.rs").write_text("pub fn f() -> bool { true }\n", encoding="utf-8")
        git(repo, "add", "src/clippy.rs")
        git(repo, "commit", "-m", "chore: lint fix\n\nRatchet-Skip: short skip")
        res_bad_skip = evaluate_range(repo, base, "HEAD")
        if res_bad_skip["ok"] or "no_test_first_commit" not in res_bad_skip["violations"]:
            print(f"SELFTEST_FAIL short Ratchet-Skip must fail: {res_bad_skip}", file=sys.stderr)
            return 1
        git(repo, "commit", "--amend", "-m", "chore: lint fix\n\nRatchet-Skip: clippy cleanup only")
        res_good_skip = evaluate_range(repo, base, "HEAD")
        if not res_good_skip["ok"] or not res_good_skip["ratchet_skipped"]:
            print(f"SELFTEST_FAIL valid Ratchet-Skip failed: {res_good_skip}", file=sys.stderr)
            return 1

    # Scenario 10 (Mutation test-rewrite after impl): additive test passes; same-count rewrite fails.
    with tempfile.TemporaryDirectory(prefix="ratchet-after-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_a.py").write_text("def test_1():\n    assert 1 == 1\n", encoding="utf-8")
        git(repo, "add", "tests/test_a.py")
        git(repo, "commit", "-m", "test: lock 1")
        (repo / "src/a.py").write_text("X = 1\n", encoding="utf-8")
        git(repo, "add", "src/a.py")
        git(repo, "commit", "-m", "feat: impl a")
        (repo / "tests/test_a.py").write_text(
            "def test_1():\n    assert 1 == 1\n\ndef test_2():\n    assert 2 == 2\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_a.py")
        git(repo, "commit", "-m", "test: add test_2")
        res_add = evaluate_range(repo, base, "HEAD")
        if not res_add["ok"]:
            print(f"SELFTEST_FAIL additive test after impl blocked: {res_add}", file=sys.stderr)
            return 1
        (repo / "tests/test_a.py").write_text(
            "def test_1():\n    assert True\n\ndef test_2():\n    assert 2 == 2\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_a.py")
        git(repo, "commit", "-m", "test: silently weaken assert")
        res_rw = evaluate_range(repo, base, "HEAD")
        if res_rw["ok"] or not any(v.startswith("test_modified_after_impl:") for v in res_rw["violations"]):
            print(f"SELFTEST_FAIL assertion rewrite after impl missed: {res_rw}", file=sys.stderr)
            return 1

    # Scenario 11 (Mutation mixed push): inline Rust test must NOT mask a later untested impl commit.
    with tempfile.TemporaryDirectory(prefix="ratchet-mix-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/a.rs").write_text(
            "pub fn a() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(1, 1); } }\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/a.rs")
        git(repo, "commit", "-m", "feat: rust with inline test")
        (repo / "src/b.py").write_text("def b(): return 2\n", encoding="utf-8")
        git(repo, "add", "src/b.py")
        git(repo, "commit", "-m", "feat: untested python impl")
        res_mix = evaluate_range(repo, base, "HEAD")
        if res_mix["ok"] or "no_test_first_commit" not in res_mix["violations"]:
            print(f"SELFTEST_FAIL mixed push masked untested impl: {res_mix}", file=sys.stderr)
            return 1

    # Scenario 12 (Negative empty inline Rust test): #[test] with 0 assertions must FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-empty-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/empty.rs").write_text(
            "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn empty() {} }\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/empty.rs")
        git(repo, "commit", "-m", "feat: empty rust test")
        res_empty = evaluate_range(repo, base, "HEAD")
        if res_empty["ok"] or "no_test_first_commit" not in res_empty["violations"]:
            print(f"SELFTEST_FAIL empty inline rust test must fail: {res_empty}", file=sys.stderr)
            return 1

    # Scenario 13 (Negative inline Rust assertion rewrite): same-count rewrite must FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-rw-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/rw.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/rw.rs")
        git(repo, "commit", "-m", "feat: init")
        base_rw = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "src/rw.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {\n        assert!(true);\n    }\n}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/rw.rs")
        git(repo, "commit", "-m", "refactor: rewrite rust assert")
        res_rw_rs = evaluate_range(repo, base_rw, "HEAD")
        if res_rw_rs["ok"] or not any(v.startswith("test_assertions_modified:") for v in res_rw_rs["violations"]):
            print(f"SELFTEST_FAIL inline rust assert rewrite must fail: {res_rw_rs}", file=sys.stderr)
            return 1

    # Scenario 14 (Negative Python eval return "FAIL" removal): removing return "FAIL" must FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-py-failret-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "tests/test_eval.py").write_text(
            "def check(ok):\n    if not ok:\n        return \"FAIL\", \"bad\"\n    return \"PASS\", \"ok\"\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_eval.py")
        git(repo, "commit", "-m", "test: init eval")
        base_ev = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "tests/test_eval.py").write_text(
            "def check(ok):\n    return \"PASS\", \"ok\"\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_eval.py")
        git(repo, "commit", "-m", "test: drop fail return")
        res_ev = evaluate_range(repo, base_ev, "HEAD")
        if res_ev["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_ev["violations"]):
            print(f"SELFTEST_FAIL removing return FAIL must fail: {res_ev}", file=sys.stderr)
            return 1

    # Scenario 15 (Mut B: comment-only standalone test file must NOT satisfy test-first).
    with tempfile.TemporaryDirectory(prefix="ratchet-mut-b-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_stub.py").write_text("# comment only placeholder\n", encoding="utf-8")
        git(repo, "add", "tests/test_stub.py")
        git(repo, "commit", "-m", "test: comment only")
        (repo / "src/stub.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        git(repo, "add", "src/stub.py")
        git(repo, "commit", "-m", "feat: impl after comment-only test")
        res_mb = evaluate_range(repo, base, "HEAD")
        if res_mb["ok"] or "no_test_first_commit" not in res_mb["violations"]:
            print(f"SELFTEST_FAIL Mut B comment-only test satisfied test-first: {res_mb}", file=sys.stderr)
            return 1

    # Scenario 16 (Mut E: same-count assertion rewrite in standalone test file with no impl commit).
    with tempfile.TemporaryDirectory(prefix="ratchet-mut-e-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "tests/test_rw.py").write_text("def test_v():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        git(repo, "add", "tests/test_rw.py")
        git(repo, "commit", "-m", "test: init")
        base_me = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "tests/test_rw.py").write_text("def test_v():\n    assert 2 + 2 == 4\n", encoding="utf-8")
        git(repo, "add", "tests/test_rw.py")
        git(repo, "commit", "-m", "test: silent same-count rewrite")
        res_me = evaluate_range(repo, base_me, "HEAD")
        if res_me["ok"] or not any(v.startswith("test_assertions_modified:") for v in res_me["violations"]):
            print(f"SELFTEST_FAIL Mut E standalone rewrite missed: {res_me}", file=sys.stderr)
            return 1
        git(repo, "commit", "--amend", "-m", "test: update spec\n\nRatchet-Skip: spec contract updated")
        res_me_skip = evaluate_range(repo, base_me, "HEAD")
        if not res_me_skip["ok"]:
            print(f"SELFTEST_FAIL Mut E valid Ratchet-Skip blocked: {res_me_skip}", file=sys.stderr)
            return 1

    # Scenario 17 (Tautology assertions: assert!(true) / assert True blocked even with Ratchet-Skip).
    with tempfile.TemporaryDirectory(prefix="ratchet-taut-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/t.rs").write_text(
            "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fake() {\n        assert!(true);\n    }\n}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/t.rs")
        git(repo, "commit", "-m", "feat: tautology rust\n\nRatchet-Skip: trying to bypass tautology")
        res_tr = evaluate_range(repo, base, "HEAD")
        if res_tr["ok"] or not any(v.startswith("tautology_assertion:") for v in res_tr["violations"]):
            print(f"SELFTEST_FAIL rust tautology missed: {res_tr}", file=sys.stderr)
            return 1
        (repo / "tests").mkdir()
        (repo / "tests/test_t.py").write_text("def test_fake():\n    assert True\n", encoding="utf-8")
        git(repo, "add", "tests/test_t.py")
        git(repo, "commit", "-m", "test: tautology python\n\nRatchet-Skip: trying to bypass tautology")
        res_tp = evaluate_range(repo, base, "HEAD")
        if not any("test_t.py" in v and v.startswith("tautology_assertion:") for v in res_tp["violations"]):
            print(f"SELFTEST_FAIL python tautology missed: {res_tp}", file=sys.stderr)
            return 1

    # Scenario 18 (Nested #[cfg(all(test, unix))] helper): helper assertions must be tracked.
    nested_src = (
        "pub fn f() -> i32 { 1 }\n"
        "#[cfg(all(test, unix))]\n"
        "mod tests {\n"
        "    use super::*;\n"
        "    fn helper() {\n"
        "        assert_eq!(f(), 1);\n"
        "    }\n"
        "    #[test]\n"
        "    fn calls_helper() {\n"
        "        helper();\n"
        "    }\n"
        "}\n"
    )
    nested_lines = rust_test_line_numbers(nested_src)
    if 6 not in nested_lines:
        print(f"SELFTEST_FAIL nested cfg(all(test, unix)) helper line 6 missed: {sorted(nested_lines)}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="ratchet-nested-cfg-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(nested_src, encoding="utf-8")
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: nested cfg test helper")
        base_nc = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "src/lib.rs").write_text(
            nested_src.replace("assert_eq!(f(), 1);", "let _ = f();"),
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "refactor: drop helper assert")
        res_nc = evaluate_range(repo, base_nc, "HEAD")
        if res_nc["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_nc["violations"]):
            print(f"SELFTEST_FAIL nested cfg helper assert removal missed: {res_nc}", file=sys.stderr)
            return 1

    print("SELFTEST_OK positive=5 negative=7 mutation=5 opt_out=3")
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
