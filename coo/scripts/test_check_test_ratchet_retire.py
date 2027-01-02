#!/usr/bin/env python3
"""Unit & temp-repo integration tests for strict whole-file `Test-Retire:`
legacy test retirement in coo/scripts/check-test-ratchet.py.

Zero external dependencies (stdlib only).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKER_PATH = REPO_ROOT / "coo" / "scripts" / "check-test-ratchet.py"


def _load_ratchet():
    if not CHECKER_PATH.is_file():
        raise AssertionError(f"missing checker script: {CHECKER_PATH}")
    loader = importlib.machinery.SourceFileLoader("check_test_ratchet_retire", str(CHECKER_PATH))
    spec = importlib.util.spec_from_loader("check_test_ratchet_retire", loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    r = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        timeout=15,
    )
    if r.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {r.stderr or r.stdout}")
    return r


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER_PATH), *args],
        text=True,
        capture_output=True,
        timeout=20,
    )


def _init_repo(repo: pathlib.Path) -> str:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "chore: init")
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _commit_files(repo: pathlib.Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


class TestRetireTrailerParsingAndValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_ratchet()

    def test_final_paragraph_trailer_extraction_strict(self) -> None:
        valid_cases = [
            (
                "test: retire legacy suite\n\n"
                "Test-Retire: Retire test_foo.py after foo.py Rust migration",
                ["Retire test_foo.py after foo.py Rust migration"],
            ),
            (
                "test: retire legacy suite\n\n"
                "Detailed context paragraph explaining Wave 3B migration.\n\n"
                "Test-Retire: Retire test_foo.py after foo.py Rust migration\n"
                "Signed-off-by: Dev <dev@example.invalid>",
                ["Retire test_foo.py after foo.py Rust migration"],
            ),
            (
                "test: retire with continuation\n\n"
                "Test-Retire: Retire test_foo.py after foo.py\n"
                "  migrated to Rust pure-foo crate\n"
                "(cherry picked from commit 0123456789abcdef)\n",
                ["Retire test_foo.py after foo.py migrated to Rust pure-foo crate"],
            ),
        ]
        for body, expected in valid_cases:
            with self.subTest(body=body.splitlines()[0]):
                self.assertEqual(self.mod.extract_final_trailer_values(body, "Test-Retire"), expected)

        invalid_placement_cases = [
            # Subject line only (no blank line separator)
            "Test-Retire: Retire test_foo.py after foo.py Rust migration",
            # No blank line between subject and trailer
            "test: retire legacy\nTest-Retire: Retire test_foo.py after foo.py Rust migration",
            # Mid-body paragraph followed by prose paragraph
            "test: retire legacy\n\n"
            "Test-Retire: Retire test_foo.py after foo.py Rust migration\n\n"
            "Extra trailing prose line.",
            # Mid-body paragraph followed by another trailer paragraph
            "test: retire legacy\n\n"
            "Test-Retire: Retire test_foo.py after foo.py Rust migration\n\n"
            "Signed-off-by: Dev <dev@example.invalid>",
            # Final paragraph mixes prose with trailer line
            "test: retire legacy\n\n"
            "Deleting legacy tests.\n"
            "Test-Retire: Retire test_foo.py after foo.py Rust migration",
        ]
        for body in invalid_placement_cases:
            with self.subTest(body=body[:50]):
                self.assertEqual(self.mod.extract_final_trailer_values(body, "Test-Retire"), [])

    def test_validate_test_retire_reason_boundaries_and_cjk(self) -> None:
        # Exact boundary: 19 non-ws fails; 20 non-ws with 12 letters & 6 unique passes.
        ok_19, err_19 = self.mod.validate_test_retire_reason("abcdefghijkl1234567")
        self.assertFalse(ok_19)
        self.assertIn("too_short", err_19)

        ok_20, err_20 = self.mod.validate_test_retire_reason("abcdefghijkl12345678")
        self.assertTrue(ok_20, msg=err_20)

        # Exact letter boundary: 11 ASCII letters + 9 digits = 20 non-ws fails; 12 passes.
        ok_11_letters, err_11 = self.mod.validate_test_retire_reason("abcdefghijk123456789")
        self.assertFalse(ok_11_letters)
        self.assertIn("too_few_letters", err_11)

        # Exact unique-char boundary: 5 unique chars (20 letters) fails; 6 unique chars passes.
        ok_5_uniq, err_5 = self.mod.validate_test_retire_reason("abcdeabcdeabcdeabcde")
        self.assertFalse(ok_5_uniq)
        self.assertIn("low_entropy", err_5)

        ok_6_uniq, err_6 = self.mod.validate_test_retire_reason("abcdefabcdefabcdefab")
        self.assertTrue(ok_6_uniq, msg=err_6)

        # Non-ASCII non-CJK letters (e.g. Greek) do not satisfy ASCII/CJK requirement.
        ok_greek, _ = self.mod.validate_test_retire_reason("αβγδεζηθικλμνξοπρστυ")
        self.assertFalse(ok_greek)

        # Valid Traditional Chinese and mixed CJK + ASCII reasons pass cleanly.
        valid_reasons = [
            "Retire legacy test_foo.py after foo.py migrated to Rust in Wave 3B",
            "Retire coo/scripts/test_ratchet_skip.py replaced by coo/rust/pure-tasks",
            "Retire legacy pure-skip.py test file after Wave 4 Rust replacement",
            "退休舊版腳本測試已完整遷移至原生模組並完成驗證覆蓋",
            "移除舊版 foo.py 對應測試，功能已改由 Rust 模組完整覆蓋",
        ]
        for reason in valid_reasons:
            with self.subTest(reason=reason):
                ok, err = self.mod.validate_test_retire_reason(reason)
                self.assertTrue(ok, msg=f"{reason!r} rejected with {err}")

    def test_validate_test_retire_reason_rejects_placeholders_and_boilerplate(self) -> None:
        bad_reasons = [
            "",
            "    ",
            "too short reason",
            "12345678901234567890123",
            "aaaaaaaaaaaaaaaaaaaaaaaa",
            "retire retire retire retire",
            "foo bar foo bar foo bar foo",
            "<reason for retiring legacy test>",
            "Retire legacy tests for <module-name> migration",
            "TODO: explain why test_foo.py was deleted",
            "Retire legacy test_foo.py (TODO fill details)",
            "TBD: document Rust migration reference later",
            "Retire legacy test_foo.py TBD after wave 4",
            "WIP retiring old python test suite cleanly",
            "Retire legacy test_foo.py WIP cleanup commit",
            "FIXME: replace with real migration ticket id",
            "Retire legacy test_foo.py FIXME later please",
            "placeholder reason for retiring legacy tests",
            "This is just a placeholder retirement string",
            "example reason for retiring legacy test files",
            "This is an example retirement message string",
            "skip ratchet check for deleting legacy tests",
            "Just skip deleting test_foo.py assertions here",
            "none - deleting old test_foo.py right now",
            "Reason is none for deleting legacy test_foo.py",
            "bypass test ratchet check for this test deletion",
            "override test ratchet when removing old checks",
            "N/A deleting old python test suite right now",
            "no reason needed to delete legacy test suite",
            # Space-repeated and low-diversity CJK tokens must fail word-diversity checks.
            "退休測試 退休測試 退休測試 退休測試 退休測試",
            "退休 測試 退休 測試 退休 測試 退休 測試",
            "舊版測試， 舊版測試， 舊版測試， 舊版測試， 舊版測試，",
        ]
        for bad in bad_reasons:
            with self.subTest(bad=bad):
                ok, err = self.mod.validate_test_retire_reason(bad)
                self.assertFalse(ok, msg=f"bad reason unexpectedly passed: {bad!r} ({err})")

    def test_parse_name_status_z_interleaved_records(self) -> None:
        raw = "\0".join(
            [
                "R100",
                "src/old name.py",
                "src/new name.py",
                "D",
                "coo/scripts/legacy.py",
                "C095",
                "tests/test_orig.py",
                "tests/test_copy.py",
                "M",
                "coo/rust/pure-cli/src/lib.rs",
                "A",
                "tests/test_中文.py",
                "R082",
                "tests/test_foo.py",
                "tests/test_foo_v2.py",
                "",
            ]
        )
        parsed = self.mod._parse_name_status_z(raw)
        self.assertEqual(
            parsed,
            [
                ("R100", "src/old name.py", "src/new name.py"),
                ("D", None, "coo/scripts/legacy.py"),
                ("C095", "tests/test_orig.py", "tests/test_copy.py"),
                ("M", None, "coo/rust/pure-cli/src/lib.rs"),
                ("A", None, "tests/test_中文.py"),
                ("R082", "tests/test_foo.py", "tests/test_foo_v2.py"),
            ],
        )
        self.assertEqual(self.mod._parse_name_status_z(""), [])
        # Truncated trailing rename/delete records stop cleanly without IndexError.
        self.assertEqual(self.mod._parse_name_status_z("D\0only.py\0R100\0dangling_old.py"), [("D", None, "only.py")])
        self.assertEqual(self.mod._parse_name_status_z("M"), [])


class TestWholeFileTestRetireEndToEnd(unittest.TestCase):
    VALID_REASON = "Retire legacy test_foo.py after foo.py migrated to Rust in Wave 3B"

    def setUp(self) -> None:
        self.mod = _load_ratchet()

    def _seed_legacy_repo(self, repo: pathlib.Path) -> str:
        _init_repo(repo)
        return _commit_files(
            repo,
            {
                "foo.py": "def legacy(x):\n    return x + 1\n",
                "test_foo.py": (
                    "def test_legacy():\n"
                    "    assert 1 + 1 == 2\n"
                    "    assert 2 + 2 == 4\n"
                ),
            },
            "chore: seed legacy foo.py and test_foo.py",
        )

    def test_positive_3_commit_migration_push_and_cli_reporting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-e2e-pos-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)

            # Commit 1: add replacement tests
            _commit_files(
                repo,
                {"tests/test_replacement.py": "def test_rust_parity():\n    assert 3 + 3 == 6\n"},
                "test: add replacement parity tests",
            )
            # Commit 2: delete retired prod script foo.py
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: retire legacy foo.py")
            # Commit 3: delete test_foo.py with valid final-paragraph Test-Retire:
            _git(repo, "rm", "test_foo.py")
            _git(
                repo,
                "commit",
                "-m",
                f"test: retire legacy test_foo.py\n\nTest-Retire: {self.VALID_REASON}",
            )

            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertTrue(res["test_commit_before_impl"])
            self.assertEqual(res["retired_test_files"], ["test_foo.py"])
            self.assertEqual(res["deleted_prod_files"], ["foo.py"])
            self.assertEqual(len(res["test_retire_trailers"]), 1)
            self.assertEqual(res["violations"], [])

            # CLI --json output exposes retired_test_files
            p_json = _run_cli("--repo", str(repo), "--base", base, "--head", "HEAD", "--json")
            self.assertEqual(p_json.returncode, 0, msg=p_json.stdout + p_json.stderr)
            parsed = json.loads(p_json.stdout)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["retired_test_files"], ["test_foo.py"])

            # CLI plain summary prints retired=1 when N > 0
            p_plain = _run_cli("--repo", str(repo), "--base", base, "--head", "HEAD")
            self.assertEqual(p_plain.returncode, 0, msg=p_plain.stdout + p_plain.stderr)
            self.assertIn("TEST_RATCHET PASS", p_plain.stdout)
            self.assertIn("retired=1", p_plain.stdout)

            # Plain summary omits retired= when N == 0
            base_zero = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _commit_files(repo, {"README.md": "# updated\n"}, "docs: tweak readme")
            p_zero = _run_cli("--repo", str(repo), "--base", base_zero, "--head", "HEAD")
            self.assertEqual(p_zero.returncode, 0, msg=p_zero.stdout + p_zero.stderr)
            self.assertNotIn("retired=", p_zero.stdout)

    def test_positive_cjk_reason_and_rust_inline_replacement_wave3b_shape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-wave3b-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_files(
                repo,
                {
                    "coo/scripts/legacy_tool.py": "def run():\n    return 0\n",
                    "coo/scripts/test_legacy_tool.py": "def test_run():\n    assert 1 == 1\n",
                    "coo/scripts/test_legacy_extra.py": "def test_extra():\n    assert 2 == 2\n",
                    "coo/rust/pure-cli/src/lib.rs": (
                        "pub fn run() -> i32 { 0 }\n"
                        "#[cfg(test)]\n"
                        "mod tests {\n"
                        "    use super::run;\n"
                        "    #[test]\n"
                        "    fn ok() { assert_eq!(run(), 0); }\n"
                        "}\n"
                    ),
                },
                "chore: seed wave3b repo",
            )

            # Commit 1: pure #[cfg(test)] test addition in Rust replacement crate
            _commit_files(
                repo,
                {
                    "coo/rust/pure-cli/src/lib.rs": (
                        "pub fn run() -> i32 { 0 }\n"
                        "#[cfg(test)]\n"
                        "mod tests {\n"
                        "    use super::run;\n"
                        "    #[test]\n"
                        "    fn ok() { assert_eq!(run(), 0); }\n"
                        "    #[test]\n"
                        "    fn parity() { assert_eq!(run() + 1, 1); }\n"
                        "}\n"
                    ),
                },
                "test: lock pure-cli parity before retiring legacy_tool.py",
            )
            # Commit 2: delete legacy Python prod script
            _git(repo, "rm", "coo/scripts/legacy_tool.py")
            _git(repo, "commit", "-m", "refactor: delete retired legacy_tool.py")
            # Commit 3: retire both legacy Python test files with Traditional Chinese Test-Retire:
            _git(repo, "rm", "coo/scripts/test_legacy_tool.py", "coo/scripts/test_legacy_extra.py")
            _git(
                repo,
                "commit",
                "-m",
                "test: retire legacy python tests\n\n"
                "Test-Retire: 退休舊版 Python 腳本測試，功能已完整遷移至 Rust pure-cli 覆蓋",
            )

            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertEqual(
                res["retired_test_files"],
                ["coo/scripts/test_legacy_extra.py", "coo/scripts/test_legacy_tool.py"],
            )
            p_plain = _run_cli("--repo", str(repo), "--base", base, "--head", "HEAD")
            self.assertEqual(p_plain.returncode, 0)
            self.assertIn("retired=2", p_plain.stdout)

    def test_negative_1_no_prod_file_deleted_in_push(self) -> None:
        # 1a: Only test_foo.py deleted (no prod file touched at all)
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n1a-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: delete test_foo.py\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

        # 1b: Doc deleted + prod modified (NOT deleted) -> still 0 deleted prod files -> FAIL
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n1b-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _git(repo, "rm", "README.md")
            (repo / "foo.py").write_text("def legacy(x):\n    return x + 2\n", encoding="utf-8")
            _git(repo, "add", "foo.py")
            _git(repo, "commit", "-m", "refactor: edit foo.py and delete doc")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: retire test_foo.py\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["deleted_prod_files"], [])
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

        # 1c: Spoof attack — add throwaway prod file then delete it in same push -> net deleted_prod == 0 -> FAIL
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n1c-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _commit_files(repo, {"throwaway.py": "X = 1\n"}, "feat: add throwaway")
            _git(repo, "rm", "throwaway.py")
            _git(repo, "commit", "-m", "refactor: remove throwaway")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: spoof retire\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["deleted_prod_files"], [])
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

    def test_negative_2_modified_renamed_mixed_and_readded_test_files_never_exempted(self) -> None:
        # 2a: Surviving test file modified ('M') to drop assertions even when prod IS deleted -> FAIL
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n2a-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _commit_files(
                repo,
                {"test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n"},
                f"test: weaken surviving test_foo.py\n\nTest-Retire: {self.VALID_REASON}",
            )
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

        # 2b: Renamed test file ('R') dropping an assertion even when prod IS deleted -> FAIL
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n2b-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_files(
                repo,
                {
                    "foo.py": "def legacy():\n    return 1\n",
                    "test_foo.py": (
                        "def test_legacy():\n"
                        "    assert 1 + 1 == 2\n"
                        "    assert 2 + 2 == 4\n"
                        "    assert 3 + 3 == 6\n"
                        "    assert 4 + 4 == 8\n"
                        "    assert 5 + 5 == 10\n"
                    ),
                },
                "chore: seed",
            )
            _commit_files(repo, {"tests/test_new.py": "assert 9 == 9\n"}, "test: add new")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _git(repo, "mv", "test_foo.py", "test_foo_renamed.py")
            (repo / "test_foo_renamed.py").write_text(
                "def test_legacy():\n"
                "    assert 1 + 1 == 2\n"
                "    assert 2 + 2 == 4\n"
                "    assert 3 + 3 == 6\n"
                "    assert 4 + 4 == 8\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", f"test: rename and drop assert\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

        # 2c: Mixed commit retiring test_foo.py ('D') AND weakening surviving test_bar.py ('M') -> FAIL on test_bar.py
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n2c-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_files(
                repo,
                {
                    "foo.py": "X = 1\n",
                    "test_foo.py": "assert 1 == 1\n",
                    "test_bar.py": "assert 2 == 2\nassert 3 == 3\n",
                },
                "chore: seed",
            )
            _commit_files(repo, {"tests/test_new.py": "assert 4 == 4\n"}, "test: add new")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _git(repo, "rm", "test_foo.py")
            (repo / "test_bar.py").write_text("assert 2 == 2\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", f"test: retire foo and weaken bar\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertTrue(
                any(v.startswith("test_assertions_removed:") and "test_bar.py" in v for v in res["violations"]),
                msg=str(res),
            )
            self.assertTrue(
                any(v.startswith("test_modified_after_impl:") and "test_bar.py" in v for v in res["violations"]),
                msg=str(res),
            )

        # 2d: Delete-then-readd weakening attack across commits -> FAIL (not deleted across base..head)
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n2d-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: delete test_foo.py\n\nTest-Retire: {self.VALID_REASON}")
            _commit_files(repo, {"test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n"}, "test: re-add weaker")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

    def test_negative_3_deleting_test_and_prod_in_same_commit_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n3-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _git(repo, "rm", "foo.py", "test_foo.py")
            _git(repo, "commit", "-m", f"refactor: delete both together\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("tests_modified_with_impl:") for v in res["violations"]), msg=str(res))
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

    def test_negative_4_invalid_trailers_and_duplicate_mixed_trailer_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n4-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", "test: initial delete")

            bad_msgs = [
                ("short", "test: retire\n\nTest-Retire: too short"),
                ("placeholder_angle", "test: retire\n\nTest-Retire: <insert retirement reason here>"),
                ("placeholder_todo", "test: retire\n\nTest-Retire: TODO fill in retirement details later"),
                ("placeholder_tbd", "test: retire\n\nTest-Retire: TBD after Wave 4 finishes cleanly"),
                ("placeholder_wip", "test: retire\n\nTest-Retire: WIP retiring old python test suite"),
                ("placeholder_fixme", "test: retire\n\nTest-Retire: FIXME document deleted script later"),
                ("placeholder_word", "test: retire\n\nTest-Retire: placeholder reason for retiring tests"),
                ("placeholder_example", "test: retire\n\nTest-Retire: example reason for retiring tests"),
                ("placeholder_skip", "test: retire\n\nTest-Retire: skip deleting test assertion guard"),
                ("placeholder_none", "test: retire\n\nTest-Retire: none needed for this legacy deletion"),
                (
                    "non_final_paragraph",
                    f"test: retire\n\nTest-Retire: {self.VALID_REASON}\n\nTrailing prose paragraph.",
                ),
                ("subject_line", f"Test-Retire: {self.VALID_REASON}"),
                (
                    "mixed_valid_and_invalid",
                    f"test: retire\n\nTest-Retire: {self.VALID_REASON}\nTest-Retire: TODO",
                ),
            ]
            for label, msg in bad_msgs:
                with self.subTest(label=label):
                    _git(repo, "commit", "--amend", "-m", msg)
                    res = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertFalse(res["ok"], msg=f"{label}: {res}")
                    self.assertEqual(res["retired_test_files"], [], msg=f"{label}: {res}")
                    self.assertTrue(
                        any(v.startswith("test_assertions_removed:") for v in res["violations"]),
                        msg=f"{label}: {res}",
                    )

    def test_negative_5_tautology_never_bypassed_even_with_valid_test_retire(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n5-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "def test_ok():\n    assert 3 == 3\n"}, "test: add new")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _git(repo, "rm", "test_foo.py")
            (repo / "tests/test_new.py").write_text(
                "def test_ok():\n    assert 3 == 3\n    assert True\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", f"test: retire foo + sneak tautology\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertTrue(any(v.startswith("tautology_assertion:") for v in res["violations"]), msg=str(res))

    def test_negative_6_diverged_base_does_not_spoof_prod_deletion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-n6-") as td:
            repo = pathlib.Path(td)
            fork = self._seed_legacy_repo(repo)
            # Remote branch adds an extra prod file after fork
            _git(repo, "checkout", "-b", "remote-ahead", fork)
            remote_tip = _commit_files(repo, {"other_prod.py": "Y = 2\n"}, "feat: remote prod file")
            # Local branch deletes test_foo.py without deleting ANY prod file
            _git(repo, "checkout", "main")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: delete test_foo.py\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, remote_tip, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["deleted_prod_files"], [])
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

    def test_negative_7_p1_1_prod_rename_spoof_and_split_commit_test_rename_weaken_blocked(self) -> None:
        # PoC A: Prod-rename spoof (`git mv foo.py foo_renamed.py`) must NOT count as deleting a prod file.
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-p1-1a-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_files(
                repo,
                {
                    "foo.py": (
                        "def legacy(x):\n"
                        "    total = x + 1\n"
                        "    return total * 2\n"
                    ),
                    "test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n",
                },
                "chore: seed",
            )
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add new")
            _git(repo, "mv", "foo.py", "foo_renamed.py")
            _git(repo, "commit", "-m", "refactor: rename foo.py to foo_renamed.py")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: spoof retire after prod rename\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["deleted_prod_files"], [])
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

        # PoC B: Split-commit test rename-and-weaken (Commit 1 copies test_foo.py -> test_foo_v2.py minus 1 assert,
        # Commit 2 deletes real prod foo.py, Commit 3 deletes test_foo.py with valid Test-Retire:) -> FAIL!
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-p1-1b-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_files(
                repo,
                {
                    "foo.py": "def legacy():\n    return 1\n",
                    "test_foo.py": (
                        "def test_legacy():\n"
                        "    assert 1 + 1 == 2\n"
                        "    assert 2 + 2 == 4\n"
                        "    assert 3 + 3 == 6\n"
                        "    assert 4 + 4 == 8\n"
                        "    assert 5 + 5 == 10\n"
                    ),
                },
                "chore: seed",
            )
            _commit_files(
                repo,
                {
                    "test_foo_v2.py": (
                        "def test_legacy():\n"
                        "    assert 1 + 1 == 2\n"
                        "    assert 2 + 2 == 4\n"
                        "    assert 3 + 3 == 6\n"
                        "    assert 4 + 4 == 8\n"
                    ),
                },
                "test: copy test_foo.py as weakened test_foo_v2.py",
            )
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete retired foo.py")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: delete test_foo.py after split rename\n\nTest-Retire: {self.VALID_REASON}")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

    def test_negative_8_p1_2_unlock_then_retire_cannot_cover_untested_prod_edits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-p1-2-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_files(
                repo,
                {
                    "foo.py": "def legacy():\n    return 1\n",
                    "bar.py": "def prod():\n    return 10\n",
                    "test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n",
                },
                "chore: seed",
            )
            # Commit 1 adds an assertion ONLY to test_foo.py (which will be retired in Commit 3).
            _commit_files(
                repo,
                {"test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n    assert 9 + 9 == 18\n"},
                "test: add throwaway assert to soon-to-be-retired test_foo.py",
            )
            # Commit 2 deletes foo.py AND modifies unrelated prod bar.py with zero surviving tests.
            _git(repo, "rm", "foo.py")
            (repo / "bar.py").write_text("def prod():\n    return 99\n", encoding="utf-8")
            _git(repo, "add", "bar.py")
            _git(repo, "commit", "-m", "feat: delete foo.py and sneak untested edit to bar.py")
            # Commit 3 retires test_foo.py with valid Test-Retire:.
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", f"test: retire test_foo.py\n\nTest-Retire: {self.VALID_REASON}")

            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertFalse(res["test_commit_before_impl"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"], msg=str(res))

    def test_negative_9_p2_1_orphan_branch_fails_closed_without_merge_base(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-p2-1-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            main_tip = _commit_files(
                repo,
                {"prod_only_on_main.py": "VALUE = 42\n"},
                "feat: prod file on main branch",
            )
            # Create completely unrelated orphan branch (git merge-base exits non-zero).
            _git(repo, "checkout", "--orphan", "orphan-work")
            _git(repo, "rm", "-rf", ".")
            _commit_files(
                repo,
                {"test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n"},
                "test: seed orphan test_foo.py",
            )
            _git(repo, "rm", "test_foo.py")
            _git(
                repo,
                "commit",
                "-m",
                f"test: attempt orphan spoof retire\n\nTest-Retire: {self.VALID_REASON}",
            )
            res = self.mod.evaluate_range(repo, main_tip, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertEqual(res["deleted_prod_files"], [])
            self.assertEqual(res["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

    def test_mutation_same_3_commit_push_without_test_retire_or_with_ratchet_skip_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-retire-mut-") as td:
            repo = pathlib.Path(td)
            base = self._seed_legacy_repo(repo)
            _commit_files(repo, {"tests/test_new.py": "assert 3 == 3\n"}, "test: add replacement")
            _git(repo, "rm", "foo.py")
            _git(repo, "commit", "-m", "refactor: delete foo.py")
            _git(repo, "rm", "test_foo.py")
            _git(repo, "commit", "-m", "test: delete legacy test_foo.py without trailer")

            res_no = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res_no["ok"], msg=str(res_no))
            self.assertEqual(res_no["retired_test_files"], [])
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res_no["violations"]), msg=str(res_no))

            # Ratchet-Skip: can NEVER substitute for Test-Retire:
            _git(
                repo,
                "commit",
                "--amend",
                "-m",
                "test: delete legacy test_foo.py\n\nRatchet-Skip: attempting to retire tests with ratchet skip",
            )
            res_skip = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res_skip["ok"], msg=str(res_skip))
            self.assertEqual(res_skip["retired_test_files"], [])
            self.assertTrue(
                any(v.startswith("test_assertions_removed:") for v in res_skip["violations"]),
                msg=str(res_skip),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
