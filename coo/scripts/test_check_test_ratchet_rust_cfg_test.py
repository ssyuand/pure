#!/usr/bin/env python3
"""Unit & temp-repo integration tests for Rust #[cfg(test)] diff classification
in coo/scripts/check-test-ratchet.py.

Zero external dependencies (stdlib only).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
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
    loader = importlib.machinery.SourceFileLoader("check_test_ratchet", str(CHECKER_PATH))
    spec = importlib.util.spec_from_loader("check_test_ratchet", loader)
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


def _init_repo(repo: pathlib.Path) -> str:
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _commit_file(repo: pathlib.Path, rel: str, content: str, msg: str) -> str:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    _git(repo, "add", rel)
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


class TestRustCfgTestParserUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_ratchet()

    def test_cfg_predicates_positive_test_only(self) -> None:
        cases = [
            "#[cfg(test)]\nmod tests { fn f() {} }\n",
            "#[cfg(all(test, unix))]\nmod tests { fn f() {} }\n",
            "#[cfg(all(unix, not(windows), test))]\nmod tests { fn f() {} }\n",
            '#[cfg(all(test, feature = "integration"))]\nmod tests { fn f() {} }\n',
            "#[cfg(all(test, any(unix, windows)))]\nmod tests { fn f() {} }\n",
            "#[cfg(any(all(test, unix), all(test, windows)))]\nmod tests { fn f() {} }\n",
            "#[cfg(any(test))]\nmod tests { fn f() {} }\n",
            "#[cfg(not(not(test)))]\nmod tests { fn f() {} }\n",
            "#[cfg(all(not(test), test))]\nmod tests { fn f() {} }\n",
            "#[cfg(test)]\nmod external_tests;\n",
            "#[cfg(/* inline comment */ test)]\nmod tests { fn f() {} }\n",
            "#[cfg(\n    all(\n        test,\n        unix,\n    )\n)]\nmod tests { fn f() {} }\n",
        ]
        for src in cases:
            with self.subTest(src=src.splitlines()[0]):
                info = self.mod.parse_rust_cfg_test_info(src)
                self.assertIsNotNone(info)
                assert info is not None
                line_count = len(src.splitlines())
                self.assertEqual(info.cfg_test_lines, set(range(1, line_count + 1)))
                self.assertEqual(info.prod_tokens, ())

    def test_cfg_predicates_negative_production_fail_closed(self) -> None:
        cases = [
            "#[cfg(not(test))]\nmod prod { fn f() {} }\n",
            "#[cfg(any(test, unix))]\nmod prod { fn f() {} }\n",
            '#[cfg(any(test, feature = "bench"))]\nmod prod { fn f() {} }\n',
            "#[cfg(all(not(test), unix))]\nmod prod { fn f() {} }\n",
            "#[cfg(not(all(test, unix)))]\nmod prod { fn f() {} }\n",
            "#[cfg(not(any(test, unix)))]\nmod prod { fn f() {} }\n",
            '#[cfg(feature = "test")]\nmod prod { fn f() {} }\n',
            '#[cfg(all(feature = "test", unix))]\nmod prod { fn f() {} }\n',
            "#[cfg(test_helpers)]\nmod prod { fn f() {} }\n",
            "#[cfg(false)]\nmod prod { fn f() {} }\n",
            "#[cfg(any())]\nmod prod { fn f() {} }\n",
            "#[cfg_attr(test, allow(dead_code))]\npub fn prod() {}\n",
            "#[my_crate::cfg(test)]\npub fn prod() {}\n",
            "#![cfg(test)]\npub fn prod() {}\n",
            "#[cfg(test, unix)]\npub fn prod() {}\n",
            "#[cfg(not(test, unix))]\npub fn prod() {}\n",
            "#[cfg()]\npub fn prod() {}\n",
        ]
        for src in cases:
            with self.subTest(src=src.splitlines()[0]):
                info = self.mod.parse_rust_cfg_test_info(src)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info.cfg_test_lines, set())
                self.assertTrue(len(info.prod_tokens) > 0)

    def test_all_cfg_test_item_forms_and_stacked_attrs(self) -> None:
        src = (
            "pub fn prod() -> i32 { 1 }\n"
            "#[cfg(test)]\n"
            "use std::collections::{\n"
            "    HashMap,\n"
            "    HashSet,\n"
            "};\n"
            "#[cfg(test)]\n"
            "const LIMIT: usize = 10;\n"
            "#[cfg(test)]\n"
            'static LABEL: &str = "ok";\n'
            "#[cfg(test)]\n"
            "struct Helper { x: i32 }\n"
            "#[cfg(test)]\n"
            "struct TupleHelper(i32);\n"
            "#[cfg(test)]\n"
            "impl Helper {\n"
            "    fn val(&self) -> i32 { self.x }\n"
            "}\n"
            "#[cfg(test)]\n"
            "fn helper_fn() -> i32 { 7 }\n"
            "#[cfg(test)]\n"
            "#[allow(dead_code)]\n"
            "mod tests_a {\n"
            "    use super::*;\n"
            "}\n"
            "#[allow(dead_code)]\n"
            "#[cfg(test)]\n"
            "mod tests_b {\n"
            "    use super::*;\n"
            "}\n"
            "pub struct ProdType;\n"
            "impl ProdType {\n"
            "    pub fn prod_method(&self) -> i32 { 1 }\n"
            "    #[cfg(test)]\n"
            "    pub(crate) fn test_only_ctor() -> Self { Self }\n"
            "}\n"
        )
        info = self.mod.parse_rust_cfg_test_info(src)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertNotIn(1, info.cfg_test_lines)
        for ln in range(2, 31):
            self.assertIn(ln, info.cfg_test_lines, msg=f"expected line {ln} in cfg_test_lines")
        self.assertNotIn(31, info.cfg_test_lines)
        self.assertNotIn(32, info.cfg_test_lines)
        self.assertNotIn(33, info.cfg_test_lines)
        self.assertIn(34, info.cfg_test_lines)
        self.assertIn(35, info.cfg_test_lines)
        self.assertNotIn(36, info.cfg_test_lines)

    def test_braces_in_strings_raw_strings_chars_comments_and_spoofs(self) -> None:
        src = (
            "pub fn prod() -> &'static str {\n"
            '    // #[cfg(test)] mod fake1 {\n'
            '    /* outer /* inner */ #[cfg(test)] mod fake2 { */\n'
            '    let s = "line1\n'
            "#[cfg(test)]\n"
            "mod fake3 {\n"
            '    pub fn x() {}\n'
            '}";\n'
            "    s\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    const R: &str = r#\"\n"
            "}\n"
            '"#;\n'
            "    const BR: &[u8] = br#\"}\"#;\n"
            "    const C1: char = '}';\n"
            "    const C2: char = '{';\n"
            "    const C3: char = '\\u{7d}';\n"
            "    const B1: u8 = b'}';\n"
            "    // } unmatched comment brace\n"
            "    /* } /* nested } */ */\n"
            "    #[test]\n"
            "    fn after_tricky_literals() {\n"
            "        assert_eq!(C1, '}');\n"
            "    }\n"
            "}\n"
        )
        info = self.mod.parse_rust_cfg_test_info(src)
        self.assertIsNotNone(info)
        assert info is not None
        for ln in range(1, 11):
            self.assertNotIn(ln, info.cfg_test_lines, msg=f"spoofed prod line {ln} leaked into cfg_test_lines")
        for ln in range(11, 28):
            self.assertIn(ln, info.cfg_test_lines, msg=f"real cfg(test) line {ln} missed")

    def test_same_line_prod_and_cfg_test_excluded_fail_closed(self) -> None:
        src = "pub fn prod() -> i32 { 1 } #[cfg(test)] use std::io;\n"
        info = self.mod.parse_rust_cfg_test_info(src)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertNotIn(1, info.cfg_test_lines)

    def test_parse_errors_return_none_fail_closed(self) -> None:
        broken_cases = [
            "pub fn prod() {\n#[cfg(test)]\nmod tests {\n",  # unbalanced brace
            "pub fn prod() {}\n#[cfg(test)]\nmod tests { } }\n",  # extra closing brace
            "pub fn prod() {}\n/* unclosed block comment\n#[cfg(test)]\nmod tests {}\n",
            'pub fn prod() {}\nconst S: &str = "unclosed\n#[cfg(test)]\nmod tests {}\n',
            'pub fn prod() {}\nconst S: &str = r#"unclosed\n#[cfg(test)]\nmod tests {}\n',
            "pub fn prod() {}\n#[cfg(test)]\n",  # dangling attr at EOF
            "#[cfg(test)]\nmod broken\npub fn prod() {}\n",  # malformed mod header
        ]
        for src in broken_cases:
            with self.subTest(src=src[:40]):
                self.assertIsNone(self.mod.parse_rust_cfg_test_info(src))

    def test_real_pure_rust_corpus_parses_cleanly(self) -> None:
        rs_files = sorted((REPO_ROOT / "coo" / "rust").rglob("*.rs"))
        rs_files = [p for p in rs_files if "target" not in p.parts]
        self.assertGreaterEqual(len(rs_files), 20)
        failures: list[str] = []
        for path in rs_files:
            src = path.read_text(encoding="utf-8")
            info = self.mod.parse_rust_cfg_test_info(src)
            if info is None:
                failures.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual(failures, [], msg=f"real Rust files failed to parse: {failures}")

        # Verify pure-guard #[cfg(unix)] items are never classified as cfg(test).
        pg_src = (REPO_ROOT / "coo/rust/pure-guard/src/lib.rs").read_text(encoding="utf-8")
        pg_info = self.mod.parse_rust_cfg_test_info(pg_src)
        assert pg_info is not None
        self.assertNotIn(11, pg_info.cfg_test_lines)  # #[cfg(unix)] use std::ffi::c_int;
        self.assertNotIn(12, pg_info.cfg_test_lines)
        self.assertTrue(len(pg_info.cfg_test_lines) > 0)  # has real #[cfg(test)] mod tests

        # Verify pure-discord #[cfg(test)] use lines and impl #[cfg(test)] methods are found.
        pd_main = (REPO_ROOT / "coo/rust/pure-discord/src/main.rs").read_text(encoding="utf-8")
        pd_main_info = self.mod.parse_rust_cfg_test_info(pd_main)
        assert pd_main_info is not None
        self.assertTrue(len(pd_main_info.cfg_test_lines) > 0)

    def test_p1_rust2024_syntax_bom_raw_ident_cr_string_and_macros(self) -> None:
        src = (
            "\ufeff"
            "pub trait Marker { fn call(&self); }\n"
            "impl Marker for fn() { fn call(&self) {} }\n"
            "impl Marker for unsafe extern \"C\" fn(i32) -> i32 { fn call(&self) {} }\n"
            "pub fn capture<'a>(s: &'a str) -> impl Iterator<Item = char> + use<'a> { s.chars() }\n"
            "pub type Alias<'a> = impl Iterator<Item = &'a str> + use<'a>;\n"
            "pub fn gen_attr<#[allow(unused)] T>(x: T) -> T { x }\n"
            "pub fn r#mod() -> &'static std::ffi::CStr { cr#\"}\n#[cfg(test)]\n\"# }\n"
            "macro_rules! m_brace { () => { 1 }; }\n"
            "macro_rules! m_paren ( () => { 1 }; );\n"
            "macro_rules! m_brack [ () => { 1 }; ];\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::r#mod;\n"
            '    const C: &std::ffi::CStr = cr#"}"#;\n'
            "    #[test]\n"
            "    fn ok() { assert_eq!(m_brace!(), 1); }\n"
            "}\n"
        )
        info = self.mod.parse_rust_cfg_test_info(src)
        self.assertIsNotNone(info)
        assert info is not None
        for ln in range(1, 13):
            self.assertNotIn(ln, info.cfg_test_lines, msg=f"prod line {ln} leaked into cfg_test_lines")
        for ln in range(13, 20):
            self.assertIn(ln, info.cfg_test_lines, msg=f"cfg(test) line {ln} missing")

        # Broken headers with `use` (not `use<`) or `fn` (not `fn(`) still fail closed.
        self.assertIsNone(self.mod.parse_rust_cfg_test_info("#[cfg(test)]\nfn broken\nuse std::io;\n"))
        self.assertIsNone(self.mod.parse_rust_cfg_test_info("#[cfg(test)]\nstruct Broken\nfn prod() {}\n"))

    def test_p2_test_attrs_and_nested_cfg_test_in_prod_bodies(self) -> None:
        src = (
            "pub struct Config {\n"
            "    pub port: u16,\n"
            "    #[cfg(test)]\n"
            "    pub mock: bool,\n"
            "}\n"
            "pub fn run(x: i32) -> i32 {\n"
            "    #[cfg(test)]\n"
            "    let _trace = x;\n"
            "    match x {\n"
            "        #[cfg(test)]\n"
            "        99 => 0,\n"
            "        v => v,\n"
            "    }\n"
            "}\n"
            "#[core::prelude::v1::test]\n"
            "fn bare_core_test() { assert_eq!(1, 1); }\n"
            '#[tokio::test(flavor = "multi_thread")]\n'
            "async fn tokio_test() { assert_eq!(2, 2); }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "}\n"
        )
        info = self.mod.parse_rust_cfg_test_info(src)
        self.assertIsNotNone(info)
        assert info is not None
        # `#[cfg(test)]` inside struct field, fn statement, match arm, and bare `#[*::test]` stay out of pure cfg_test_lines.
        for ln in range(1, 19):
            self.assertNotIn(ln, info.cfg_test_lines, msg=f"line {ln} should stay fail-closed prod")
        # Bare `#[core::prelude::v1::test]` and `#[tokio::test(...)]` ARE tracked in test_attr_lines for assertion checks.
        for ln in (15, 16, 17, 18):
            self.assertIn(ln, info.test_attr_lines, msg=f"line {ln} missing from test_attr_lines")
        for ln in (19, 20, 21, 22):
            self.assertIn(ln, info.cfg_test_lines, msg=f"line {ln} missing from cfg_test_lines")

    def test_p1_2_deep_nesting_fails_closed_without_recursion_error(self) -> None:
        deep_cases = [
            ("braces_1200", "{ " * 1200 + " }" * 1200),
            ("mods_1200", "mod m { " * 1200 + " }" * 1200),
            ("cfg_not_1200", "#[cfg(" + "not(" * 1200 + "test" + ")" * 1200 + ")]\nfn f() {}\n"),
            ("cfg_not_100", "#[cfg(" + "not(" * 100 + "test" + ")" * 100 + ")]\nfn f() {}\n"),
        ]
        for label, src in deep_cases:
            with self.subTest(label=label):
                info = self.mod.parse_rust_cfg_test_info(src)
                if label == "cfg_not_100":
                    # 100 parens tokenizes (<256) but exceeds _RUST_MAX_CFG_PRED_DEPTH=64 -> fail closed as prod.
                    self.assertIsNotNone(info)
                    assert info is not None
                    self.assertEqual(info.cfg_test_lines, set())
                else:
                    self.assertIsNone(info)
                # Fallback negative scanner must also handle deep nesting without RecursionError.
                _ = self.mod._rust_fallback_test_lines(src)

    def test_p1_3_split_lf_lines_ignores_formfeed_and_unicode_line_separators(self) -> None:
        src = "// \x0c formfeed and \u2028 line-sep and \u2029 para-sep\npub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\n"
        self.assertEqual(len(self.mod._split_lf_lines(src)), 6)
        code_lines = self.mod._parse_code_lines(src, "src/lib.rs")
        self.assertEqual(sorted(code_lines.keys()), [1, 2, 3, 4, 5, 6])
        info = self.mod.parse_rust_cfg_test_info(src)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.cfg_test_lines, {3, 4, 5, 6})


class TestRustCfgTestRatchetEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_ratchet()

    def test_pos_1_commit_import_fix_inside_cfg_test_mod_passes(self) -> None:
        """Exact live scenario: fixing missing `use super::{...}` inside #[cfg(test)] mod."""
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-pos1-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn helper_a() -> i32 { 1 }\n"
                "pub fn should_restore_state() -> bool { true }\n\n"
                "#[cfg(test)]\n"
                "mod lifecycle_tests {\n"
                "    use super::{helper_a};\n"
                "    #[test]\n"
                "    fn checks_a() {\n"
                "        assert_eq!(helper_a(), 1);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init lib")
            v2 = v1.replace(
                "    use super::{helper_a};",
                "    use super::{helper_a, should_restore_state};",
            )
            _commit_file(repo, "src/lib.rs", v2, "fix(test): import missing helper in lifecycle_tests")

            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertTrue(res["test_commit_before_impl"], msg=str(res))
            self.assertEqual(res["violations"], [], msg=str(res))
            self.assertIn("src/lib.rs", res["test_files"])
            self.assertEqual(res["impl_files"], [])

            cli = subprocess.run(
                [sys.executable, str(CHECKER_PATH), "--repo", str(repo), "--base", base, "--head", "HEAD"],
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(cli.returncode, 0, msg=cli.stdout + cli.stderr)
            self.assertIn("TEST_RATCHET PASS", cli.stdout)
            self.assertIn("test_before_impl=True", cli.stdout)
            self.assertIn("violations=[]", cli.stdout)

    def test_pos_stacked_attrs_cfg_all_and_item_variants_pass(self) -> None:
        variants = [
            (
                "stacked_cfg_first",
                "pub fn prod() -> i32 { 1 }\n\n#[cfg(test)]\n#[allow(dead_code)]\nmod tests {\n    use super::*;\n    fn helper() -> i32 { 1 }\n}\n",
                "pub fn prod() -> i32 { 1 }\n\n#[cfg(test)]\n#[allow(dead_code)]\nmod tests {\n    use super::*;\n    fn helper() -> i32 { 2 }\n}\n",
            ),
            (
                "stacked_allow_first",
                "pub fn prod() -> i32 { 1 }\n\n#[allow(dead_code)]\n#[cfg(test)]\nmod tests {\n    use super::*;\n    fn helper() -> i32 { 1 }\n}\n",
                "pub fn prod() -> i32 { 1 }\n\n#[allow(dead_code, unused_imports)]\n#[cfg(test)]\nmod tests {\n    use super::*;\n    fn helper() -> i32 { 2 }\n}\n",
            ),
            (
                "cfg_test_use_item",
                "pub fn prod() -> i32 { 1 }\n#[cfg(test)]\nuse std::io;\n",
                "pub fn prod() -> i32 { 1 }\n#[cfg(test)]\nuse std::io;\n#[cfg(test)]\nuse std::fmt;\n",
            ),
            (
                "cfg_all_test_unix",
                "pub fn prod() -> i32 { 1 }\n#[cfg(all(test, unix))]\nfn helper() -> i32 { 1 }\n",
                "pub fn prod() -> i32 { 1 }\n#[cfg(all(test, unix))]\nfn helper() -> i32 { 2 }\n",
            ),
            (
                "cfg_test_const_static_struct_impl",
                "pub fn prod() -> i32 { 1 }\n#[cfg(test)]\nconst N: i32 = 1;\n#[cfg(test)]\nstatic S: &str = \"a\";\n#[cfg(test)]\nstruct M { v: i32 }\n#[cfg(test)]\nimpl M { fn v(&self) -> i32 { self.v } }\n",
                "pub fn prod() -> i32 { 1 }\n#[cfg(test)]\nconst N: i32 = 2;\n#[cfg(test)]\nstatic S: &str = \"b\";\n#[cfg(test)]\nstruct M { v: i32, w: i32 }\n#[cfg(test)]\nimpl M { fn v(&self) -> i32 { self.v + self.w } }\n",
            ),
            (
                "braces_in_raw_string_char_comment_inside_cfg_test",
                (
                    "pub fn prod() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    '    const R: &str = r#"}"#;\n'
                    "    const C: char = '}';\n"
                    "    // }\n"
                    "    fn helper() -> i32 { 1 }\n"
                    "}\n"
                ),
                (
                    "pub fn prod() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    '    const R: &str = r#"}"#;\n'
                    "    const C: char = '}';\n"
                    "    // }\n"
                    "    fn helper() -> i32 { 2 }\n"
                    "}\n"
                ),
            ),
            (
                "cfg_test_method_inside_impl",
                (
                    "pub struct Client;\n"
                    "impl Client {\n"
                    "    pub fn prod(&self) -> i32 { 1 }\n"
                    "    #[cfg(test)]\n"
                    "    pub(crate) fn mock_helper(&self) -> i32 { 1 }\n"
                    "}\n"
                ),
                (
                    "pub struct Client;\n"
                    "impl Client {\n"
                    "    pub fn prod(&self) -> i32 { 1 }\n"
                    "    #[cfg(test)]\n"
                    "    pub(crate) fn mock_helper(&self) -> i32 { 2 }\n"
                    "}\n"
                ),
            ),
        ]
        for label, v1, v2 in variants:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix=f"ratchet-cfg-{label}-") as td:
                    repo = pathlib.Path(td)
                    _init_repo(repo)
                    base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
                    _commit_file(repo, "src/lib.rs", v2, f"test: edit {label}")
                    res = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertTrue(res["ok"], msg=f"{label}: {res}")
                    self.assertTrue(res["test_commit_before_impl"], msg=f"{label}: {res}")
                    self.assertEqual(res["violations"], [], msg=f"{label}: {res}")
                    self.assertEqual(res["impl_files"], [], msg=f"{label}: {res}")

    def test_pos_2_commit_tdd_in_same_rust_file_passes(self) -> None:
        """Commit 1 adds #[test] inside src/lib.rs #[cfg(test)]; Commit 2 edits prod code."""
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-2c-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn adds() {\n"
                "        assert_eq!(add(1, 2), 3);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn adds() {\n"
                "        assert_eq!(add(1, 2), 3);\n"
                "    }\n"
                "    #[test]\n"
                "    fn saturates() {\n"
                "        assert_eq!(add(i32::MAX, 1), i32::MAX);\n"
                "    }\n"
                "}\n"
            )
            _commit_file(repo, "src/lib.rs", v2, "test: lock saturating add")
            v3 = v2.replace(
                "pub fn add(a: i32, b: i32) -> i32 { a + b }",
                "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }",
            )
            _commit_file(repo, "src/lib.rs", v3, "fix: saturate add overflow")

            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertTrue(res["test_commit_before_impl"], msg=str(res))
            self.assertEqual(res["violations"], [], msg=str(res))

    def test_pos_2_commit_appending_brand_new_cfg_test_block_with_blank_separator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-append-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = "pub fn double(x: i32) -> i32 { x + x }\n"
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = (
                "pub fn double(x: i32) -> i32 { x + x }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn doubles() {\n"
                "        assert_eq!(double(3), 6);\n"
                "    }\n"
                "}\n"
            )
            _commit_file(repo, "src/lib.rs", v2, "test: add cfg(test) module")
            v3 = v2.replace("x + x", "x.saturating_mul(2)")
            _commit_file(repo, "src/lib.rs", v3, "fix: use saturating_mul")

            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertTrue(res["test_commit_before_impl"], msg=str(res))
            self.assertEqual(res["violations"], [], msg=str(res))

    def test_neg_mixed_prod_and_cfg_test_edit_in_one_commit_still_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-mix-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::add;\n"
                "    #[test]\n"
                "    fn adds() {\n"
                "        assert_eq!(add(1, 2), 3);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = (
                "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn adds() {\n"
                "        assert_eq!(add(1, 2), 3);\n"
                "    }\n"
                "}\n"
            )
            _commit_file(repo, "src/lib.rs", v2, "fix: mixed prod and cfg(test) import")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])
            self.assertIn("src/lib.rs", res["impl_files"])

    def test_neg_mut_b_assertionless_cfg_test_commit_does_not_unlock_later_prod(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-mutb-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::add;\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = v1.replace("use super::add;", "use super::*;")
            _commit_file(repo, "src/lib.rs", v2, "test: import only with zero assertions")
            v3 = v2.replace("a + b", "a.saturating_add(b)")
            _commit_file(repo, "src/lib.rs", v3, "fix: prod without real test")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

    def test_neg_reverse_order_prod_before_cfg_test_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-rev-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = v1.replace("a + b", "a.saturating_add(b)")
            _commit_file(repo, "src/lib.rs", v2, "fix: prod first")
            v3 = v2.replace(
                "    use super::*;\n",
                "    use super::*;\n    #[test]\n    fn late() { assert_eq!(add(1, 1), 2); }\n",
            )
            _commit_file(repo, "src/lib.rs", v3, "test: add test after prod")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("test_commit_after_impl", res["violations"])

    def test_neg_cfg_not_test_and_cfg_any_fail_closed(self) -> None:
        attrs = [
            "#[cfg(not(test))]",
            "#[cfg(any(test, unix))]",
            '#[cfg(any(test, feature = "bench"))]',
            '#[cfg(feature = "test")]',
            "#[cfg_attr(test, allow(dead_code))]",
        ]
        for attr in attrs:
            with self.subTest(attr=attr):
                with tempfile.TemporaryDirectory(prefix="ratchet-cfg-prod-") as td:
                    repo = pathlib.Path(td)
                    _init_repo(repo)
                    v1 = f"{attr}\npub fn prod_path() -> i32 {{ 1 }}\n"
                    base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
                    v2 = f"{attr}\npub fn prod_path() -> i32 {{ 2 }}\n"
                    _commit_file(repo, "src/lib.rs", v2, "fix: edit prod cfg")
                    res = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertFalse(res["ok"], msg=f"{attr}: {res}")
                    self.assertIn("no_test_first_commit", res["violations"])

                    # Even adding assert_eq! inside #[cfg(not(test))] / #[cfg(any(test, unix))] must NOT count as test.
                    v3 = f"{attr}\npub fn prod_path() -> i32 {{ assert_eq!(1, 1); 3 }}\n"
                    _commit_file(repo, "src/lib.rs", v3, "fix: prod assert")
                    res2 = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertFalse(res2["ok"], msg=f"{attr} assert: {res2}")
                    self.assertIn("no_test_first_commit", res2["violations"])

    def test_neg_spoofed_cfg_test_in_comments_and_strings_fails(self) -> None:
        cases = [
            (
                "line_comment",
                "// #[cfg(test)]\npub fn prod() -> i32 { 1 }\n",
                "// #[cfg(test)]\npub fn prod() -> i32 { 2 }\n",
            ),
            (
                "string_literal",
                'pub fn prod() -> &\'static str { "#[cfg(test)] mod x {" }\n',
                'pub fn prod() -> &\'static str { "#[cfg(test)] mod y {" }\n',
            ),
            (
                "multiline_string",
                'const S: &str = "a\n#[cfg(test)]\nmod fake {\n";\npub fn prod() -> i32 { 1 }\n',
                'const S: &str = "a\n#[cfg(test)]\nmod fake {\n";\npub fn prod() -> i32 { 2 }\n',
            ),
            (
                "nested_block_comment",
                "/* outer /* inner */ #[cfg(test)] mod fake { */\npub fn prod() -> i32 { 1 }\n",
                "/* outer /* inner */ #[cfg(test)] mod fake { */\npub fn prod() -> i32 { 2 }\n",
            ),
        ]
        for label, v1, v2 in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix=f"ratchet-cfg-spoof-{label}-") as td:
                    repo = pathlib.Path(td)
                    _init_repo(repo)
                    base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
                    _commit_file(repo, "src/lib.rs", v2, f"fix: spoof {label}")
                    res = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertFalse(res["ok"], msg=f"{label}: {res}")
                    self.assertIn("no_test_first_commit", res["violations"])

    def test_neg_removing_assert_inside_pure_cfg_test_still_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-rmassert-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn adds() {\n"
                "        assert_eq!(add(1, 2), 3);\n"
                "        assert!(add(2, 2) == 4);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = v1.replace("        assert!(add(2, 2) == 4);\n", "")
            _commit_file(
                repo,
                "src/lib.rs",
                v2,
                "test: drop assert in cfg(test)\n\nRatchet-Skip: attempting bypass on removal",
            )
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertGreater(res["assertions_removed"], 0)
            self.assertTrue(
                any(v.startswith("test_assertions_removed:") for v in res["violations"]),
                msg=str(res),
            )

    def test_neg_unbalanced_braces_and_truncated_file_fail_closed(self) -> None:
        cases = [
            (
                "unbalanced_head",
                "pub fn p() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    fn h() -> i32 { 1 }\n}\n",
                "pub fn p() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    fn h() -> i32 { 2 \n}\n",
            ),
            (
                "unbalanced_base",
                "pub fn p() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    fn h() -> i32 { 1 \n}\n",
                "pub fn p() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    fn h() -> i32 { 2 }\n}\n",
            ),
        ]
        for label, v1, v2 in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix=f"ratchet-cfg-unbal-{label}-") as td:
                    repo = pathlib.Path(td)
                    _init_repo(repo)
                    base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
                    _commit_file(repo, "src/lib.rs", v2, f"fix: {label}")
                    res = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertFalse(res["ok"], msg=f"{label}: {res}")
                    self.assertIn("no_test_first_commit", res["violations"])

    def test_neg_escape_attacks_promoting_or_demoting_prod_fail_closed(self) -> None:
        cases = [
            (
                "delete_cfg_test_attr",
                "pub fn prod() -> i32 { 1 }\n#[cfg(test)]\npub fn sneaky() -> i32 { 9 }\n",
                "pub fn prod() -> i32 { 1 }\npub fn sneaky() -> i32 { 9 }\n",
            ),
            (
                "move_closing_brace_up",
                "#[cfg(test)]\nmod tests {\n    fn a() {}\n    pub fn sneaky() {}\n}\n",
                "#[cfg(test)]\nmod tests {\n    fn a() {}\n}\npub fn sneaky() {}\n",
            ),
            (
                "add_cfg_test_above_prod",
                "pub fn prod() -> i32 { 1 }\n",
                "#[cfg(test)]\npub fn prod() -> i32 { 1 }\n",
            ),
            (
                "same_line_prod_mutation",
                "pub fn prod() -> i32 { 1 } #[cfg(test)] use std::io;\n",
                "pub fn prod() -> i32 { 2 } #[cfg(test)] use std::io;\n",
            ),
        ]
        for label, v1, v2 in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix=f"ratchet-cfg-esc-{label}-") as td:
                    repo = pathlib.Path(td)
                    _init_repo(repo)
                    base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
                    _commit_file(repo, "src/lib.rs", v2, f"fix: {label}")
                    res = self.mod.evaluate_range(repo, base, "HEAD")
                    self.assertFalse(res["ok"], msg=f"{label}: {res}")
                    self.assertIn("no_test_first_commit", res["violations"])

    def test_neg_rename_delete_mode_binary_fail_closed(self) -> None:
        v1 = "pub fn prod() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    fn h() -> i32 { 1 }\n}\n"

        # Rename + edit inside cfg(test) -> fail closed.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-ren-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_file(repo, "src/a.rs", v1, "feat: init")
            _git(repo, "mv", "src/a.rs", "src/b.rs")
            (repo / "src/b.rs").write_text(v1.replace("1 }\n}", "2 }\n}"), encoding="utf-8")
            _git(repo, "add", "src/b.rs")
            _git(repo, "commit", "-m", "refactor: rename with cfg(test) edit")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

        # Delete -> fail closed.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-del-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_file(repo, "src/a.rs", v1, "feat: init")
            _git(repo, "rm", "src/a.rs")
            _git(repo, "commit", "-m", "chore: delete rust file")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

        # Mode-only chmod -> fail closed.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-mode-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            base = _commit_file(repo, "src/a.rs", v1, "feat: init")
            os.chmod(repo / "src/a.rs", 0o755)
            _git(repo, "add", "src/a.rs")
            _git(repo, "commit", "-m", "chore: chmod")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

        # Binary .rs file (including invalid UTF-8 bytes) -> fail closed without crashing.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-bin-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            (repo / "src").mkdir()
            (repo / "src/bin_data.rs").write_bytes(
                b"\xff\xfe\x00pub fn p() {}\n#[cfg(test)]\nmod t { fn h() -> i32 { 1 } }\n"
            )
            _git(repo, "add", "src/bin_data.rs")
            _git(repo, "commit", "-m", "feat: init binary rs")
            base = _git(repo, "rev-parse", "HEAD").stdout.strip()
            (repo / "src/bin_data.rs").write_bytes(
                b"\xff\xfe\x00pub fn p() {}\n#[cfg(test)]\nmod t { fn h() -> i32 { 2 } }\n"
            )
            _git(repo, "add", "src/bin_data.rs")
            _git(repo, "commit", "-m", "fix: edit binary rs")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

    def test_pos_standalone_test_plus_pure_cfg_test_in_same_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-both-tests-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests { use super::f; }\n"
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            (repo / "tests").mkdir()
            (repo / "tests/integration.rs").write_text("#[test]\nfn it() { assert_eq!(1, 1); }\n", encoding="utf-8")
            (repo / "src/lib.rs").write_text(v1.replace("use super::f;", "use super::*;"), encoding="utf-8")
            _git(repo, "add", "tests/integration.rs", "src/lib.rs")
            _git(repo, "commit", "-m", "test: update standalone and cfg(test) together")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertEqual(res["impl_files"], [])
            self.assertEqual(res["violations"], [])

    def test_neg_tautology_and_rewrite_inside_pure_cfg_test_fail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-taut-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn f() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn existing() {\n"
                "        assert_eq!(f(), 1);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            # Commit 1: tautology-only inside pure #[cfg(test)] + Commit 2: prod edit.
            v2 = v1.replace(
                "    }\n}\n",
                "    }\n    #[test]\n    fn taut() {\n        assert!(true);\n    }\n}\n",
            )
            _commit_file(repo, "src/lib.rs", v2, "test: add tautology in cfg(test)")
            v3 = v2.replace("pub fn f() -> i32 { 1 }", "pub fn f() -> i32 { 2 }")
            _commit_file(repo, "src/lib.rs", v3, "fix: prod after tautology cfg(test)")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertTrue(any(v.startswith("tautology_assertion:") for v in res["violations"]), msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

            # Same-count assertion rewrite strictly inside pure #[cfg(test)] fails closed.
            base_rw = _git(repo, "rev-parse", "HEAD").stdout.strip()
            v4 = v3.replace("assert_eq!(f(), 1);", "assert_eq!(f(), 2);")
            _commit_file(repo, "src/lib.rs", v4, "test: rewrite assertion in cfg(test)")
            res_rw = self.mod.evaluate_range(repo, base_rw, "HEAD")
            self.assertFalse(res_rw["ok"], msg=str(res_rw))
            self.assertTrue(
                any(v.startswith("test_assertions_modified:") for v in res_rw["violations"]),
                msg=str(res_rw),
            )

    def test_neg_blank_line_in_prod_raw_string_or_separate_hunk_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-blank-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                'pub const RAW: &str = r#"\n'
                "line1\n"
                "line2\n"
                '"#;\n'
                "pub fn f() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "mod tests { use super::f; }\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            # Inserting a blank line inside production raw string changes prod literal -> must fail closed!
            v2 = v1.replace("line1\nline2", "line1\n\nline2").replace("use super::f;", "use super::*;")
            _commit_file(repo, "src/lib.rs", v2, "fix: blank line inside prod raw string")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

            # Inserting an unrelated blank line in a separate hunk in prod code -> must fail closed!
            base2 = _commit_file(repo, "src/other.rs", "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 2 }\n#[cfg(test)]\nmod t { use super::a; }\n", "feat: init other")
            _commit_file(
                repo,
                "src/other.rs",
                "pub fn a() -> i32 { 1 }\n\npub fn b() -> i32 { 2 }\n#[cfg(test)]\nmod t { use super::*; }\n",
                "fix: prod blank hunk + cfg(test)",
            )
            res2 = self.mod.evaluate_range(repo, base2, "HEAD")
            self.assertFalse(res2["ok"], msg=str(res2))
            self.assertIn("no_test_first_commit", res2["violations"])

    def test_p1_1_unparseable_file_still_enforces_assert_removal_and_tautology_without_credit(self) -> None:
        # Case A: unparseable parent & head STILL catch deleted assert_eq! even with Ratchet-Skip.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-fb-rm-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn broken() {\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn t() {\n"
                "        assert_eq!(1, 1);\n"
                "        assert_eq!(2, 2);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init unbalanced")
            v2 = v1.replace("        assert_eq!(2, 2);\n", "")
            _commit_file(
                repo,
                "src/lib.rs",
                v2,
                "fix: drop assert in broken file\n\nRatchet-Skip: attempting bypass via syntax error",
            )
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertGreater(res["assertions_removed"], 0)
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res["violations"]), msg=str(res))

        # Case B: unparseable head STILL catches added tautology assert!(true); AND grants zero positive credit.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-fb-taut-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub fn ok() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn t() { assert_eq!(1, 1); }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = (
                "pub fn ok() -> i32 { 2\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn t() { assert_eq!(1, 1); }\n"
                "    #[test]\n"
                "    fn bad() {\n"
                "        assert!(true);\n"
                "        assert_eq!(2, 2);\n"
                "    }\n"
                "}\n"
            )
            _commit_file(repo, "src/lib.rs", v2, "fix: tautology + real assert in unbalanced file")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertTrue(any(v.startswith("tautology_assertion:") for v in res["violations"]), msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

        # Case C: unparseable file adding ONLY a real assert_eq! still gets zero positive credit.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-fb-nocred-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = "pub fn ok() -> i32 { 1 }\n"
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            v2 = (
                "pub fn ok() -> i32 { 2\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn t() { assert_eq!(2, 2); }\n"
                "}\n"
            )
            _commit_file(repo, "src/lib.rs", v2, "fix: real assert inside broken file")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

        # Case D (Tier-1 token-tree fallback): balanced delimiters but unrecognized top-level item still
        # enforces deleted assert_eq! and added assert!(true); while granting zero positive credit.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-fb-tier1-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "unrecognized top_level_syntax;\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn t() {\n"
                "        assert_eq!(1, 1);\n"
                "        assert_eq!(2, 2);\n"
                "    }\n"
                "}\n"
            )
            self.assertIsNotNone(self.mod._tokenize_rust(v1))
            self.assertIsNone(self.mod.parse_rust_cfg_test_info(v1))
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init tier1")
            v2 = v1.replace("        assert_eq!(2, 2);\n", "        assert!(true);\n")
            _commit_file(repo, "src/lib.rs", v2, "fix: tier1 weaken to tautology")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertTrue(any(v.startswith("tautology_assertion:") for v in res["violations"]), msg=str(res))
            self.assertTrue(any(v.startswith("test_assertions_modified:") for v in res["violations"]), msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

    def test_p1_2_and_p1_3_e2e_deep_nesting_and_unicode_line_separators(self) -> None:
        # Deep nesting in git commit fails closed cleanly with zero RecursionError.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-deep-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            deep1 = "pub fn f() { " + "{ " * 1200 + "1" + " }" * 1200 + " }\n#[cfg(test)]\nmod t { use super::f; }\n"
            base = _commit_file(repo, "src/lib.rs", deep1, "feat: deep init")
            deep2 = deep1.replace("use super::f;", "use super::*;")
            _commit_file(repo, "src/lib.rs", deep2, "test: edit cfg(test) in deep file")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertIn("no_test_first_commit", res["violations"])

        # Formfeed (\x0c) and Unicode line separator (\u2028) in comment keep exact git line alignment.
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-lf-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "// note \x0c page \u2028 sep \u2029 para\n"
                "pub fn f() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::f;\n"
                "    #[test]\n"
                "    fn t() {\n"
                "        assert_eq!(f(), 1);\n"
                "        assert_eq!(f() + 1, 2);\n"
                "    }\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init with special chars")
            v2 = v1.replace("    use super::f;", "    use super::*;")
            _commit_file(repo, "src/lib.rs", v2, "test: pure cfg(test) import fix after \\x0c/\\u2028")
            res_ok = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res_ok["ok"], msg=str(res_ok))
            self.assertTrue(res_ok["test_commit_before_impl"], msg=str(res_ok))

            # Removing an assert after \x0c/\u2028 is still caught accurately.
            base_rm = _git(repo, "rev-parse", "HEAD").stdout.strip()
            v3 = v2.replace("        assert_eq!(f() + 1, 2);\n", "")
            _commit_file(repo, "src/lib.rs", v3, "test: drop assert after \\x0c/\\u2028")
            res_rm = self.mod.evaluate_range(repo, base_rm, "HEAD")
            self.assertFalse(res_rm["ok"], msg=str(res_rm))
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res_rm["violations"]), msg=str(res_rm))

    def test_p1_1_rust2024_and_bom_e2e_pure_cfg_test_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-rs2024-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "\ufeff"
                "pub trait T { fn go(&self); }\n"
                "impl T for fn() { fn go(&self) {} }\n"
                "pub fn iter<'a>(s: &'a str) -> impl Iterator<Item = char> + use<'a> { s.chars() }\n"
                "pub fn id<#[allow(unused)] X>(x: X) -> X { x }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::id;\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init rust 2024 + bom")
            v2 = v1.replace("    use super::id;", "    use super::*;")
            _commit_file(repo, "src/lib.rs", v2, "test: pure cfg(test) import in rust 2024 + bom")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res["ok"], msg=str(res))
            self.assertTrue(res["test_commit_before_impl"], msg=str(res))
            self.assertEqual(res["impl_files"], [])

    def test_p2_nested_cfg_test_in_prod_struct_match_fn_fails_closed_but_unrelated_mod_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-nested-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            v1 = (
                "pub struct Cfg {\n"
                "    #[cfg(test)]\n"
                "    pub flag: bool,\n"
                "}\n"
                "pub fn f(x: i32) -> i32 {\n"
                "    #[cfg(test)]\n"
                "    let _y = x;\n"
                "    match x {\n"
                "        #[cfg(test)]\n"
                "        1 => 2,\n"
                "        v => v,\n"
                "    }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::f;\n"
                "}\n"
            )
            base = _commit_file(repo, "src/lib.rs", v1, "feat: init")
            # Editing unrelated #[cfg(test)] mod tests passes cleanly.
            v2 = v1.replace("    use super::f;", "    use super::*;")
            _commit_file(repo, "src/lib.rs", v2, "test: edit mod tests")
            res_ok = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(res_ok["ok"], msg=str(res_ok))

            # Editing #[cfg(test)] inside struct field / fn statement / match arm fails closed.
            for label, old_s, new_s in [
                ("struct_field", "pub flag: bool,", "pub flag: u8,"),
                ("fn_stmt", "let _y = x;", "let _y = x + 1;"),
                ("match_arm", "1 => 2,", "1 => 3,"),
            ]:
                with self.subTest(label=label):
                    b_sub = _git(repo, "rev-parse", "HEAD").stdout.strip()
                    v_cur = (repo / "src/lib.rs").read_text(encoding="utf-8")
                    _commit_file(repo, "src/lib.rs", v_cur.replace(old_s, new_s), f"fix: edit {label}")
                    res_neg = self.mod.evaluate_range(repo, b_sub, "HEAD")
                    self.assertFalse(res_neg["ok"], msg=f"{label}: {res_neg}")
                    self.assertIn("no_test_first_commit", res_neg["violations"])

    def test_neg_prod_file_plus_other_file_pure_cfg_test_in_same_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratchet-cfg-cross-") as td:
            repo = pathlib.Path(td)
            _init_repo(repo)
            _commit_file(repo, "src/a.rs", "pub fn a() -> i32 { 1 }\n", "feat: a")
            base = _commit_file(
                repo,
                "src/b.rs",
                "pub fn b() -> i32 { 1 }\n#[cfg(test)]\nmod tests { fn h() -> i32 { 1 } }\n",
                "feat: b",
            )
            (repo / "src/a.rs").write_text("pub fn a() -> i32 { 2 }\n", encoding="utf-8")
            (repo / "src/b.rs").write_text(
                "pub fn b() -> i32 { 1 }\n#[cfg(test)]\nmod tests { fn h() -> i32 { 2 } }\n",
                encoding="utf-8",
            )
            _git(repo, "add", "src/a.rs", "src/b.rs")
            _git(repo, "commit", "-m", "fix: prod a + pure cfg(test) b")
            res = self.mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res["ok"], msg=str(res))
            self.assertTrue(
                any(v.startswith("tests_modified_with_impl:") for v in res["violations"]),
                msg=str(res),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
