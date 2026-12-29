#!/usr/bin/env python3
"""Tests for reproducible GitHub Actions CI pinning guard (coo/scripts/check-ci-pins.py).

Zero external dependencies (stdlib only).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKER_PATH = REPO_ROOT / "coo" / "scripts" / "check-ci-pins.py"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

GOOD_WORKFLOW = """\
name: CI
on: [push]
jobs:
  linux:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          persist-credentials: false
      - uses: ./local-action
      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # v1
        with:
          toolchain: "1.93.1"
          components: clippy
      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0
        with:
          python-version: "3.14"
      - name: Single-line test
        run: cargo test --offline --locked --workspace
      - name: Multi-line build & clippy
        run: |
          # cargo test --workspace (comment ignored)
          echo "cargo build --release"
          cargo clippy --offline --locked --workspace --all-targets --no-deps -- -D warnings
          cargo build --offline --locked --release \\
            --manifest-path coo/rust/Cargo.toml -p pure-cli
  macos:
    runs-on:
      - macos-26
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
      - run: cargo test --offline --locked --workspace
"""


def _load_checker():
    if not CHECKER_PATH.is_file():
        raise AssertionError(f"missing checker script: {CHECKER_PATH}")
    loader = importlib.machinery.SourceFileLoader("check_ci_pins", str(CHECKER_PATH))
    spec = importlib.util.spec_from_loader("check_ci_pins", loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _rules(violations) -> list[str]:
    return [v.rule for v in violations]


class TestCiPinsUnit(unittest.TestCase):
    def test_valid_workflow_passes(self) -> None:
        mod = _load_checker()
        violations = mod.check_workflow_text(GOOD_WORKFLOW, "ci.yml")
        self.assertEqual(violations, [])

    def test_rejects_unpinned_action_refs(self) -> None:
        mod = _load_checker()
        bad_uses = [
            "actions/checkout@v4",
            "actions/checkout@v4.4.0",
            "dtolnay/rust-toolchain@stable",
            "actions/checkout@main",
            "actions/checkout@D23441A48E516B6C34AEA4FA41551A30E30AF803",  # uppercase
            "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af80",  # 39 hex
            "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803a",  # 41 hex
            "actions/checkout",  # no ref
            "owner/repo/subpath@v1",
        ]
        for ref in bad_uses:
            with self.subTest(ref=ref):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - uses: {ref}\n"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("unpinned-action", _rules(violations), msg=str(violations))

    def test_rejects_unpinned_docker_action(self) -> None:
        mod = _load_checker()
        wf = "jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - uses: docker://alpine:latest\n"
        violations = mod.check_workflow_text(wf, "bad.yml")
        self.assertIn("unpinned-docker", _rules(violations), msg=str(violations))

    def test_rejects_mutable_latest_runners(self) -> None:
        mod = _load_checker()
        bad_runs_on = [
            "runs-on: ubuntu-latest",
            "runs-on: macos-latest",
            "runs-on: windows-latest",
            "runs-on: macos-latest-large",
            "runs-on: [ubuntu-latest, self-hosted]",
            "runs-on:\n      - macos-latest",
            "runs-on: 'ubuntu-latest' # comment",
        ]
        for snippet in bad_runs_on:
            with self.subTest(snippet=snippet):
                wf = f"jobs:\n  j:\n    {snippet}\n    steps:\n      - run: echo ok\n"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("mutable-runner", _rules(violations), msg=str(violations))

    def test_rejects_unpinned_rust_toolchain(self) -> None:
        mod = _load_checker()
        sha = "d915a31d3cb64096b97269d1c7dd6373c82e7d31"
        cases = [
            f"- uses: dtolnay/rust-toolchain@{sha}\n",
            f"- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          components: clippy\n",
            f"- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: stable\n",
            f"- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: \"nightly\"\n",
            f"- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: beta\n",
            f"- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: \"1.93\"\n",
            f"- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: \"stable minus 1 releases\"\n",
        ]
        for step in cases:
            with self.subTest(step=step.strip()):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      {step}"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("unpinned-rust-toolchain", _rules(violations), msg=str(violations))

    def test_rejects_unpinned_python_version(self) -> None:
        mod = _load_checker()
        sha = "ece7cb06caefa5fff74198d8649806c4678c61a1"
        cases = [
            f"- uses: actions/setup-python@{sha}\n",
            f"- uses: actions/setup-python@{sha}\n        with:\n          python-version: \"3.x\"\n",
            f"- uses: actions/setup-python@{sha}\n        with:\n          python-version: latest\n",
        ]
        for step in cases:
            with self.subTest(step=step.strip()):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      {step}"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("unpinned-python-version", _rules(violations), msg=str(violations))

    def test_rejects_missing_cargo_locked(self) -> None:
        mod = _load_checker()
        bad_runs = [
            "run: cargo test --offline --workspace",
            "run: cargo clippy --offline --workspace -- -D warnings",
            "run: cargo build --offline --release --manifest-path coo/rust/Cargo.toml",
            "run: |\n          echo start && cargo test --offline --workspace",
            "run: cargo test --offline -- --locked",  # --locked after `--` does not count
            "run: |\n          CARGO_TERM_COLOR=always cargo build --release",
        ]
        for snippet in bad_runs:
            with self.subTest(snippet=snippet):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - {snippet}\n"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("missing-cargo-locked", _rules(violations), msg=str(violations))

    def test_ignores_comments_and_echoed_cargo_commands(self) -> None:
        mod = _load_checker()
        wf = (
            "jobs:\n"
            "  j:\n"
            "    runs-on: ubuntu-26.04\n"
            "    steps:\n"
            "      - run: |\n"
            "          # cargo test --workspace\n"
            "          echo \"cargo build --release\"\n"
            "          echo ok # uses: actions/checkout@v4\n"
        )
        violations = mod.check_workflow_text(wf, "ok.yml")
        self.assertEqual(violations, [])

    def test_empty_workflows_dir_fails_closed(self) -> None:
        mod = _load_checker()
        with tempfile.TemporaryDirectory() as tmp:
            violations = mod.check_repo(pathlib.Path(tmp))
            self.assertIn("no-workflows", _rules(violations))

    def test_mutations_all_detected(self) -> None:
        mod = _load_checker()
        self.assertEqual(mod.check_workflow_text(GOOD_WORKFLOW, "ci.yml"), [])
        mutations = [
            ("action-tag", "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803", "actions/checkout@v6", "unpinned-action"),
            ("ubuntu-latest", "runs-on: ubuntu-26.04", "runs-on: ubuntu-latest", "mutable-runner"),
            ("macos-latest", "- macos-26", "- macos-latest", "mutable-runner"),
            ("rust-stable", 'toolchain: "1.93.1"', "toolchain: stable", "unpinned-rust-toolchain"),
            ("python-wild", 'python-version: "3.14"', 'python-version: "3.x"', "unpinned-python-version"),
            ("cargo-test-unlocked", "cargo test --offline --locked --workspace", "cargo test --offline --workspace", "missing-cargo-locked"),
            ("cargo-clippy-unlocked", "cargo clippy --offline --locked --workspace", "cargo clippy --offline --workspace", "missing-cargo-locked"),
            ("cargo-build-unlocked", "cargo build --offline --locked --release", "cargo build --offline --release", "missing-cargo-locked"),
        ]
        for name, old, new, expected_rule in mutations:
            with self.subTest(mutation=name):
                self.assertIn(old, GOOD_WORKFLOW)
                mutated = GOOD_WORKFLOW.replace(old, new, 1)
                violations = mod.check_workflow_text(mutated, "ci.yml")
                self.assertIn(expected_rule, _rules(violations), msg=f"{name}: {violations}")

    def test_cli_selftest_and_check_fail_closed(self) -> None:
        self.assertTrue(CHECKER_PATH.is_file(), f"missing checker script: {CHECKER_PATH}")
        st = subprocess.run(
            [sys.executable, str(CHECKER_PATH), "--selftest"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(st.returncode, 0, msg=st.stdout + st.stderr)
        self.assertIn("PASS", st.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = pathlib.Path(tmp) / ".github" / "workflows"
            bad_dir.mkdir(parents=True)
            (bad_dir / "ci.yml").write_text(
                "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, str(CHECKER_PATH), "--check", "--repo", tmp],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("mutable-runner", res.stdout + res.stderr)
            self.assertIn("unpinned-action", res.stdout + res.stderr)


class TestLiveRepoWorkflows(unittest.TestCase):
    def test_live_workflows_have_no_mutable_tags_runners_or_unlocked_cargo(self) -> None:
        wf_files = sorted(WORKFLOWS_DIR.glob("*.yml")) + sorted(WORKFLOWS_DIR.glob("*.yaml"))
        self.assertGreater(len(wf_files), 0, "expected at least one workflow file")
        for wf in wf_files:
            text = wf.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"(?m)^\s*runs-on:\s*.*\b(?:ubuntu|macos|windows)-latest\b",
                msg=f"{wf.name}: mutable *-latest runner present",
            )
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                m = re.match(r"^(?:-\s+)?uses:\s*['\"]?([^'\"\s#]+)", stripped)
                if m and not m.group(1).startswith("./"):
                    self.assertRegex(
                        m.group(1),
                        r"^[^@\s]+@[0-9a-f]{40}$",
                        msg=f"{wf.name}:{lineno}: unpinned uses: {m.group(1)}",
                    )
                if re.search(r"\bcargo\s+(?:test|clippy|build)\b", stripped) and not stripped.startswith(("echo ", "printf ")):
                    self.assertIn(
                        "--locked",
                        stripped,
                        msg=f"{wf.name}:{lineno}: missing --locked: {stripped}",
                    )

    def test_live_repo_passes_checker_cli(self) -> None:
        self.assertTrue(CHECKER_PATH.is_file(), f"missing checker script: {CHECKER_PATH}")
        res = subprocess.run(
            [sys.executable, str(CHECKER_PATH), "--check", "--repo", str(REPO_ROOT)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("CI_PINS PASS", res.stdout)


class TestCiPinsReviewRegressions(unittest.TestCase):
    def test_quoted_single_line_run_missing_locked(self) -> None:
        mod = _load_checker()
        cases = [
            '- run: "cargo test --offline --workspace"\n',
            "- run: 'cargo test --offline --workspace'\n",
        ]
        for step in cases:
            with self.subTest(step=step.strip()):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      {step}"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("missing-cargo-locked", _rules(violations), msg=str(violations))

    def test_step_key_indent_on_dash_line(self) -> None:
        mod = _load_checker()
        cases = [
            '      - with:\n          toolchain: "1.93.1"\n        uses: dtolnay/rust-toolchain@stable\n',
            '      -  with:\n           toolchain: "1.93.1"\n         uses: dtolnay/rust-toolchain@stable\n',
            '      - run: |\n          cargo test --offline --locked --workspace\n        uses: dtolnay/rust-toolchain@stable\n',
        ]
        for step in cases:
            with self.subTest(step=step.strip().splitlines()[0]):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n{step}"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("unpinned-action", _rules(violations), msg=str(violations))

    def test_zero_indent_runs_on_sequence(self) -> None:
        mod = _load_checker()
        wf = "jobs:\n  j:\n    runs-on:\n    - ubuntu-latest\n    steps:\n      - run: echo ok\n"
        violations = mod.check_workflow_text(wf, "bad.yml")
        self.assertIn("mutable-runner", _rules(violations), msg=str(violations))

    def test_folded_and_indented_block_scalars(self) -> None:
        mod = _load_checker()
        bad_cases = [
            "run: >\n          cargo\n          test --offline --workspace\n",
            "run: >-\n          cargo\n          test --offline --workspace\n",
            "run: |2\n          cargo test --offline --workspace\n",
            "run: |-2\n          cargo clippy --offline --workspace\n",
            "run: >2\n          cargo\n          build --offline --release\n",
        ]
        for snippet in bad_cases:
            with self.subTest(snippet=snippet.splitlines()[0]):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - {snippet}"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("missing-cargo-locked", _rules(violations), msg=str(violations))

        good_folded = (
            "jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n"
            "      - run: >\n"
            "          cargo test\n"
            "          --offline --locked --workspace\n"
        )
        self.assertEqual(mod.check_workflow_text(good_folded, "ok.yml"), [])

    def test_shell_compound_syntax_and_cargo_global_locked(self) -> None:
        mod = _load_checker()
        bad_runs = [
            "run: if true; then cargo test --offline --workspace; fi",
            "run: \"{ cargo test --offline --workspace; }\"",
            "run: (cargo test --offline --workspace)",
            "run: |\n          if true; then\n            cargo test --offline --workspace\n          fi",
            "run: |\n          { cargo build --offline --release; }",
            "run: |\n          (cargo clippy --offline --workspace -- -D warnings)",
            "run: cargo -Z unstable-options test --offline --workspace",
        ]
        for snippet in bad_runs:
            with self.subTest(snippet=snippet):
                wf = f"jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - {snippet}\n"
                violations = mod.check_workflow_text(wf, "bad.yml")
                self.assertIn("missing-cargo-locked", _rules(violations), msg=str(violations))

        good_global_locked = (
            "jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n"
            "      - run: cargo --locked test --offline --workspace\n"
            "      - run: cargo -Z unstable-options --locked build --offline\n"
        )
        self.assertEqual(mod.check_workflow_text(good_global_locked, "ok.yml"), [])

    def test_existing_empty_workflows_dir_fails_closed(self) -> None:
        mod = _load_checker()
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = pathlib.Path(tmp) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            violations = mod.check_repo(pathlib.Path(tmp))
            self.assertIn("no-workflows", _rules(violations))


if __name__ == "__main__":
    unittest.main()
