#!/usr/bin/env python3
"""Regression & determinism tests for Wave 4A-2 parallel eval & selftest speedups (stdlib only)."""

from __future__ import annotations

import concurrent.futures
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "coo/scripts"
OPS_EVAL = SCRIPTS_DIR / "ops-eval.py"
TEST_RATCHET = SCRIPTS_DIR / "check-test-ratchet.py"
WAVE_GUARD = SCRIPTS_DIR / "check-wave-guard.py"

MS_TOKEN_RE = re.compile(r" ms=\d+$")


def _find_pure_guards_bin() -> pathlib.Path:
    candidates: list[pathlib.Path] = []
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        candidates.append(pathlib.Path(env_dir).expanduser() / "pure-guards")
    candidates.extend([
        REPO_ROOT / "coo/rust/target/release/pure-guards",
        REPO_ROOT / "coo/rust/target/debug/pure-guards",
        pathlib.Path.home() / ".local/bin/pure-guards",
    ])
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise AssertionError(f"missing compiled pure-guards binary; checked {[str(c) for c in candidates]}")


def _run_bin(bin_path: pathlib.Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(bin_path), *args],
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _normalize_ops_eval_stdout(raw: str) -> list[str]:
    lines = raw.splitlines()
    if lines and lines[-1].startswith("OPS_EVAL "):
        lines[-1] = MS_TOKEN_RE.sub(" ms=<MS>", lines[-1])
    return lines


def _run_py(script: pathlib.Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        text=True,
        capture_output=True,
        timeout=timeout,
    )


class TestOpsEvalParallel(unittest.TestCase):
    def test_ops_eval_ci_jobs1_vs_jobs4_and_default_identical_lines(self) -> None:
        r1 = _run_py(OPS_EVAL, "--ci", "--jobs", "1")
        r4 = _run_py(OPS_EVAL, "--ci", "--jobs", "4")
        r_def = _run_py(OPS_EVAL, "--ci")

        self.assertEqual(r1.returncode, 0, msg=f"jobs=1 failed: {r1.stdout}\n{r1.stderr}")
        self.assertEqual(r4.returncode, 0, msg=f"jobs=4 failed: {r4.stdout}\n{r4.stderr}")
        self.assertEqual(r_def.returncode, 0, msg=f"default failed: {r_def.stdout}\n{r_def.stderr}")

        lines_1 = _normalize_ops_eval_stdout(r1.stdout)
        lines_4 = _normalize_ops_eval_stdout(r4.stdout)
        lines_def = _normalize_ops_eval_stdout(r_def.stdout)

        self.assertTrue(lines_1 and lines_1[-1].startswith("OPS_EVAL PASS "), msg=f"unexpected summary: {lines_1[-1:]}")
        self.assertEqual(lines_1, lines_4, msg="jobs=4 output drifted from jobs=1")
        self.assertEqual(lines_1, lines_def, msg="default jobs output drifted from jobs=1")
        self.assertEqual(r1.stderr, "", msg=f"unexpected stderr in default mode: {r1.stderr!r}")
        self.assertEqual(r4.stderr, "", msg=f"unexpected stderr in jobs=4 mode: {r4.stderr!r}")

    def test_ops_eval_ci_timings_preserves_stdout_format(self) -> None:
        r_plain = _run_py(OPS_EVAL, "--ci", "--jobs", "4")
        r_timings = _run_py(OPS_EVAL, "--ci", "--jobs", "4", "--timings")

        self.assertEqual(r_plain.returncode, 0, msg=r_plain.stderr)
        self.assertEqual(r_timings.returncode, 0, msg=r_timings.stderr)
        self.assertEqual(
            _normalize_ops_eval_stdout(r_plain.stdout),
            _normalize_ops_eval_stdout(r_timings.stdout),
            msg="--timings must not alter stdout format",
        )
        self.assertIn("OPS_EVAL_TIMINGS", r_timings.stderr)
        self.assertIn("ms", r_timings.stderr)

    def test_ops_eval_invalid_jobs_rejected(self) -> None:
        for bad_val in ("0", "-1", "-4", "abc"):
            r = _run_py(OPS_EVAL, "--ci", "--jobs", bad_val)
            self.assertNotEqual(r.returncode, 0, msg=f"--jobs {bad_val} unexpectedly succeeded")
            self.assertNotIn("OPS_EVAL PASS", r.stdout)
            self.assertTrue(r.stderr.strip(), msg=f"--jobs {bad_val} produced empty stderr")

    def test_run_checks_parallel_preserves_order_and_catches_exceptions(self) -> None:
        mod = _load_module("ops_eval_parallel_unit", OPS_EVAL)
        self.assertTrue(hasattr(mod, "run_checks_parallel"), "ops-eval.py missing run_checks_parallel helper")

        def make_slow(delay: float, status: str, detail: str):
            def _fn():
                time.sleep(delay)
                return status, detail

            return _fn

        def raises_boom():
            time.sleep(0.01)
            raise RuntimeError("boom")

        checks = [
            ("c-slowest", make_slow(0.06, "PASS", "first")),
            ("c-fail", make_slow(0.04, "FAIL", "second-fail")),
            ("c-skip", make_slow(0.02, "SKIP", "third-skip")),
            ("c-boom", raises_boom),
            ("c-fast", make_slow(0.0, "PASS", "fifth")),
        ]

        seq_res, seq_timings = mod.run_checks_parallel(checks, jobs=1)
        par_res, par_timings = mod.run_checks_parallel(checks, jobs=4)

        expected = [
            ("PASS", "c-slowest", "first"),
            ("FAIL", "c-fail", "second-fail"),
            ("SKIP", "c-skip", "third-skip"),
            ("FAIL", "c-boom", "exception: boom"),
            ("PASS", "c-fast", "fifth"),
        ]
        self.assertEqual(seq_res, expected)
        self.assertEqual(par_res, expected)
        self.assertEqual([name for name, _ in seq_timings], [c[0] for c in checks])
        self.assertEqual([name for name, _ in par_timings], [c[0] for c in checks])
        self.assertTrue(all(ms >= 0.0 for _, ms in par_timings))

    def test_selftests_deterministic_repeated_runs(self) -> None:
        guards_bin = _find_pure_guards_bin()
        cases = [
            ("check-test-ratchet.py", [sys.executable, str(TEST_RATCHET), "--selftest"], "SELFTEST_OK positive=14 negative=21 mutation=13 opt_out=3"),
            ("check-wave-guard.py", [sys.executable, str(WAVE_GUARD), "--selftest"], "WAVE_GUARD_SELFTEST_OK positive=8 negative=9 mutation=6"),
            ("pure-guards check-worktree-isolation", [str(guards_bin), "check-worktree-isolation", "--selftest"], "WORKTREE_ISOLATION_SELFTEST_OK positive=3 negative=4 mutation=1"),
            ("pure-guards check-ci-pins", [str(guards_bin), "check-ci-pins", "--selftest"], "CI_PINS_SELFTEST PASS cases=8"),
        ]
        for label, cmd, expected_line in cases:
            outputs: list[str] = []
            for _ in range(2):
                r = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
                self.assertEqual(r.returncode, 0, msg=f"{label} failed: stdout={r.stdout!r} stderr={r.stderr!r}")
                out = r.stdout.strip()
                self.assertEqual(out, expected_line, msg=f"{label} summary mismatch: {out!r}")
                outputs.append(out)
            self.assertEqual(outputs[0], outputs[1])

    def test_worktree_isolation_single_pass_scan_parity(self) -> None:
        guards_bin = _find_pure_guards_bin()
        r_live = _run_bin(guards_bin, "check-worktree-isolation", "scan", "--repo", str(REPO_ROOT), "--json")
        self.assertEqual(r_live.returncode, 0, msg=r_live.stderr)
        payload = json.loads(r_live.stdout)
        self.assertTrue(payload.get("ok"))
        self.assertEqual(payload.get("findings"), [])
        self.assertGreaterEqual(int(payload.get("scanned", 0)), 100)

        with tempfile.TemporaryDirectory(prefix="wt-iso-parity-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)

            live_port = "localhost:" + "8445"
            live_dir = "~/" + ".local/share/chief-discord/inbox.jsonl"
            (repo / "tests").mkdir()
            (repo / "src").mkdir()
            (repo / "tests/test_ok.py").write_text("X = 'safe'\n", encoding="utf-8")
            (repo / "tests/test_bad.py").write_text(
                f'A = "{live_dir}"\n'
                f'B = "http://{live_port}/ok"  # isolation-ok\n',
                encoding="utf-8",
            )
            (repo / "src/prod_only.rs").write_text(
                f'const URL: &str = "http://{live_port}/prod";\n',
                encoding="utf-8",
            )
            (repo / "src/inline_mod.rs").write_text(
                f'const PROD: &str = "http://{live_port}/prod";\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                f'    const BAD: &str = "{live_dir}";\n'
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)

            expected_hits = [
                ("src/inline_mod.rs", 4, "live_chief_discord_dir"),
                ("tests/test_bad.py", 1, "live_chief_discord_dir"),
            ]

            r_cli = _run_bin(guards_bin, "check-worktree-isolation", "scan", "--repo", str(repo), "--json")
            self.assertEqual(r_cli.returncode, 1)
            cli_payload = json.loads(r_cli.stdout)
            self.assertFalse(cli_payload["ok"])
            cli_hits = sorted((h["file"], h["line"], h["rule"]) for h in cli_payload["findings"])
            self.assertEqual(cli_hits, expected_hits)
            self.assertEqual(cli_payload["scanned"], 3)

            r_inline = _run_bin(
                guards_bin,
                "check-worktree-isolation",
                "scan",
                "--repo",
                str(repo),
                "--paths",
                str(repo / "src/inline_mod.rs"),
                "--json",
            )
            self.assertEqual(r_inline.returncode, 1)
            inline_payload = json.loads(r_inline.stdout)
            self.assertEqual(inline_payload["scanned"], 1)
            self.assertEqual(
                [(h["file"], h["line"], h["rule"]) for h in inline_payload["findings"]],
                [("src/inline_mod.rs", 4, "live_chief_discord_dir")],
            )

            r_prod = _run_bin(
                guards_bin,
                "check-worktree-isolation",
                "scan",
                "--repo",
                str(repo),
                "--paths",
                str(repo / "src/prod_only.rs"),
                "--json",
            )
            self.assertEqual(r_prod.returncode, 0)
            prod_payload = json.loads(r_prod.stdout)
            self.assertTrue(prod_payload["ok"])
            self.assertEqual(prod_payload["findings"], [])

    def test_wave_guard_load_ratchet_module_thread_safe(self) -> None:
        wg_mod = _load_module("wave_guard_lock_unit", WAVE_GUARD)
        wg_mod._RATCHET_MOD_LOADED = False
        wg_mod._RATCHET_MOD_CACHE = None

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(wg_mod._load_ratchet_module) for _ in range(16)]
            mods = [f.result() for f in futs]

        self.assertTrue(all(m is not None for m in mods), msg=f"concurrent load returned None: {mods}")
        self.assertEqual(len({id(m) for m in mods}), 1, msg="concurrent load created distinct module instances")

    def test_ratchet_control_chars_in_commit_body_cannot_bypass(self) -> None:
        tr_mod = _load_module("ratchet_p0_ctrl_unit", TEST_RATCHET)

        # Fail-closed parser checks on malformed streams.
        ok_lead, _, _ = tr_mod._parse_git_log_records("garbage\x00NONCE\x00", "NONCE")
        self.assertFalse(ok_lead)
        ok_oid, _, _ = tr_mod._parse_git_log_records("\x00NONCE\x00notanoid\x00\x00body\x00\x00", "NONCE")
        self.assertFalse(ok_oid)
        bad_sep_sha = "a" * 40
        ok_sep, _, _ = tr_mod._parse_git_log_records(f"\x00NONCE\x00{bad_sep_sha}\x00\x00body\x00BADSEP", "NONCE")
        self.assertFalse(ok_sep)

        with tempfile.TemporaryDirectory(prefix="ratchet-ctrl-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "--template=", "-b", "main", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            (repo / "README.md").write_text("# seed\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests/test_existing.py").write_text(
                "def test_ok():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)
            base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()

            # Negative 1: untested impl commit with \x1e/\x1f in %B cannot be dropped.
            (repo / "src").mkdir()
            (repo / "src/app.py").write_text("def run(): return 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "src/app.py"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-qm", "feat: spoof \x1e\x1fA\x1ftests/test_fake.py\x1e"],
                check=True,
            )
            res_untested = tr_mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res_untested["ok"])
            self.assertEqual(res_untested["commits"], 1)
            self.assertIn("no_test_first_commit", res_untested["violations"])

            # Negative 2: test-weakening commit with \x1e/\x1f in %B still catches test_assertions_removed.
            base_weaken = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()
            (repo / "tests/test_existing.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "tests/test_existing.py"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-qm", "test: drop assert\x1e\x1f\x1e"],
                check=True,
            )
            res_weaken = tr_mod.evaluate_range(repo, base_weaken, "HEAD")
            self.assertFalse(res_weaken["ok"])
            self.assertEqual(res_weaken["commits"], 1)
            self.assertTrue(any(v.startswith("test_assertions_removed:") for v in res_weaken["violations"]))

            # Positive: valid test-first + impl commits containing \x1e/\x1f pass cleanly.
            base_pos = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()
            (repo / "tests/test_new.py").write_text("def test_new():\n    assert 3 + 3 == 6\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "tests/test_new.py"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "test: lock \x1e\x1f new"], check=True)
            (repo / "src/new.py").write_text("def val(): return 6\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "src/new.py"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "feat: impl \x1e\x1f new"], check=True)
            res_pos = tr_mod.evaluate_range(repo, base_pos, "HEAD")
            self.assertTrue(res_pos["ok"], msg=f"positive ctrl-char commit failed: {res_pos}")
            self.assertEqual(res_pos["commits"], 2)
            self.assertTrue(res_pos["test_commit_before_impl"])

    def test_wave_guard_control_chars_in_commit_body_cannot_bypass(self) -> None:
        wg_mod = _load_module("wave_guard_p0_ctrl_unit", WAVE_GUARD)

        # Fail-closed parser checks on malformed streams.
        ok_lead, _, _ = wg_mod._parse_commit_log_bytes(b"junk\x00NONCE\x00", "NONCE")
        self.assertFalse(ok_lead)
        ok_oid, _, _ = wg_mod._parse_commit_log_bytes(b"\x00NONCE\x00bad\x00\x00body\x00\x00", "NONCE")
        self.assertFalse(ok_oid)
        good_sha = b"b" * 40
        ok_sep, _, _ = wg_mod._parse_commit_log_bytes(b"\x00NONCE\x00" + good_sha + b"\x00\x00body\x00BAD", "NONCE")
        self.assertFalse(ok_sep)

        with tempfile.TemporaryDirectory(prefix="wave-ctrl-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "--template=", "-b", "main", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            (repo / "README.md").write_text("# seed\n", encoding="utf-8")
            (repo / "server/netlog").mkdir(parents=True)
            (repo / "server/netlog/ingest.py").write_text("def run(): return 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)
            base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()

            # Negative 1: docs-only commit with \x1f trying to spoof touches_prod=True cannot satisfy rationale for prod commit.
            (repo / "README.md").write_text("# updated\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(repo), "commit", "-qm",
                    "docs: spoof\x1fA\tserver/netlog/fake.py\n\n"
                    "Decision: keep change scoped to verified surface boundary\n"
                    "Trade-off & why: docs commit trying to spoof prod rationale",
                ],
                check=True,
            )
            (repo / "server/netlog/ingest.py").write_text("def run(): return 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "server/netlog/ingest.py"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "fix stuff"], check=True)
            res_spoof = wg_mod.evaluate_range(repo, base, "HEAD")
            self.assertFalse(res_spoof["ok"])
            self.assertEqual(res_spoof["commits"], 2)
            self.assertTrue(any(str(v).startswith("missing_decision_rationale:") for v in res_spoof["violations"]))

            # Negative 2: prod commit with \x1e cannot hide rejected Wave-Scope trailer or drop commit.
            base_ent = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()
            for rel, txt in (
                {f"server/netlog/f{i}.py": "x = 1\n" for i in range(3)}
                | {f"client-ref/src/f{i}.ts": "export const x = 1;\n" for i in range(3)}
                | {f"server/ops/f{i}.sh": "echo 1\n" for i in range(3)}
            ).items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(repo), "commit", "-qm",
                    "feat: ctrl \x1e split attempt\n\nWave-Scope: bypass wave guard now",
                ],
                check=True,
            )
            res_ent = wg_mod.evaluate_range(repo, base_ent, "HEAD")
            self.assertFalse(res_ent["ok"])
            self.assertEqual(res_ent["commits"], 1)
            self.assertEqual(len(res_ent["rejected_wave_scope_trailers"]), 1)

            # Positive: valid prod commit with \x1e/\x1f in prose + valid Decision/Trade-off passes.
            base_ok = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()
            (repo / "server/netlog/ingest.py").write_text("def run(): return 3\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "server/netlog/ingest.py"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(repo), "commit", "-qm",
                    "fix: handle \x1e\x1f bytes\n\n"
                    "Decision: frame git log records with cryptographic nonce and NUL\n"
                    "Trade-off & why: prevents control-byte spoofing without extra subprocesses",
                ],
                check=True,
            )
            res_ok = wg_mod.evaluate_range(repo, base_ok, "HEAD")
            self.assertTrue(res_ok["ok"], msg=f"valid ctrl-char prod commit failed: {res_ok}")
            self.assertEqual(res_ok["commits"], 1)
            self.assertTrue(res_ok["rationale_satisfied"])

    def test_ratchet_cat_files_batch_newline_spec_and_desync_fallback(self) -> None:
        tr_mod = _load_module("ratchet_p1_batch_unit", TEST_RATCHET)
        with tempfile.TemporaryDirectory(prefix="ratchet-batch-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "--template=", "-b", "main", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            (repo / "src").mkdir()
            (repo / "src/a.py").write_text("A = 1\n", encoding="utf-8")
            (repo / "src/b.py").write_text("B = 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)

            # Newline spec must be excluded from --batch stdin and never desync sibling specs.
            res = tr_mod._git_cat_files_batch(
                repo,
                ["HEAD:src/a.py", "HEAD:bad\nHEAD:src/b.py", "HEAD:missing.py", "HEAD:src/b.py"],
            )
            self.assertEqual(res["HEAD:src/a.py"], b"A = 1\n")
            self.assertIsNone(res["HEAD:bad\nHEAD:src/b.py"])
            self.assertIsNone(res["HEAD:missing.py"])
            self.assertEqual(res["HEAD:src/b.py"], b"B = 2\n")

            # Simulated batch truncation/desync must fall back cleanly to per-spec `git show`.
            real_run = tr_mod.subprocess.run

            def _trunc_batch(cmd, *args, **kwargs):
                if "cat-file" in cmd and "--batch" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"deadbeef blob 9999\ntruncated", stderr=b"")
                return real_run(cmd, *args, **kwargs)

            with mock.patch.object(tr_mod.subprocess, "run", side_effect=_trunc_batch):
                res_fb = tr_mod._git_cat_files_batch(repo, ["HEAD:src/a.py", "HEAD:src/b.py"])
            self.assertEqual(res_fb["HEAD:src/a.py"], b"A = 1\n")
            self.assertEqual(res_fb["HEAD:src/b.py"], b"B = 2\n")

    def test_ratchet_rs_add_delete_fallback_when_batch_returns_none(self) -> None:
        tr_mod = _load_module("ratchet_p1_rs_fallback_unit", TEST_RATCHET)
        with tempfile.TemporaryDirectory(prefix="ratchet-rs-fb-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "--template=", "-b", "main", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            (repo / "src").mkdir()
            (repo / "src/keep.rs").write_text(
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        assert_eq!(f(), 1);\n    }\n}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)
            base_add = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()

            # (a) Added .rs file with tautology must still fail when _git_cat_files_batch returns {}.
            (repo / "src/taut.rs").write_text(
                "pub fn g() -> i32 { 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn bad() {\n        assert!(true);\n    }\n}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "src/taut.rs"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "feat: add taut rs"], check=True)
            with mock.patch.object(tr_mod, "_git_cat_files_batch", return_value={}):
                res_add = tr_mod.evaluate_range(repo, base_add, "HEAD")
            self.assertFalse(res_add["ok"])
            self.assertTrue(
                any(v.startswith("tautology_assertion:") for v in res_add["violations"]),
                msg=f"added .rs fallback missed tautology: {res_add}",
            )

            # (b) Deleted .rs file with inline test assertion must still fail when _git_cat_files_batch returns {}.
            base_del = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()
            subprocess.run(["git", "-C", str(repo), "rm", "-q", "src/keep.rs"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "refactor: delete keep.rs"], check=True)
            with mock.patch.object(tr_mod, "_git_cat_files_batch", return_value={}):
                res_del = tr_mod.evaluate_range(repo, base_del, "HEAD")
            self.assertFalse(res_del["ok"])
            self.assertTrue(
                any(v.startswith("test_assertions_removed:") for v in res_del["violations"]),
                msg=f"deleted .rs fallback missed assertion removal: {res_del}",
            )

    def test_wave_guard_flag_and_negated_refs_rejected_fail_closed(self) -> None:
        wg_mod = _load_module("wave_guard_p1_refs_unit", WAVE_GUARD)
        with tempfile.TemporaryDirectory(prefix="wave-refs-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "--template=", "-b", "main", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            (repo / "README.md").write_text("# seed\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)
            base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, capture_output=True, check=True).stdout.strip()

            for bad_base in ("--all", "^HEAD"):
                r_bad = wg_mod.evaluate_range(repo, bad_base, "HEAD")
                self.assertFalse(r_bad["ok"], msg=f"base={bad_base!r} unexpectedly passed: {r_bad}")
                self.assertEqual(r_bad["reason"], "git_ref_failed")
                self.assertEqual(r_bad["violations"], ["git_ref_failed:base"])

            for bad_head in ("--all", "^HEAD"):
                r_bad_h = wg_mod.evaluate_range(repo, base, bad_head)
                self.assertFalse(r_bad_h["ok"], msg=f"head={bad_head!r} unexpectedly passed: {r_bad_h}")
                self.assertEqual(r_bad_h["reason"], "git_ref_failed")
                self.assertEqual(r_bad_h["violations"], ["git_ref_failed:head"])

            r_ok = wg_mod.evaluate_range(repo, base, "HEAD")
            self.assertTrue(r_ok["ok"])

    def test_worktree_isolation_cr_only_and_formfeed_bare_cr_parity(self) -> None:
        guards_bin = _find_pure_guards_bin()
        live_dir = "~/" + ".local/share/chief-discord/inbox.jsonl"
        live_port = "localhost:" + "8445"

        with tempfile.TemporaryDirectory(prefix="wt-iso-eol-") as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "--template=", "-b", "main", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            (repo / "src").mkdir()

            # 1. CR-only .rs file with inline #[cfg(test)]
            cr_only_bytes = (
                f'const PROD: &str = "http://{live_port}/prod";\r'
                "#[cfg(test)]\r"
                "mod tests {\r"
                f'    const BAD: &str = "{live_dir}";\r'
                "}\r"
            ).encode("utf-8")
            (repo / "src/cr_only.rs").write_bytes(cr_only_bytes)

            # 2. LF .rs file with \x0c (form feed), \x0b, \u2028, and bare \r before #[cfg(test)]
            ff_cr_bytes = (
                'const A: &str = "before\x0cafter";\n'
                'const B: &str = "bare\rcr\x0bvt\u2028ls";\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                f'    const BAD: &str = "{live_dir}";\n'
                "}\n"
            ).encode("utf-8")
            (repo / "src/ff_cr.rs").write_bytes(ff_cr_bytes)

            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)

            expected = [
                ("src/cr_only.rs", 4, "live_chief_discord_dir"),
                ("src/ff_cr.rs", 5, "live_chief_discord_dir"),
            ]

            r_cli = _run_bin(guards_bin, "check-worktree-isolation", "scan", "--repo", str(repo), "--json")
            self.assertEqual(r_cli.returncode, 1)
            cli_payload = json.loads(r_cli.stdout)
            self.assertFalse(cli_payload["ok"])
            self.assertEqual(cli_payload["scanned"], 2)
            cli_hits = sorted((h["file"], h["line"], h["rule"]) for h in cli_payload["findings"])
            self.assertEqual(cli_hits, expected)

            r_direct = _run_bin(
                guards_bin,
                "check-worktree-isolation",
                "scan",
                "--repo",
                str(repo),
                "--paths",
                str(repo / "src/cr_only.rs"),
                str(repo / "src/ff_cr.rs"),
                "--json",
            )
            self.assertEqual(r_direct.returncode, 1)
            direct_payload = json.loads(r_direct.stdout)
            self.assertEqual(direct_payload["scanned"], 2)
            direct_hits = sorted((h["file"], h["line"], h["rule"]) for h in direct_payload["findings"])
            self.assertEqual(direct_hits, expected)

            r_plain = _run_bin(guards_bin, "check-worktree-isolation", "scan", "--repo", str(repo))
            self.assertEqual(r_plain.returncode, 1)
            self.assertIn("WORKTREE_ISOLATION FAIL src/cr_only.rs:4 live_chief_discord_dir", r_plain.stdout)
            self.assertIn("WORKTREE_ISOLATION FAIL src/ff_cr.rs:5 live_chief_discord_dir", r_plain.stdout)


if __name__ == "__main__":
    unittest.main()
