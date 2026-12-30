#!/usr/bin/env python3
"""TDD test suite for coo/scripts/gen-task-fsm.py and coo/specs/task-fsm.v1.json (PR 1 + review fixes)."""

from __future__ import annotations

import ast
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GEN_SCRIPT = REPO_ROOT / "coo/scripts/gen-task-fsm.py"
SPEC_PATH = REPO_ROOT / "coo/specs/task-fsm.v1.json"
RUST_OUT = REPO_ROOT / "coo/rust/pure-fsm/src/task_spec_gen.rs"
PY_OUT = REPO_ROOT / "coo/scripts/task_fsm_spec_gen.py"


def _load_gen_module():
    spec = importlib.util.spec_from_file_location("gen_task_fsm_mod", GEN_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestGenTaskFsm(unittest.TestCase):
    def test_spec_and_generator_exist(self) -> None:
        self.assertTrue(SPEC_PATH.is_file(), f"missing {SPEC_PATH}")
        self.assertTrue(GEN_SCRIPT.is_file(), f"missing {GEN_SCRIPT}")
        self.assertTrue(RUST_OUT.is_file(), f"missing {RUST_OUT}")
        self.assertTrue(PY_OUT.is_file(), f"missing {PY_OUT}")

    def test_spec_required_fields_and_constants(self) -> None:
        spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        self.assertEqual(spec["states"], ["backlog", "open", "review", "blocked_owner", "done", "dropped"])
        self.assertEqual(spec["wip_active_states"], ["open", "review"])
        self.assertEqual(spec["derived_states"], ["blocked_cycle", "blocked_dep", "retry_wait", "ready"])
        self.assertEqual(spec["allowed_initial_states"], ["backlog", "open", "blocked_owner"])
        self.assertEqual(spec["default_priority"], "p2")
        self.assertEqual(spec["priorities"], {"p0": 0, "p1": 1, "p2": 2, "p3": 3})
        limits = spec["limits"]
        self.assertEqual(limits["max_attempts"], 3)
        self.assertEqual(limits["backoff_base_s"], 60)
        self.assertEqual(limits["backoff_max_s"], 3600)
        self.assertEqual(limits["lease_ttl_default_s"], 1800)
        self.assertEqual(limits["lease_ttl_min_s"], 60)
        self.assertEqual(limits["lease_ttl_max_s"], 86400)
        self.assertEqual(limits["max_deps"], 16)
        self.assertEqual(limits["max_rejected"], 8)
        self.assertEqual(len(spec["events"]), 12)
        self.assertEqual(set(spec["transition_matrix"].keys()), set(spec["states"]))

    def test_cli_selftest_and_check(self) -> None:
        r_st = subprocess.run([sys.executable, str(GEN_SCRIPT), "--selftest"], text=True, capture_output=True)
        self.assertEqual(r_st.returncode, 0, r_st.stdout + r_st.stderr)
        self.assertIn("TASK_FSM_CODEGEN_SELFTEST_OK", r_st.stdout)

        r_chk = subprocess.run([sys.executable, str(GEN_SCRIPT), "--check"], text=True, capture_output=True)
        self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
        self.assertIn("TASK_FSM_CODEGEN_OK", r_chk.stdout)

    def test_check_detects_tamper_in_temp_repo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-gen-task-fsm-") as td:
            root = pathlib.Path(td)
            (root / "coo/specs").mkdir(parents=True)
            (root / "coo/specs/task-fsm.v1.json").write_bytes(SPEC_PATH.read_bytes())

            r_miss = subprocess.run(
                [sys.executable, str(GEN_SCRIPT), "--check", "--repo", str(root)],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(r_miss.returncode, 0)

            r_w = subprocess.run(
                [sys.executable, str(GEN_SCRIPT), "--write", "--repo", str(root)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(r_w.returncode, 0, r_w.stdout + r_w.stderr)

            r_ok = subprocess.run(
                [sys.executable, str(GEN_SCRIPT), "--check", "--repo", str(root)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            rs = root / "coo/rust/pure-fsm/src/task_spec_gen.rs"
            rs.write_bytes(rs.read_bytes() + b" ")
            r_bad = subprocess.run(
                [sys.executable, str(GEN_SCRIPT), "--check", "--repo", str(root)],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)

    def test_generated_python_has_embedded_sha_and_vectors(self) -> None:
        text = PY_OUT.read_text(encoding="utf-8")
        self.assertIn("TASK_FSM_SPEC_SHA256", text)
        self.assertIn("CONFORMANCE_TRANSITION_STEPS", text)
        self.assertIn("CONFORMANCE_SCHEDULE_CASES", text)
        self.assertIn("CONFORMANCE_LEGACY_REPLAY_CASES", text)

    def test_render_python_preserves_true_false_substrings_in_events(self) -> None:
        mod = _load_gen_module()
        raw = mod.load_raw_spec(SPEC_PATH)
        spec = mod.validate_spec(raw)
        spec["events"]["set_true_flag"] = {
            "allowed_from": ["backlog"],
            "allowed_to": ["open"],
            "clears_evidence": False,
            "requires_evidence": True,
        }
        spec["events"]["untrue_or_false_check"] = {
            "allowed_from": ["open"],
            "allowed_to": ["done"],
            "clears_evidence": False,
            "requires_evidence": False,
        }
        py_src = mod.render_python(spec, "0" * 64)
        # Must parse as valid Python and preserve lowercase `true`/`false` inside string literals!
        ast.parse(py_src)
        ns: dict[str, object] = {}
        exec(compile(py_src, "<gen>", "exec"), ns)
        events = ns["TASK_EVENTS"]
        assert isinstance(events, dict)
        self.assertIn("set_true_flag", events)
        self.assertIn("untrue_or_false_check", events)
        self.assertNotIn("set_True_flag", events)
        self.assertNotIn("untrue_or_False_check", events)

    def test_explicit_pure_fsm_bin_fails_closed(self) -> None:
        missing = pathlib.Path("/nonexistent/pure-fsm-missing-bin")
        r = subprocess.run(
            [sys.executable, str(GEN_SCRIPT), "--verify-conformance", "--pure-fsm-bin", str(missing)],
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(r.returncode, 0, "missing explicit --pure-fsm-bin must fail closed")

    def test_parse_iso_epoch_strict_parity_with_rust(self) -> None:
        mod = _load_gen_module()
        self.assertEqual(mod._parse_iso_epoch("2026-12-30T05:00:00Z"), 1798606800)
        self.assertEqual(mod._parse_iso_epoch("2026-12-30T13:00:00+08:00"), 1798606800)
        for bad in [
            "",
            " 2026-12-30T05:00:00Z",
            "2026-12-30T05:00:00Z ",
            "2026-12-30 05:00:00Z",
            "2026-12-30T05:00:00",
            "2026-02-29T12:00:00Z",
        ]:
            self.assertIsNone(mod._parse_iso_epoch(bad), f"expected None for {bad!r}")


if __name__ == "__main__":
    unittest.main()
