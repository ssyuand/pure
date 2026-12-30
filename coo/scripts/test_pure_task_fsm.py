#!/usr/bin/env python3
"""6-mode falsification and parity test suite for pure-tasks.py FSM v1 (PR 2).

Zero external dependencies (Python 3 stdlib only). Never touches the live ledger;
all tests operate on isolated temporary directories.
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PURE_TASKS = REPO_ROOT / "coo/scripts/pure-tasks.py"
SPEC_GEN = REPO_ROOT / "coo/scripts/task_fsm_spec_gen.py"


def _find_pure_fsm_bin() -> pathlib.Path | None:
    env_bin = os.environ.get("PURE_FSM_BIN", "").strip()
    if env_bin:
        p = pathlib.Path(env_bin)
        if p.is_file() and os.access(p, os.X_OK):
            return p
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        p = pathlib.Path(env_dir) / "pure-fsm"
        if p.is_file() and os.access(p, os.X_OK):
            return p
    candidates: list[pathlib.Path] = []
    for rel in ("coo/rust/target/release/pure-fsm", "coo/rust/target/debug/pure-fsm"):
        p = REPO_ROOT / rel
        if p.is_file() and os.access(p, os.X_OK):
            candidates.append(p)
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PURE_TASKS), *args],
        text=True,
        capture_output=True,
        timeout=30,
    )


def _run_pure_fsm_verify(ledger: pathlib.Path) -> dict | None:
    bin_path = _find_pure_fsm_bin()
    if bin_path is None:
        return None
    proc = subprocess.run(
        [str(bin_path), "task-verify", str(ledger)],
        text=True,
        capture_output=True,
        timeout=30,
    )
    if proc.stdout.strip():
        return json.loads(proc.stdout)
    raise AssertionError(f"pure-fsm task-verify produced no JSON (rc={proc.returncode}): {proc.stderr}")


def _write_jsonl(path: pathlib.Path, rows: list[dict], trailing_newline: bool = True) -> None:
    body = "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows)
    if trailing_newline and rows:
        body += "\n"
    path.write_bytes(body.encode("utf-8"))


class TestPureTaskFsm(unittest.TestCase):
    def _assert_fsm_parity_if_available(
        self,
        ledger: pathlib.Path,
        expected_ok: bool,
    ) -> dict | None:
        require_bin = any(os.environ.get(k, "").strip() for k in ("CI", "PURE_BIN_DIR", "PURE_FSM_BIN"))
        if require_bin and _find_pure_fsm_bin() is None:
            self.fail("CI/PURE_BIN_DIR/PURE_FSM_BIN set but pure-fsm binary is missing")
        report = _run_pure_fsm_verify(ledger)
        if report is not None:
            self.assertEqual(report["ok"], expected_ok, f"pure-fsm task-verify mismatch: {report}")
        return report

    def _list_by_id(self, ledger: pathlib.Path) -> dict[str, dict]:
        proc = _run_cli(["list", "--ledger", str(ledger), "--all", "--json"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        items = json.loads(proc.stdout)
        return {it["id"]: it for it in items}

    # --- Mode 1: Clock skew ---

    def test_mode1_clock_skew_backward_2h_holds_retry_wait_and_flags_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m1a-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t_now = 1_800_000_000
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-skew",
                        "title": "Skewed retry",
                        "status": "backlog",
                        "repo": "r1",
                        "priority": "p0",
                        "retry_after": t_now + 60,
                        "ts": "2027-01-15T08:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "t-ok",
                        "title": "Ready fallback",
                        "status": "backlog",
                        "repo": "r2",
                        "priority": "p3",
                        "ts": "2027-01-15T08:01:00Z",
                    },
                ],
            )
            t_back = t_now - 7200  # clock jumped backward 2h
            r_next = _run_cli(["next", "--ledger", str(ledger), "--now", str(t_back), "--json"])
            self.assertEqual(r_next.returncode, 0, r_next.stderr)
            dec = json.loads(r_next.stdout)
            self.assertEqual(dec["derived"]["t-skew"], "retry_wait")
            self.assertEqual(dec["next_ready"], "t-ok")

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", str(t_back), "--json"])
            self.assertEqual(r_chk.returncode, 1, r_chk.stdout + r_chk.stderr)
            chk = json.loads(r_chk.stdout)
            self.assertFalse(chk["ok"])
            self.assertGreaterEqual(len(chk["clock_skew"]), 1)
            self.assertTrue(any("t-skew" in str(x) for x in chk["clock_skew"]))

    def test_mode1_clock_skew_forward_2h_expires_lease_and_flags_far_future(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m1b-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t_now = 1_800_000_000
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-lease",
                        "title": "Leased item",
                        "status": "open",
                        "repo": "r1",
                        "owner": "w1",
                        "lease_until": t_now + 1800,
                        "ts": "2027-01-15T08:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "t-2099",
                        "title": "Far future retry",
                        "status": "backlog",
                        "repo": "r2",
                        "priority": "p0",
                        "retry_after": "2099-01-01T00:00:00Z",
                        "ts": "2027-01-15T08:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "t-bad-lease",
                        "title": "Far future lease",
                        "status": "open",
                        "repo": "r3",
                        "owner": "w2",
                        "lease_until": 4_070_908_800,
                        "ts": "2027-01-15T08:00:00Z",
                    },
                ],
            )
            t_fwd = t_now + 7200  # clock jumped forward 2h
            r_next = _run_cli(["next", "--ledger", str(ledger), "--now", str(t_fwd), "--json"])
            self.assertEqual(r_next.returncode, 0, r_next.stderr)
            dec = json.loads(r_next.stdout)
            self.assertEqual(dec["derived"]["t-2099"], "retry_wait")
            self.assertIsNone(dec["next_ready"])

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", str(t_fwd), "--json"])
            self.assertEqual(r_chk.returncode, 1, r_chk.stdout + r_chk.stderr)
            chk = json.loads(r_chk.stdout)
            self.assertTrue(any("t-lease" in str(x) for x in chk["expired_leases"]))
            self.assertTrue(any("t-2099" in str(x) for x in chk["clock_skew"]))
            self.assertTrue(any("t-bad-lease" in str(x) for x in chk["clock_skew"]))

    def test_mode1_clock_skew_garbage_retry_after_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m1c-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t_now = 1_800_000_000
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-garb",
                        "title": "Garbage retry",
                        "status": "backlog",
                        "repo": "r1",
                        "priority": "p0",
                        "retry_after": "not-a-timestamp",
                        "ts": "2027-01-15T08:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "t-neg",
                        "title": "Negative retry",
                        "status": "backlog",
                        "repo": "r2",
                        "priority": "p0",
                        "retry_after": -5,
                        "ts": "2027-01-15T08:00:00Z",
                    },
                ],
            )
            r_next = _run_cli(["next", "--ledger", str(ledger), "--now", str(t_now), "--json"])
            self.assertEqual(r_next.returncode, 0, r_next.stderr)
            dec = json.loads(r_next.stdout)
            self.assertIsNone(dec["next_ready"])
            self.assertEqual(dec["derived"]["t-garb"], "retry_wait")
            self.assertEqual(dec["derived"]["t-neg"], "retry_wait")

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", str(t_now), "--json"])
            self.assertEqual(r_chk.returncode, 1, r_chk.stdout + r_chk.stderr)
            chk = json.loads(r_chk.stdout)
            self.assertTrue(any("t-garb" in str(x) for x in chk["clock_skew"]))
            self.assertTrue(any("t-neg" in str(x) for x in chk["clock_skew"]))
            self._assert_fsm_parity_if_available(ledger, expected_ok=False)

    # --- Mode 2: Dependency cycles ---

    def test_mode2_cli_rejects_self_dep_and_3_cycle_without_mutating(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m2a-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            r_self = _run_cli(
                ["add", "--ledger", str(ledger), "--id", "self", "--title", "Self dep", "--status", "backlog", "--depends-on", "self"]
            )
            self.assertEqual(r_self.returncode, 2, r_self.stdout + r_self.stderr)
            self.assertFalse(ledger.exists(), "self-dep add must not create or mutate ledger")

            self.assertEqual(
                _run_cli(["add", "--ledger", str(ledger), "--id", "a", "--title", "A", "--status", "backlog"]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["add", "--ledger", str(ledger), "--id", "b", "--title", "B", "--status", "backlog", "--depends-on", "a"]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["add", "--ledger", str(ledger), "--id", "c", "--title", "C", "--status", "backlog", "--depends-on", "b"]).returncode,
                0,
            )
            before = ledger.read_bytes()
            r_cyc = _run_cli(
                ["set", "--ledger", str(ledger), "--id", "a", "--status", "backlog", "--depends-on", "c"]
            )
            self.assertEqual(r_cyc.returncode, 2, r_cyc.stdout + r_cyc.stderr)
            self.assertEqual(ledger.read_bytes(), before, "cycle-creating set must not mutate ledger")

            many_deps = ",".join(f"d{i}" for i in range(17))
            r_many = _run_cli(
                ["add", "--ledger", str(ledger), "--id", "too-many", "--title", "Too many", "--status", "backlog", "--depends-on", many_deps]
            )
            self.assertEqual(r_many.returncode, 2, r_many.stdout + r_many.stderr)
            self.assertEqual(ledger.read_bytes(), before)

    def test_mode2_tampered_cycle_picks_independent_and_matches_rust(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m2b-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            _write_jsonl(
                ledger,
                [
                    {"op": "add", "id": "A", "title": "A", "status": "backlog", "repo": "r1", "priority": "p0", "depends_on": ["B"], "ts": "2027-01-15T08:00:00Z"},
                    {"op": "add", "id": "B", "title": "B", "status": "backlog", "repo": "r1", "priority": "p0", "depends_on": ["A"], "ts": "2027-01-15T08:01:00Z"},
                    {"op": "add", "id": "D", "title": "D", "status": "backlog", "repo": "r1", "priority": "p0", "depends_on": ["A"], "ts": "2027-01-15T08:02:00Z"},
                    {"op": "add", "id": "E", "title": "E", "status": "backlog", "repo": "r1", "priority": "p3", "depends_on": [], "ts": "2027-01-15T08:03:00Z"},
                ],
            )
            r_next = _run_cli(["next", "--ledger", str(ledger), "--now", "1800000000", "--json"])
            self.assertEqual(r_next.returncode, 0, r_next.stderr)
            dec = json.loads(r_next.stdout)
            self.assertEqual(dec["next_ready"], "E")
            self.assertEqual(dec["derived"]["A"], "blocked_cycle")
            self.assertEqual(dec["derived"]["B"], "blocked_cycle")
            self.assertEqual(dec["derived"]["D"], "blocked_cycle")
            self.assertEqual(dec["derived"]["E"], "ready")

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", "1800000000", "--json"])
            self.assertEqual(r_chk.returncode, 1, r_chk.stdout + r_chk.stderr)
            chk = json.loads(r_chk.stdout)
            self.assertEqual(set(chk["dep_cycles"]), {"A", "B", "D"})

            rust_rep = self._assert_fsm_parity_if_available(ledger, expected_ok=False)
            if rust_rep is not None:
                self.assertEqual(set(rust_rep["cycles"]), {"A", "B", "D"})

    # --- Mode 3: Crashed lease holder ---

    def test_mode3_lease_expiry_backoff_and_legacy_unleased_untouched(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m3-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t0 = 1_800_000_000
            self.assertEqual(
                _run_cli(["add", "--ledger", str(ledger), "--id", "t-exp", "--title", "Lease task", "--repo", "r1", "--status", "backlog"]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["add", "--ledger", str(ledger), "--id", "t-legacy", "--title", "Legacy open", "--repo", "r2", "--status", "open"]).returncode,
                0,
            )
            # Out-of-bounds TTL rejected
            r_bad_ttl = _run_cli(["claim", "--ledger", str(ledger), "--id", "t-exp", "--owner", "w1", "--ttl", "30", "--now", str(t0)])
            self.assertEqual(r_bad_ttl.returncode, 2, r_bad_ttl.stderr)
            r_big_ttl = _run_cli(["claim", "--ledger", str(ledger), "--id", "t-exp", "--owner", "w1", "--ttl", "90000", "--now", str(t0)])
            self.assertEqual(r_big_ttl.returncode, 2, r_big_ttl.stderr)

            # Claim with ttl=60
            r_c1 = _run_cli(["claim", "--ledger", str(ledger), "--id", "t-exp", "--owner", "w1", "--ttl", "60", "--now", str(t0)])
            self.assertEqual(r_c1.returncode, 0, r_c1.stderr)
            st1 = self._list_by_id(ledger)["t-exp"]
            self.assertEqual(st1["status"], "open")
            self.assertEqual(st1["owner"], "w1")
            self.assertEqual(st1["lease_until"], t0 + 60)

            # Early expire rejected
            r_early = _run_cli(["expire-lease", "--ledger", str(ledger), "--id", "t-exp", "--now", str(t0 + 59)])
            self.assertEqual(r_early.returncode, 2, r_early.stderr)

            # Check flags expired lease at +61s
            r_chk_exp = _run_cli(["check", "--ledger", str(ledger), "--now", str(t0 + 61), "--json"])
            self.assertEqual(r_chk_exp.returncode, 1, r_chk_exp.stdout + r_chk_exp.stderr)
            self.assertIn("t-exp", json.dumps(json.loads(r_chk_exp.stdout)["expired_leases"]))

            # 1st expiry -> backlog, attempts=1, retry_after=t0+61+60
            r_e1 = _run_cli(["expire-lease", "--ledger", str(ledger), "--id", "t-exp", "--now", str(t0 + 61)])
            self.assertEqual(r_e1.returncode, 0, r_e1.stderr)
            s_e1 = self._list_by_id(ledger)["t-exp"]
            self.assertEqual(s_e1["status"], "backlog")
            self.assertEqual(s_e1["attempts"], 1)
            self.assertIsNone(s_e1["owner"])
            self.assertIsNone(s_e1["lease_until"])
            self.assertEqual(s_e1["retry_after"], t0 + 61 + 60)

            # 2nd claim + expiry -> backlog, attempts=2, retry_after=+120
            t2 = t0 + 200
            self.assertEqual(
                _run_cli(["claim", "--ledger", str(ledger), "--id", "t-exp", "--owner", "w2", "--ttl", "60", "--now", str(t2)]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["expire-lease", "--ledger", str(ledger), "--id", "t-exp", "--now", str(t2 + 60)]).returncode,
                0,
            )
            s_e2 = self._list_by_id(ledger)["t-exp"]
            self.assertEqual(s_e2["status"], "backlog")
            self.assertEqual(s_e2["attempts"], 2)
            self.assertEqual(s_e2["retry_after"], t2 + 60 + 120)

            # 3rd claim + expiry -> blocked_owner, attempts=3, retry_after=None
            t3 = t2 + 300
            self.assertEqual(
                _run_cli(["claim", "--ledger", str(ledger), "--id", "t-exp", "--owner", "w3", "--ttl", "60", "--now", str(t3)]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["expire-lease", "--ledger", str(ledger), "--id", "t-exp", "--now", str(t3 + 60)]).returncode,
                0,
            )
            s_e3 = self._list_by_id(ledger)["t-exp"]
            self.assertEqual(s_e3["status"], "blocked_owner")
            self.assertEqual(s_e3["attempts"], 3)
            self.assertIsNone(s_e3["retry_after"])

            # Legacy unleased open task untouched
            before_legacy = ledger.read_bytes()
            r_leg = _run_cli(["expire-lease", "--ledger", str(ledger), "--id", "t-legacy", "--now", str(t3 + 9999)])
            self.assertEqual(r_leg.returncode, 2, r_leg.stderr)
            self.assertEqual(ledger.read_bytes(), before_legacy)

            self._assert_fsm_parity_if_available(ledger, expected_ok=True)

    # --- Mode 4: Corrupt tail & missing trailing newline ---

    def test_mode4_corrupt_tail_and_no_trailing_newline_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m4-") as td:
            valid_line = '{"op":"add","id":"t1","title":"ok","status":"backlog","repo":"r1","ts":"2027-01-15T08:00:00Z"}\n'

            # Case A: truncated JSON without trailing newline
            l_trunc = pathlib.Path(td) / "trunc.jsonl"
            raw_trunc = (valid_line + '{"op":"set","id":"t1","status":"op').encode("utf-8")
            l_trunc.write_bytes(raw_trunc)

            r_chk = _run_cli(["check", "--ledger", str(l_trunc), "--json"])
            self.assertEqual(r_chk.returncode, 1, r_chk.stdout + r_chk.stderr)
            self.assertGreaterEqual(len(json.loads(r_chk.stdout)["corrupt_lines"]), 1)

            for cmd in (
                ["set", "--ledger", str(l_trunc), "--id", "t1", "--status", "open"],
                ["claim", "--ledger", str(l_trunc), "--id", "t1", "--owner", "w1"],
                ["add", "--ledger", str(l_trunc), "--id", "t2", "--title", "new", "--status", "backlog"],
            ):
                r_mut = _run_cli(cmd)
                self.assertEqual(r_mut.returncode, 2, f"{cmd}: {r_mut.stdout} {r_mut.stderr}")
                self.assertEqual(l_trunc.read_bytes(), raw_trunc, f"{cmd} modified corrupt ledger")

            # Case B: valid JSON line missing trailing newline
            l_nonl = pathlib.Path(td) / "nonl.jsonl"
            raw_nonl = valid_line.rstrip("\n").encode("utf-8")
            l_nonl.write_bytes(raw_nonl)

            r_chk_b = _run_cli(["check", "--ledger", str(l_nonl), "--json"])
            self.assertEqual(r_chk_b.returncode, 1, r_chk_b.stdout + r_chk_b.stderr)
            self.assertGreaterEqual(len(json.loads(r_chk_b.stdout)["corrupt_lines"]), 1)

            r_set_b = _run_cli(["set", "--ledger", str(l_nonl), "--id", "t1", "--status", "open"])
            self.assertEqual(r_set_b.returncode, 2, r_set_b.stderr)
            self.assertEqual(l_nonl.read_bytes(), raw_nonl)

            # Case C: corrupt JSON line WITH trailing newline
            l_bad = pathlib.Path(td) / "bad.jsonl"
            raw_bad = (valid_line + "{not-json}\n").encode("utf-8")
            l_bad.write_bytes(raw_bad)

            r_chk_c = _run_cli(["check", "--ledger", str(l_bad), "--json"])
            self.assertEqual(r_chk_c.returncode, 1, r_chk_c.stdout + r_chk_c.stderr)
            self.assertGreaterEqual(len(json.loads(r_chk_c.stdout)["corrupt_lines"]), 1)

            r_claim_c = _run_cli(["claim", "--ledger", str(l_bad), "--id", "t1", "--owner", "w1"])
            self.assertEqual(r_claim_c.returncode, 2, r_claim_c.stderr)
            self.assertEqual(l_bad.read_bytes(), raw_bad)

    # --- Mode 5: 8-way concurrent claim race ---

    def test_mode5_8way_concurrent_claim_race_exact_winner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m5-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            self.assertEqual(
                _run_cli(
                    ["add", "--ledger", str(ledger), "--id", "t-race", "--title", "Race target", "--repo", "pure", "--status", "backlog"]
                ).returncode,
                0,
            )
            barrier = threading.Barrier(8)
            results: list[tuple[int, str, str]] = [(-1, "", "")] * 8

            def worker(idx: int) -> None:
                barrier.wait()
                proc = _run_cli(
                    [
                        "claim",
                        "--ledger",
                        str(ledger),
                        "--id",
                        "t-race",
                        "--owner",
                        f"worker-{idx}",
                        "--ttl",
                        "300",
                    ]
                )
                results[idx] = (proc.returncode, proc.stdout, proc.stderr)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=30)

            rcs = [r[0] for r in results]
            self.assertEqual(rcs.count(0), 1, f"expected exact 1 winner, got {results}")
            self.assertEqual(rcs.count(2), 7, f"expected exact 7 rc=2 losers, got {results}")

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--stale-hours", "2", "--json"])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            chk = json.loads(r_chk.stdout)
            self.assertEqual(chk["open"], 1)
            self.assertEqual(chk["wip_violations"], [])
            self.assertEqual(chk["corrupt_lines"], [])
            self._assert_fsm_parity_if_available(ledger, expected_ok=True)

    # --- Mode 6: Level-triggered replay, review WIP=1, reopen, unblock, redaction, next, parity ---

    def test_mode6_full_lifecycle_review_wip_reopen_unblock_and_illegal_transitions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m6a-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t0 = 1_800_000_000
            self.assertEqual(
                _run_cli(
                    ["add", "--ledger", str(ledger), "--id", "t1", "--title", "Lifecycle", "--repo", "Pure", "--status", "backlog", "--priority", "p1", "--why", "core fsm", "--falsification", "mode1-6"]
                ).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(
                    ["add", "--ledger", str(ledger), "--id", "t2", "--title", "Blocked by review", "--repo", "pure", "--status", "backlog", "--priority", "p0"]
                ).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(
                    ["add", "--ledger", str(ledger), "--id", "t3", "--title", "Other repo", "--repo", "other", "--status", "backlog", "--priority", "p3"]
                ).returncode,
                0,
            )

            # Illegal: backlog -> review
            self.assertEqual(_run_cli(["submit-review", "--ledger", str(ledger), "--id", "t1"]).returncode, 2)
            self.assertEqual(_run_cli(["set", "--ledger", str(ledger), "--id", "t1", "--status", "review"]).returncode, 2)

            # Cycle 1: claim -> submit-review (holds WIP=1 lock on pure!) -> reject 1
            self.assertEqual(_run_cli(["claim", "--ledger", str(ledger), "--id", "t1", "--owner", "w1", "--ttl", "300", "--now", str(t0)]).returncode, 0)
            self.assertEqual(_run_cli(["submit-review", "--ledger", str(ledger), "--id", "t1", "--now", str(t0 + 10)]).returncode, 0)

            # While t1 is in review, t2 (same repo case-insensitive) cannot promote/claim/be picked!
            self.assertEqual(_run_cli(["promote", "--ledger", str(ledger), "--id", "t2"]).returncode, 2)
            self.assertEqual(_run_cli(["claim", "--ledger", str(ledger), "--id", "t2", "--owner", "w2"]).returncode, 2)
            self.assertEqual(
                _run_cli(["add", "--ledger", str(ledger), "--id", "t2-open", "--title", "Conflict", "--repo", "PURE", "--status", "open"]).returncode,
                2,
            )
            dec_rev = json.loads(_run_cli(["next", "--ledger", str(ledger), "--now", str(t0 + 10), "--json"]).stdout)
            self.assertEqual(dec_rev["next_ready"], "t3")
            self.assertIn("pure", dec_rev["wip_locked_repos"])

            # Illegal: review -> open
            self.assertEqual(_run_cli(["promote", "--ledger", str(ledger), "--id", "t1"]).returncode, 2)
            self.assertEqual(_run_cli(["set", "--ledger", str(ledger), "--id", "t1", "--status", "open"]).returncode, 2)
            # Illegal: approve without evidence
            self.assertEqual(_run_cli(["approve", "--ledger", str(ledger), "--id", "t1"]).returncode, 2)

            # 3 rejections -> blocked_owner
            self.assertEqual(_run_cli(["reject", "--ledger", str(ledger), "--id", "t1", "--reason", "miss test", "--now", str(t0 + 20)]).returncode, 0)
            r1 = self._list_by_id(ledger)["t1"]
            self.assertEqual(r1["status"], "backlog")
            self.assertEqual(r1["attempts"], 1)
            self.assertEqual(r1["retry_after"], t0 + 20 + 60)
            self.assertEqual(r1["rejected"], ["miss test"])

            self.assertEqual(_run_cli(["claim", "--ledger", str(ledger), "--id", "t1", "--owner", "w1", "--now", str(t0 + 100)]).returncode, 0)
            self.assertEqual(_run_cli(["submit-review", "--ledger", str(ledger), "--id", "t1", "--now", str(t0 + 110)]).returncode, 0)
            self.assertEqual(_run_cli(["reject", "--ledger", str(ledger), "--id", "t1", "--reason", "flake", "--now", str(t0 + 120)]).returncode, 0)
            r2 = self._list_by_id(ledger)["t1"]
            self.assertEqual(r2["attempts"], 2)
            self.assertEqual(r2["retry_after"], t0 + 120 + 120)

            self.assertEqual(_run_cli(["claim", "--ledger", str(ledger), "--id", "t1", "--owner", "w1", "--now", str(t0 + 300)]).returncode, 0)
            self.assertEqual(_run_cli(["submit-review", "--ledger", str(ledger), "--id", "t1", "--now", str(t0 + 310)]).returncode, 0)
            self.assertEqual(_run_cli(["reject", "--ledger", str(ledger), "--id", "t1", "--reason", "still bad", "--now", str(t0 + 320)]).returncode, 0)
            r3 = self._list_by_id(ledger)["t1"]
            self.assertEqual(r3["status"], "blocked_owner")
            self.assertEqual(r3["attempts"], 3)
            self.assertIsNone(r3["retry_after"])
            self.assertEqual(len(r3["rejected"]), 3)

            # Unblock resets attempts=0 and retry_after=None
            self.assertEqual(_run_cli(["unblock", "--ledger", str(ledger), "--id", "t1", "--to", "backlog", "--now", str(t0 + 400)]).returncode, 0)
            ru = self._list_by_id(ledger)["t1"]
            self.assertEqual(ru["status"], "backlog")
            self.assertEqual(ru["attempts"], 0)
            self.assertIsNone(ru["retry_after"])

            # Promote -> submit-review -> approve -> done
            self.assertEqual(_run_cli(["promote", "--ledger", str(ledger), "--id", "t1", "--now", str(t0 + 410)]).returncode, 0)
            self.assertEqual(_run_cli(["submit-review", "--ledger", str(ledger), "--id", "t1", "--now", str(t0 + 420)]).returncode, 0)
            self.assertEqual(_run_cli(["approve", "--ledger", str(ledger), "--id", "t1", "--evidence", "pr:42", "--now", str(t0 + 430)]).returncode, 0)
            self.assertEqual(_run_cli(["submit-review", "--ledger", str(ledger), "--id", "t1"]).returncode, 2)

            # Reopen clears evidence & resets attempts
            self.assertEqual(_run_cli(["reopen", "--ledger", str(ledger), "--id", "t1", "--to", "backlog", "--reason", "regression", "--now", str(t0 + 440)]).returncode, 0)
            rre = self._list_by_id(ledger)["t1"]
            self.assertEqual(rre["status"], "backlog")
            self.assertEqual(rre["evidence"], "")
            self.assertEqual(rre["attempts"], 0)
            self.assertIsNone(rre["retry_after"])

            # Complete -> reopen -> drop
            self.assertEqual(_run_cli(["complete", "--ledger", str(ledger), "--id", "t1"]).returncode, 2)
            self.assertEqual(_run_cli(["complete", "--ledger", str(ledger), "--id", "t1", "--evidence", "sha:abc", "--now", str(t0 + 450)]).returncode, 0)
            self.assertEqual(_run_cli(["reopen", "--ledger", str(ledger), "--id", "t1", "--to", "open", "--now", str(t0 + 460)]).returncode, 0)
            self.assertEqual(_run_cli(["drop", "--ledger", str(ledger), "--id", "t1"]).returncode, 2)
            self.assertEqual(_run_cli(["drop", "--ledger", str(ledger), "--id", "t1", "--evidence", "superseded:t3", "--now", str(t0 + 470)]).returncode, 0)

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", str(t0 + 480), "--json"])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            self._assert_fsm_parity_if_available(ledger, expected_ok=True)

    def test_mode6_secret_and_private_ipv4_redaction_with_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m6b-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            fake_sk = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWx"
            fake_ghp = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
            fake_pat = "github_pat_" + "1234567890ABCDEF123456"
            fake_gapi = "AIza" + "SyA123456789012345678901234567890123"
            fake_aq = "AQ." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123"
            fake_disc = ".".join(["MTIzNDU2Nzg5MDEyMzQ1Njc4", "GhIjKl", "MnOpQrStUvWxYz0123456789"])
            fake_bearer = "Bearer " + "abcdef0123456789abcdef"
            fake_bot = "Bot " + "abcdef0123456789abcdef"
            fake_hook = "https://discord.com/api/" + "webhooks/123456789/" + "SecretToken_XYZ"
            fake_kv = "MY_API_KEY=supersecretvalue99"
            fake_q = "https://example.com/a?key=secretQueryVal99"
            private_ips = [
                ".".join(["10", "0", "0", "1"]),
                ".".join(["172", "16", "0", "1"]),
                ".".join(["172", "31", "255", "254"]),
                ".".join(["192", "168", "1", "10"]),
                ".".join(["100", "64", "0", "1"]),
                ".".join(["100", "127", "255", "255"]),
            ]
            safe_tokens = [
                "8.8.8.8",
                "172.32.0.1",
                "100.63.0.1",
                "100.128.0.1",
                "192.169.1.1",
                ".".join(["10", "1", "2", "3", "4"]),
                ".".join(["10", "0", "0", "256"]),
                "v" + ".".join(["10", "0", "0", "1"]),
            ]
            fals_priv = ".".join(["192", "168", "100", "5"])
            owner_priv = ".".join(["10", "20", "30", "40"])
            ev_priv = ".".join(["100", "100", "1", "2"])

            title = f"{fake_sk} {fake_ghp} {fake_pat} {fake_gapi} {fake_aq} {fake_disc}"
            why = f"{fake_bearer} {fake_bot} {fake_hook} {fake_kv} {fake_q}"
            note = "priv=" + " ".join(private_ips) + " safe=" + " ".join(safe_tokens)
            self.assertEqual(
                _run_cli(
                    [
                        "add",
                        "--ledger",
                        str(ledger),
                        "--id",
                        "t-red",
                        "--title",
                        title,
                        "--why",
                        why,
                        "--note",
                        note,
                        "--falsification",
                        f"check {fals_priv} vs 8.8.8.8",
                        "--repo",
                        "r1",
                        "--status",
                        "backlog",
                    ]
                ).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(
                    ["claim", "--ledger", str(ledger), "--id", "t-red", "--owner", f"host-{owner_priv}", "--now", "1800000000"]
                ).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(
                    ["complete", "--ledger", str(ledger), "--id", "t-red", "--evidence", f"sha:123 host={ev_priv}", "--now", "1800000001"]
                ).returncode,
                0,
            )
            raw = ledger.read_text(encoding="utf-8")
            rec_add = json.loads(raw.splitlines()[0])
            priv_section, safe_section = rec_add["note"].split(" safe=", 1)
            for leak in (
                fake_sk,
                fake_ghp,
                fake_pat,
                fake_gapi,
                fake_aq,
                fake_disc,
                "abcdef0123456789abcdef",
                "SecretToken_XYZ",
                "supersecretvalue99",
                "secretQueryVal99",
                fals_priv,
                owner_priv,
                ev_priv,
            ):
                self.assertNotIn(leak, raw, f"leaked secret or private IP: {leak}")
            for ip in private_ips:
                self.assertNotIn(ip, priv_section, f"leaked private IP in note: {ip}")
            for keep in safe_tokens:
                self.assertIn(keep, safe_section, f"false-positive redaction dropped safe token: {keep}")
            self._assert_fsm_parity_if_available(ledger, expected_ok=True)

    def test_mode6_next_deterministic_ordering_and_legacy_fixture_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-m6c-") as td:
            ledger = pathlib.Path(td) / "legacy_and_order.jsonl"
            _write_jsonl(
                ledger,
                [
                    {"op": "add", "id": "legacy-done", "title": "Old done", "status": "open", "repo": "r1", "src_msg": "111", "ts": "2026-12-28T00:00:00Z"},
                    {"op": "set", "id": "legacy-done", "status": "done", "evidence": "sha:old1", "note": "closed", "ts": "2026-12-28T01:00:00Z"},
                    {"op": "add", "id": "p2-old", "title": "P2 old", "status": "backlog", "repo": "r1", "priority": "p2", "ts": "2026-12-29T00:00:00Z"},
                    {"op": "add", "id": "p1-b", "title": "P1 B", "status": "backlog", "repo": "r1", "priority": "p1", "ts": "2026-12-29T01:00:00Z"},
                    {"op": "add", "id": "p1-a", "title": "P1 A", "status": "backlog", "repo": "r1", "priority": "p1", "ts": "2026-12-29T01:00:00Z"},
                    {"op": "add", "id": "dep-wait", "title": "Wait", "status": "backlog", "repo": "r1", "priority": "p0", "depends_on": ["missing"], "ts": "2026-12-29T00:00:00Z"},
                ],
            )
            r_next = _run_cli(["next", "--ledger", str(ledger), "--now", "1800000000", "--json"])
            self.assertEqual(r_next.returncode, 0, r_next.stderr)
            dec = json.loads(r_next.stdout)
            self.assertEqual(dec["next_ready"], "p1-a")
            self.assertEqual(dec["derived"]["dep-wait"], "blocked_dep")

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", "1800000000"])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            self.assertTrue(r_chk.stdout.startswith("TASKS_CHECK PASS "), r_chk.stdout)
            self._assert_fsm_parity_if_available(ledger, expected_ok=True)

    # --- Dual-axis review regressions (P0/P1/P2) ---

    def test_review_redaction_pkcs8_headers_cookies_apikey_bearer_ptb_canary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-rev-red-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            pem_begin = "-----BEGIN " + "PRIVATE KEY-----"
            pem_end = "-----END " + "PRIVATE KEY-----"
            pem_pkcs8 = f"{pem_begin}\nMIIEvgIBADANBgkqhkiG9w0B\n{pem_end}"
            auth_basic = "Authorization: Basic " + "dXNlcjpzdXBlcnNlY3JldA=="
            auth_digest = "Authorization: Digest username=\"u\", response=\"deadbeef123456\""
            cookie_hdr = "Cookie: sid=abc123; csrf=xyz789"
            set_cookie_hdr = "Set-Cookie: sess=secret999; Path=/; HttpOnly"
            api_kv = "api-key=" + "mySecretApiKey123"
            x_api_hdr = "x-api-key: " + "hdrSecretApiKey456"
            bearer_b64 = "Bearer " + "ab+cd/ef=="
            bearer_short = "Bearer " + "tok12"
            ptb_hook = "https://ptb.discord.com/api/" + "webhooks/111/PtbSecret_1"
            canary_hook = "https://canary.discord.com/api/" + "webhooks/222/CanarySecret_2"

            why = "\n".join([auth_basic, auth_digest, cookie_hdr, set_cookie_hdr, api_kv, x_api_hdr])
            note = " ".join([bearer_b64, bearer_short, ptb_hook, canary_hook])
            r_add = _run_cli(
                [
                    "add",
                    "--ledger",
                    str(ledger),
                    "--id",
                    "t-hdr",
                    "--title",
                    pem_pkcs8,
                    "--why",
                    why,
                    "--note",
                    note,
                    "--status",
                    "backlog",
                ]
            )
            self.assertEqual(r_add.returncode, 0, r_add.stderr)
            raw = ledger.read_text(encoding="utf-8")
            for leak in (
                "MIIEvgIBADANBgkqhkiG9w0B",
                "dXNlcjpzdXBlcnNlY3JldA==",
                "deadbeef123456",
                "abc123",
                "xyz789",
                "secret999",
                "mySecretApiKey123",
                "hdrSecretApiKey456",
                "ab+cd/ef==",
                "tok12",
                "PtbSecret_1",
                "CanarySecret_2",
            ):
                self.assertNotIn(leak, raw, f"redaction leaked: {leak}")
            self.assertIn("[REDACTED:PRIVATE_KEY]", raw)
            self.assertIn("Authorization: Basic [REDACTED]", raw)
            self.assertIn("Authorization: Digest [REDACTED]", raw)
            self.assertIn("Cookie: [REDACTED]", raw)
            self.assertIn("Set-Cookie: [REDACTED]; Path=/; HttpOnly", raw)
            self.assertIn("api-key=[REDACTED]", raw)
            self.assertIn("x-api-key: [REDACTED]", raw)

    def test_review_fifo_symlink_lock_and_mode_0600_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-rev-fs-") as td:
            root = pathlib.Path(td)
            # 0600 permissions on ledger and lockfile
            normal = root / "normal.jsonl"
            r_add = _run_cli(
                ["add", "--ledger", str(normal), "--id", "t1", "--title", "ok", "--status", "backlog"]
            )
            self.assertEqual(r_add.returncode, 0, r_add.stderr)
            self.assertEqual(stat.S_IMODE(normal.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((root / "normal.jsonl.lock").stat().st_mode), 0o600)

            # Symlink refusal without creating <symlink>.lock
            decoy = root / "decoy.jsonl"
            decoy.write_text("", encoding="utf-8")
            sym = root / "sym.jsonl"
            sym.symlink_to(decoy)
            sym_lock = root / "sym.jsonl.lock"
            r_sym_add = _run_cli(
                ["add", "--ledger", str(sym), "--id", "t2", "--title", "nope", "--status", "backlog"]
            )
            self.assertEqual(r_sym_add.returncode, 2, r_sym_add.stderr)
            self.assertFalse(sym_lock.exists(), "must not create .lock for symlink ledger")

            # FIFO refusal without hanging on check and add
            fifo = root / "pipe.jsonl"
            os.mkfifo(fifo)
            r_fifo_chk = _run_cli(["check", "--ledger", str(fifo)])
            self.assertEqual(r_fifo_chk.returncode, 2, r_fifo_chk.stdout + r_fifo_chk.stderr)
            r_fifo_add = _run_cli(
                ["add", "--ledger", str(fifo), "--id", "t3", "--title", "nope", "--status", "backlog"]
            )
            self.assertEqual(r_fifo_add.returncode, 2, r_fifo_add.stdout + r_fifo_add.stderr)
            self.assertFalse((root / "pipe.jsonl.lock").exists(), "must not create .lock for FIFO ledger")

    def test_review_i64_max_retry_rfc3339_tz_tiebreak_set_lease_clear_u2028_nan_and_huge_now(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-fsm-rev-edge-") as td:
            root = pathlib.Path(td)

            # retry_after = INT64_MAX must hold retry_wait and flag clock_skew
            l_max = root / "max_retry.jsonl"
            _write_jsonl(
                l_max,
                [
                    {
                        "op": "add",
                        "id": "t-max",
                        "title": "Max retry",
                        "status": "backlog",
                        "repo": "r1",
                        "retry_after": 9_223_372_036_854_775_807,
                        "ts": "2027-01-15T08:00:00Z",
                    }
                ],
            )
            dec_max = json.loads(_run_cli(["next", "--ledger", str(l_max), "--now", "1800000000", "--json"]).stdout)
            self.assertEqual(dec_max["derived"]["t-max"], "retry_wait")
            self.assertIsNone(dec_max["next_ready"])
            r_chk_max = _run_cli(["check", "--ledger", str(l_max), "--now", "1800000000", "--json"])
            self.assertEqual(r_chk_max.returncode, 1)
            self.assertTrue(any("t-max" in str(x) for x in json.loads(r_chk_max.stdout)["clock_skew"]))

            # Timezone tiebreak (Z vs +08:00): 2027-01-15T09:00:00+08:00 == 01:00:00Z < 02:00:00Z
            l_tz = root / "tz.jsonl"
            _write_jsonl(
                l_tz,
                [
                    {"op": "add", "id": "t-z", "title": "Later UTC", "status": "backlog", "repo": "r1", "priority": "p2", "ts": "2027-01-15T02:00:00Z"},
                    {"op": "add", "id": "t-tw", "title": "Earlier +08", "status": "backlog", "repo": "r1", "priority": "p2", "ts": "2027-01-15T09:00:00+08:00"},
                ],
            )
            dec_tz = json.loads(_run_cli(["next", "--ledger", str(l_tz), "--now", "1800000000", "--json"]).stdout)
            self.assertEqual(dec_tz["next_ready"], "t-tw")

            # Date-only "2020-01-01" rejected on --now
            r_date_only = _run_cli(["check", "--ledger", str(l_tz), "--now", "2020-01-01"])
            self.assertEqual(r_date_only.returncode, 2, r_date_only.stderr)

            # Huge --now returns clean rc=2 (no traceback)
            r_huge_now = _run_cli(["check", "--ledger", str(l_tz), "--now", "999999999999999999999"])
            self.assertEqual(r_huge_now.returncode, 2, r_huge_now.stderr)
            self.assertNotIn("Traceback", r_huge_now.stderr)

            # cmd_set open -> backlog clears owner and lease_until
            l_clr = root / "clr.jsonl"
            self.assertEqual(
                _run_cli(["add", "--ledger", str(l_clr), "--id", "t-clr", "--title", "Lease", "--status", "backlog"]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["claim", "--ledger", str(l_clr), "--id", "t-clr", "--owner", "w1", "--ttl", "120", "--now", "1800000000"]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(["set", "--ledger", str(l_clr), "--id", "t-clr", "--status", "backlog", "--now", "1800000010"]).returncode,
                0,
            )
            rec_clr = self._list_by_id(l_clr)["t-clr"]
            self.assertEqual(rec_clr["status"], "backlog")
            self.assertIsNone(rec_clr["owner"])
            self.assertIsNone(rec_clr["lease_until"])

            # U+2028 inside JSON string stays a single valid line (not split by splitlines)
            l_u2028 = root / "u2028.jsonl"
            line_u2028 = '{"op":"add","id":"t-u","title":"a\u2028b","status":"backlog","ts":"2027-01-15T08:00:00Z"}\n'
            l_u2028.write_bytes(line_u2028.encode("utf-8"))
            r_u = _run_cli(["check", "--ledger", str(l_u2028), "--now", "1800000000", "--json"])
            self.assertEqual(r_u.returncode, 0, r_u.stdout + r_u.stderr)
            self.assertEqual(json.loads(r_u.stdout)["corrupt_lines"], [])

            # NaN / Infinity rejected as corrupt JSON
            for bad_const in ("NaN", "Infinity", "-Infinity"):
                l_nan = root / f"bad_{bad_const}.jsonl"
                l_nan.write_bytes(
                    f'{{"op":"add","id":"t-n","title":"x","status":"backlog","attempts":{bad_const},"ts":"2027-01-15T08:00:00Z"}}\n'.encode("utf-8")
                )
                r_nan = _run_cli(["check", "--ledger", str(l_nan), "--now", "1800000000", "--json"])
                self.assertEqual(r_nan.returncode, 1, f"{bad_const}: {r_nan.stdout}")
                self.assertGreaterEqual(len(json.loads(r_nan.stdout)["corrupt_lines"]), 1)

    def test_dispatcher_safe_unit_re_rejects_leading_special_chars(self) -> None:
        import importlib.util

        disp_path = REPO_ROOT / "coo/scripts/pure-task-dispatcher.py"
        spec = importlib.util.spec_from_file_location("pure_task_dispatcher_unit_re", disp_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        for bad in (
            "-foo.service",
            "--help",
            ".hidden.service",
            ":colon.service",
            "@at.service",
            "",
            "a" * 121,
            "pure-task-wakeup-123.service\n",
        ):
            self.assertIsNone(mod._SAFE_UNIT_RE.match(bad), f"must reject unit {bad!r}")

        for good in (
            "pure-task-wakeup-123-abcd1234.service",
            "foo_bar@baz:1.timer",
            "_underscore.service",
            "a",
            "a" * 120,
        ):
            self.assertIsNotNone(mod._SAFE_UNIT_RE.match(good), f"must accept unit {good!r}")

        with tempfile.TemporaryDirectory(prefix="pure-task-disp-unit-") as td:
            state = pathlib.Path(td) / "state.json"
            state.write_text(
                json.dumps({"version": 1, "last_emitted": {}, "wakeup_unit": "-foo.service"}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                mod._read_state(state)


if __name__ == "__main__":
    unittest.main()
