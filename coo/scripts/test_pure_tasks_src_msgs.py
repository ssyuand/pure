#!/usr/bin/env python3
"""TDD test suite for multi-message src_msgs attribution & link-msg in pure-tasks.py.

Zero external dependencies (Python 3 stdlib only). All tests run against isolated
temporary directories and never touch live state files.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PURE_TASKS = REPO_ROOT / "coo/scripts/pure-tasks.py"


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


def _write_jsonl(path: pathlib.Path, rows: list[dict]) -> None:
    body = "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows)
    if rows:
        body += "\n"
    path.write_bytes(body.encode("utf-8"))


class TestPureTasksMultiSrcMsg(unittest.TestCase):
    def _list_by_id(self, ledger: pathlib.Path) -> dict[str, dict]:
        proc = _run_cli(["list", "--ledger", str(ledger), "--all", "--json"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {it["id"]: it for it in json.loads(proc.stdout)}

    def _assert_fsm_verify(self, ledger: pathlib.Path, expected_ok: bool) -> None:
        bin_path = _find_pure_fsm_bin()
        if bin_path is None:
            return
        proc = subprocess.run(
            [str(bin_path), "task-verify", str(ledger)],
            text=True,
            capture_output=True,
            timeout=30,
        )
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["ok"], expected_ok, f"pure-fsm task-verify mismatch: {rep}")

    def test_add_supports_single_comma_repeated_discord_prefix_and_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-srcmsg-add-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            # 1. Single plain ID
            r1 = _run_cli([
                "add", "--ledger", str(ledger),
                "--id", "t-single", "--title", "Single", "--status", "backlog",
                "--src-msg", "1001",
            ])
            self.assertEqual(r1.returncode, 0, r1.stderr)

            # 2. Comma-separated + repeated flags + discord:/DISCORD: prefixes + dedup preserving stable order
            r2 = _run_cli([
                "add", "--ledger", str(ledger),
                "--id", "t-multi", "--title", "Multi", "--status", "backlog",
                "--src-msg", "discord:2002, 2001",
                "--src-msg", "DISCORD: 2003,2002,2004",
            ])
            self.assertEqual(r2.returncode, 0, r2.stderr)

            # 3. Empty --src-msg "" remains allowed on add for backward compatibility
            r3 = _run_cli([
                "add", "--ledger", str(ledger),
                "--id", "t-empty", "--title", "Empty", "--status", "backlog",
                "--src-msg", "",
            ])
            self.assertEqual(r3.returncode, 0, r3.stderr)

            items = self._list_by_id(ledger)
            self.assertEqual(items["t-single"]["src_msg"], "1001")
            self.assertEqual(items["t-single"]["src_msgs"], ["1001"])
            self.assertEqual(items["t-multi"]["src_msg"], "2002")
            self.assertEqual(items["t-multi"]["src_msgs"], ["2002", "2001", "2003", "2004"])
            self.assertEqual(items["t-empty"]["src_msg"], "")
            self.assertEqual(items["t-empty"]["src_msgs"], [])

            # Text list output shows joined IDs
            r_txt = _run_cli(["list", "--ledger", str(ledger), "--all"])
            self.assertEqual(r_txt.returncode, 0, r_txt.stderr)
            self.assertIn("src=2002,2001,2003,2004", r_txt.stdout)

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--json"])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            self._assert_fsm_verify(ledger, expected_ok=True)

    def test_add_set_and_link_reject_invalid_ids_secrets_and_cap_overflow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-srcmsg-neg-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            fake_ip = ".".join(["10", "0", "0", "1"])
            fake_secret = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWx"
            bad_inputs = [
                "discord:",
                "discord:   ",
                "discord:discord:123",
                "bad id with spaces",
                "bad/slash",
                "x" * 81,
                ",",
                " , , ",
                fake_ip,
                fake_secret,
                ",".join(f"m{i}" for i in range(65)),
            ]
            for idx, bad in enumerate(bad_inputs):
                r = _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", f"bad-{idx}", "--title", "Bad", "--status", "backlog",
                    "--src-msg", bad,
                ])
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad!r}, got {r.returncode}: {r.stdout} {r.stderr}")
                self.assertNotIn(fake_ip, r.stderr)
                self.assertNotIn(fake_secret, r.stderr)
            self.assertFalse(ledger.exists(), "rejected adds must not create or mutate ledger")

            # Seed one valid task and verify set/link-msg fail closed without mutating ledger
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t1", "--title", "Valid", "--status", "backlog",
                    "--src-msg", "m1",
                ]).returncode,
                0,
            )
            before = ledger.read_bytes()
            for cmd in (
                ["set", "--ledger", str(ledger), "--id", "t1", "--status", "backlog", "--src-msg", ""],
                ["set", "--ledger", str(ledger), "--id", "t1", "--status", "backlog", "--src-msg", "discord:"],
                ["link-msg", "--ledger", str(ledger), "--id", "t1"],
                ["link-msg", "--ledger", str(ledger), "--id", "t1", "--src-msg", ""],
                ["link-msg", "--ledger", str(ledger), "--id", "t1", "--src-msg", "bad id"],
                ["link-msg", "--ledger", str(ledger), "--id", "t1", "--src-msg", fake_secret],
                ["link-msg", "--ledger", str(ledger), "--id", "t1", "--src-msg", ",".join(f"k{i}" for i in range(64))],
                ["link-msg", "--ledger", str(ledger), "--id", "missing-task", "--src-msg", "m2"],
            ):
                res = _run_cli(cmd)
                self.assertNotEqual(res.returncode, 0, f"expected non-zero for {cmd}")
                self.assertNotIn(fake_secret, res.stderr)
            self.assertEqual(ledger.read_bytes(), before, "failed set/link-msg must not mutate ledger")

    def test_set_and_link_msg_work_across_all_states_and_are_idempotent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-link-states-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t0 = "1800000000"
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t1", "--title", "Ship release", "--repo", "r1",
                    "--status", "open", "--src-msg", "1001", "--now", t0,
                ]).returncode,
                0,
            )
            # set --src-msg unions without clobbering primary src_msg
            r_set = _run_cli([
                "set", "--ledger", str(ledger),
                "--id", "t1", "--status", "open",
                "--src-msg", "discord:1002,1003", "--now", "1800000010",
            ])
            self.assertEqual(r_set.returncode, 0, r_set.stderr)
            rec_open = self._list_by_id(ledger)["t1"]
            self.assertEqual(rec_open["src_msg"], "1001")
            self.assertEqual(rec_open["src_msgs"], ["1001", "1002", "1003"])

            # Complete task to done (with evidence)
            r_done = _run_cli([
                "complete", "--ledger", str(ledger),
                "--id", "t1", "--evidence", "sha:abc1234", "--now", "1800000020",
            ])
            self.assertEqual(r_done.returncode, 0, r_done.stderr)

            # link-msg on a DONE task succeeds, preserves status=done & evidence, and adds follow-ups
            r_link = _run_cli([
                "link-msg", "--ledger", str(ledger),
                "--id", "t1",
                "--src-msg", "1004,discord:1005",
                "--src-msg", "1002,1006",
                "--now", "1800000030",
                "--json",
            ])
            self.assertEqual(r_link.returncode, 0, r_link.stderr)
            j_link = json.loads(r_link.stdout)
            self.assertEqual(j_link["id"], "t1")
            self.assertEqual(j_link["added"], ["1004", "1005", "1006"])
            self.assertEqual(j_link["total"], 6)

            rec_done = self._list_by_id(ledger)["t1"]
            self.assertEqual(rec_done["status"], "done")
            self.assertEqual(rec_done["evidence"], "sha:abc1234")
            self.assertEqual(rec_done["src_msg"], "1001")
            self.assertEqual(rec_done["src_msgs"], ["1001", "1002", "1003", "1004", "1005", "1006"])

            # Re-linking already linked IDs is a strict idempotent no-op (does not bloat ledger)
            raw_before = ledger.read_bytes()
            r_idem = _run_cli([
                "link-msg", "--ledger", str(ledger),
                "--id", "t1", "--src-msg", "discord:1001,1005", "--json",
            ])
            self.assertEqual(r_idem.returncode, 0, r_idem.stderr)
            j_idem = json.loads(r_idem.stdout)
            self.assertEqual(j_idem["added"], [])
            self.assertEqual(j_idem["total"], 6)
            self.assertEqual(ledger.read_bytes(), raw_before, "idempotent link-msg must not append duplicate line")

            # Also works on a task initially created without src_msg (sets primary src_msg)
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t-no-src", "--title", "Initially unlinked",
                    "--status", "backlog", "--now", "1800000040",
                ]).returncode,
                0,
            )
            r_first = _run_cli([
                "link-msg", "--ledger", str(ledger),
                "--id", "t-no-src", "--src-msg", "discord:9001,9002", "--now", "1800000050",
            ])
            self.assertEqual(r_first.returncode, 0, r_first.stderr)
            rec_first = self._list_by_id(ledger)["t-no-src"]
            self.assertEqual(rec_first["src_msg"], "9001")
            self.assertEqual(rec_first["src_msgs"], ["9001", "9002"])

            # Verify ledger integrity in BOTH Python check AND Rust pure-fsm task-verify
            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", "1800000060", "--json"])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            self._assert_fsm_verify(ledger, expected_ok=True)

    def test_link_msg_since_until_inbox_range_and_fail_closed_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-link-range-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            inbox = root / "inbox.jsonl"
            _write_jsonl(
                inbox,
                [
                    {"id": "m1", "ts": "2027-01-02T04:00:00+00:00", "author": "owner", "content": "before"},
                    {"id": "m2", "ts": "2027-01-02T04:05:00+0000", "author": "owner", "content": "start"},
                    {"id": "m3", "ts": "2027-01-02T04:10:00Z", "author": "owner", "content": "mid"},
                    {"id": "m4", "ts": "2027-01-02T12:15:00+08:00", "author": "owner", "content": "end"},
                    {"id": "m5", "ts": "2027-01-02T04:20:00Z", "author": "owner", "content": "after"},
                ],
            )
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t-range", "--title", "Range task",
                    "--status", "open", "--src-msg", "m3",
                ]).returncode,
                0,
            )

            # Negative range checks (fail closed without mutating ledger)
            before = ledger.read_bytes()
            sym_inbox = root / "sym-inbox.jsonl"
            sym_inbox.symlink_to(inbox)
            fifo_inbox = root / "fifo-inbox.jsonl"
            os.mkfifo(fifo_inbox)

            for bad_args in (
                ["--since", "m2", "--inbox", str(inbox)],
                ["--until", "m4", "--inbox", str(inbox)],
                ["--since", "missing-id", "--until", "m4", "--inbox", str(inbox)],
                ["--since", "m2", "--until", "missing-id", "--inbox", str(inbox)],
                ["--since", "m4", "--until", "m2", "--inbox", str(inbox)],
                ["--since", "m2", "--until", "m4", "--inbox", str(root / "absent.jsonl")],
                ["--since", "m2", "--until", "m4", "--inbox", str(sym_inbox)],
                ["--since", "m2", "--until", "m4", "--inbox", str(fifo_inbox)],
                ["--since", "2027-01-02T05:00:00Z", "--until", "2027-01-02T05:10:00Z", "--inbox", str(inbox)],
            ):
                r_bad = _run_cli(["link-msg", "--ledger", str(ledger), "--id", "t-range", *bad_args])
                self.assertEqual(r_bad.returncode, 2, f"expected rc=2 for {bad_args}: {r_bad.stdout} {r_bad.stderr}")
            self.assertEqual(ledger.read_bytes(), before, "failed range link-msg must not mutate ledger")

            # Positive ID range (with discord: prefix on --since) resolves m2, m3, m4 inclusively
            r_ok = _run_cli([
                "link-msg", "--ledger", str(ledger),
                "--id", "t-range",
                "--inbox", str(inbox),
                "--since", "discord:m2",
                "--until", "m4",
                "--json",
            ])
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            j_ok = json.loads(r_ok.stdout)
            self.assertEqual(j_ok["added"], ["m2", "m4"])
            self.assertEqual(j_ok["src_msgs"], ["m3", "m2", "m4"])
            self.assertNotIn("m1", j_ok["src_msgs"])
            self.assertNotIn("m5", j_ok["src_msgs"])

            # Positive timestamp range adds m5 cleanly
            r_ts = _run_cli([
                "link-msg", "--ledger", str(ledger),
                "--id", "t-range",
                "--inbox", str(inbox),
                "--since", "2027-01-02T04:15:00Z",
                "--until", "2027-01-02T04:20:00Z",
                "--json",
            ])
            self.assertEqual(r_ts.returncode, 0, r_ts.stderr)
            j_ts = json.loads(r_ts.stdout)
            self.assertEqual(j_ts["added"], ["m5"])
            self.assertEqual(j_ts["src_msgs"], ["m3", "m2", "m4", "m5"])

            self._assert_fsm_verify(ledger, expected_ok=True)

    def test_check_inbox_validates_every_linked_id_and_flags_corrupt_src_msgs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-check-src-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            inbox = root / "inbox.jsonl"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-legacy-csv",
                        "title": "Legacy CSV",
                        "status": "open",
                        "repo": "r1",
                        "src_msg": "1001,discord:1002,1003",
                        "ts": "2027-01-02T04:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "t-pref",
                        "title": "Prefixed",
                        "status": "backlog",
                        "repo": "r2",
                        "src_msg": "discord:1004",
                        "ts": "2027-01-02T04:01:00Z",
                    },
                    {
                        "op": "set",
                        "event": "link_msg",
                        "id": "t-pref",
                        "src_msgs": ["1005", "100"],
                        "ts": "2027-01-02T04:02:00Z",
                    },
                ],
            )
            # Inbox has 1001, 1002, 1003, 1004, 1005, and 99100999 (NOT "100"!)
            _write_jsonl(
                inbox,
                [
                    {"id": "1001", "ts": "2027-01-02T04:00:00Z"},
                    {"id": "1002", "ts": "2027-01-02T04:00:01Z"},
                    {"id": "1003", "ts": "2027-01-02T04:00:02Z"},
                    {"id": "1004", "ts": "2027-01-02T04:01:00Z"},
                    {"id": "1005", "ts": "2027-01-02T04:02:00Z"},
                    {"id": "99100999", "ts": "2027-01-02T04:02:01Z"},
                ],
            )
            r_miss = _run_cli([
                "check", "--ledger", str(ledger),
                "--inbox", str(inbox), "--now", "1798863000", "--json",
            ])
            self.assertEqual(r_miss.returncode, 1, r_miss.stdout)
            j_miss = json.loads(r_miss.stdout)
            self.assertEqual(j_miss["missing_src_msg"], ["t-pref:100"])

            # Add exact "100" to inbox -> now passes cleanly!
            with inbox.open("a", encoding="utf-8") as f:
                f.write('{"id":"100","ts":"2027-01-02T04:02:02Z"}\n')
            r_ok = _run_cli([
                "check", "--ledger", str(ledger),
                "--inbox", str(inbox), "--now", "1798863000", "--json",
            ])
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertEqual(json.loads(r_ok.stdout)["missing_src_msg"], [])
            self._assert_fsm_verify(ledger, expected_ok=True)

            # Remove 1002 from inbox -> legacy comma item 1002 caught individually!
            _write_jsonl(
                inbox,
                [
                    {"id": "1001", "ts": "2027-01-02T04:00:00Z"},
                    {"id": "1003", "ts": "2027-01-02T04:00:02Z"},
                    {"id": "1004", "ts": "2027-01-02T04:01:00Z"},
                    {"id": "1005", "ts": "2027-01-02T04:02:00Z"},
                    {"id": "100", "ts": "2027-01-02T04:02:02Z"},
                ],
            )
            r_csv_miss = _run_cli([
                "check", "--ledger", str(ledger),
                "--inbox", str(inbox), "--now", "1798863000", "--json",
            ])
            self.assertEqual(r_csv_miss.returncode, 1, r_csv_miss.stdout)
            self.assertEqual(json.loads(r_csv_miss.stdout)["missing_src_msg"], ["t-legacy-csv:1002"])

            # Corrupt src_msgs shapes flagged fail-closed by BOTH Python check and Rust pure-fsm
            corrupt_cases = [
                ("non-list", {"op": "add", "id": "c1", "title": "x", "status": "backlog", "src_msgs": "m1", "ts": "2027-01-02T04:00:00Z"}),
                ("non-str-elem", {"op": "add", "id": "c2", "title": "x", "status": "backlog", "src_msgs": [123], "ts": "2027-01-02T04:00:00Z"}),
                ("comma-in-elem", {"op": "add", "id": "c3", "title": "x", "status": "backlog", "src_msgs": ["a,b"], "ts": "2027-01-02T04:00:00Z"}),
                ("over-cap", {"op": "add", "id": "c4", "title": "x", "status": "backlog", "src_msgs": [f"m{i}" for i in range(65)], "ts": "2027-01-02T04:00:00Z"}),
            ]
            for label, row in corrupt_cases:
                bad_ledger = root / f"corrupt-{label}.jsonl"
                _write_jsonl(bad_ledger, [row])
                rc_bad = _run_cli(["check", "--ledger", str(bad_ledger), "--now", "1798863000", "--json"])
                self.assertEqual(rc_bad.returncode, 1, f"{label}: {rc_bad.stdout}")
                self.assertGreaterEqual(len(json.loads(rc_bad.stdout)["corrupt_lines"]), 1, label)
                self._assert_fsm_verify(bad_ledger, expected_ok=False)

            # Corrupt ledger refuses link-msg without modifying file
            corrupt_file = root / "corrupt-tail.jsonl"
            corrupt_raw = b'{"op":"add","id":"t1","title":"x","status":"backlog","ts":"2027-01-02T04:00:00Z"}\n{broken\n'
            corrupt_file.write_bytes(corrupt_raw)
            r_cor = _run_cli(["link-msg", "--ledger", str(corrupt_file), "--id", "t1", "--src-msg", "m9"])
            self.assertEqual(r_cor.returncode, 2)
            self.assertEqual(corrupt_file.read_bytes(), corrupt_raw)

    def test_mirror_preserves_src_msgs_and_link_msg_events(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-mirror-src-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            dst = root / "mirror.jsonl"
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t1", "--title", "Mirror src", "--status", "open",
                    "--src-msg", "discord:3001,3002",
                ]).returncode,
                0,
            )
            self.assertEqual(
                _run_cli([
                    "link-msg", "--ledger", str(ledger),
                    "--id", "t1", "--src-msg", "3003",
                ]).returncode,
                0,
            )
            r_mir = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--json"])
            self.assertEqual(r_mir.returncode, 0, r_mir.stderr)
            mir_items = self._list_by_id(dst)
            self.assertEqual(mir_items["t1"]["src_msg"], "3001")
            self.assertEqual(mir_items["t1"]["src_msgs"], ["3001", "3002", "3003"])

    def test_link_msg_works_across_all_six_fsm_states_preserving_fields(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-link-6states-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t0 = 1_800_000_000
            # Create one task in each of the 6 FSM states:
            # backlog, open (claimed with lease), review, blocked_owner, done, dropped
            cmds = [
                ["add", "--ledger", str(ledger), "--id", "s-backlog", "--title", "B", "--repo", "r1", "--status", "backlog", "--src-msg", "b0", "--now", str(t0)],
                ["add", "--ledger", str(ledger), "--id", "s-open", "--title", "O", "--repo", "r2", "--status", "backlog", "--src-msg", "o0", "--now", str(t0)],
                ["claim", "--ledger", str(ledger), "--id", "s-open", "--owner", "w1", "--ttl", "600", "--now", str(t0 + 1)],
                ["add", "--ledger", str(ledger), "--id", "s-review", "--title", "R", "--repo", "r3", "--status", "open", "--src-msg", "r0", "--now", str(t0)],
                ["submit-review", "--ledger", str(ledger), "--id", "s-review", "--now", str(t0 + 2)],
                ["add", "--ledger", str(ledger), "--id", "s-blocked", "--title", "K", "--repo", "r4", "--status", "blocked_owner", "--src-msg", "k0", "--now", str(t0)],
                ["add", "--ledger", str(ledger), "--id", "s-done", "--title", "D", "--repo", "r5", "--status", "open", "--src-msg", "d0", "--now", str(t0)],
                ["complete", "--ledger", str(ledger), "--id", "s-done", "--evidence", "sha:done1", "--now", str(t0 + 3)],
                ["add", "--ledger", str(ledger), "--id", "s-dropped", "--title", "X", "--repo", "r6", "--status", "backlog", "--src-msg", "x0", "--now", str(t0)],
                ["drop", "--ledger", str(ledger), "--id", "s-dropped", "--evidence", "superseded:s-done", "--now", str(t0 + 4)],
            ]
            for c in cmds:
                res = _run_cli(c)
                self.assertEqual(res.returncode, 0, f"{c}: {res.stderr}")

            expected = [
                ("s-backlog", "backlog", "", None, None, "b0", "b1"),
                ("s-open", "open", "", "w1", t0 + 601, "o0", "o1"),
                ("s-review", "review", "", None, None, "r0", "r1"),
                ("s-blocked", "blocked_owner", "", None, None, "k0", "k1"),
                ("s-done", "done", "sha:done1", None, None, "d0", "d1"),
                ("s-dropped", "dropped", "superseded:s-done", None, None, "x0", "x1"),
            ]
            for tid, _st, _ev, _own, _lu, _m0, m1 in expected:
                rl = _run_cli(["link-msg", "--ledger", str(ledger), "--id", tid, "--src-msg", m1, "--now", str(t0 + 10)])
                self.assertEqual(rl.returncode, 0, f"link-msg failed on {tid}: {rl.stderr}")

            items = self._list_by_id(ledger)
            for tid, st, ev, own, lu, m0, m1 in expected:
                rec = items[tid]
                self.assertEqual(rec["status"], st, tid)
                self.assertEqual(rec["evidence"], ev, tid)
                self.assertEqual(rec["owner"], own, tid)
                self.assertEqual(rec["lease_until"], lu, tid)
                self.assertEqual(rec["src_msg"], m0, tid)
                self.assertEqual(rec["src_msgs"], [m0, m1], tid)

            r_chk = _run_cli(["check", "--ledger", str(ledger), "--now", str(t0 + 20), "--json"])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            self._assert_fsm_verify(ledger, expected_ok=True)

    def test_inbox_u2028_u2029_overflow_and_non_str_int_ids(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-u2028-inbox-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            inbox = root / "inbox.jsonl"
            # Literal U+2028 / U+2029 inside JSON string values must NOT split JSONL lines!
            raw_inbox = (
                '{"id":"u1","ts":"2027-01-02T04:00:00Z","content":"before\\nline"}\n'
                '{"id":"u2","ts":"2027-01-02T04:05:00Z","content":"has\u2028line-sep and\u2029para-sep"}\n'
                '{"id":true,"ts":"2027-01-02T04:06:00Z","content":"bool id ignored"}\n'
                '{"id":["bad"],"ts":"2027-01-02T04:07:00Z","content":"list id ignored"}\n'
                '{"id":"u3","ts":' + ("9" * 400) + ',"content":"overflow ts handled safely"}\n'
                '{"id":"u4","ts":"2027-01-02T04:10:00Z","content":"end"}\n'
            )
            inbox.write_bytes(raw_inbox.encode("utf-8"))
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t-u", "--title", "U2028 test",
                    "--status", "open", "--src-msg", "u2", "--now", "1798863000",
                ]).returncode,
                0,
            )
            # check --inbox must find u2 (not broken by U+2028/U+2029) and reject boolean "True"
            r_chk = _run_cli([
                "check", "--ledger", str(ledger),
                "--inbox", str(inbox), "--now", "1798863000", "--json",
            ])
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)

            # link-msg --since u1 --until u4 must include u2 (with U+2028/U+2029) and skip bool/list/overflow-ts rows
            r_link = _run_cli([
                "link-msg", "--ledger", str(ledger),
                "--id", "t-u", "--inbox", str(inbox),
                "--since", "u1", "--until", "u4", "--json",
            ])
            self.assertEqual(r_link.returncode, 0, r_link.stderr)
            j_link = json.loads(r_link.stdout)
            self.assertEqual(j_link["src_msgs"], ["u2", "u1", "u4"])
            self.assertNotIn("True", j_link["src_msgs"])

            # Verify boolean id "True" is NOT in inbox_ids during check --inbox
            self.assertEqual(
                _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", "t-bool", "--title", "Bool check",
                    "--status", "backlog", "--src-msg", "True", "--now", "1798863000",
                ]).returncode,
                0,
            )
            r_bool = _run_cli([
                "check", "--ledger", str(ledger),
                "--inbox", str(inbox), "--now", "1798863000", "--json",
            ])
            self.assertEqual(r_bool.returncode, 1, r_bool.stdout)
            self.assertEqual(json.loads(r_bool.stdout)["missing_src_msg"], ["t-bool:True"])

    def test_redaction_parity_trailing_dot_ip_slack_xox_and_3seg_tokens(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-redact-parity-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            p10_dot = ".".join(["10", "0", "0", "1"]) + "."
            p192_dot = ".".join(["192", "168", "1", "1"]) + "."
            p10_double_dot = ".".join(["10", "0", "0", "1"]) + ".."
            pub_dot = ".".join(["8", "8", "8", "8"]) + "."
            fake_xoxb = "xoxb-" + "1234567890-abcdef123456"
            fake_xoxp = "xoxp-" + "abcdef1234567890_xyz"
            fake_3seg = ".".join(["A123456789012345", "abcd", "B123456789012345"])
            fake_3seg_dot = fake_3seg + "."
            safe_4seg = ".".join(["A123456789012345", "abcd", "B123456789012345", "extra"])

            # All secret / trailing-dot private-IP / 3-segment tokens MUST be rejected as src_msg (rc=2)
            for idx, bad_tok in enumerate((p10_dot, p192_dot, fake_xoxb, fake_xoxp, fake_3seg, fake_3seg_dot)):
                r_bad = _run_cli([
                    "add", "--ledger", str(ledger),
                    "--id", f"bad-par-{idx}", "--title", "Bad", "--status", "backlog",
                    "--src-msg", bad_tok,
                ])
                self.assertEqual(r_bad.returncode, 2, f"expected rc=2 for {bad_tok!r}, got {r_bad.returncode}")
            self.assertFalse(ledger.exists())

            # Non-secret tokens (trailing-dot public IP, double-dot malformed IP, 4-segment) stay accepted & unredacted
            r_ok = _run_cli([
                "add", "--ledger", str(ledger),
                "--id", "ok-par",
                "--title", f"seen {p10_dot} and {p192_dot} and {fake_xoxb} and {fake_3seg_dot} keep {pub_dot} {p10_double_dot} {safe_4seg}",
                "--status", "backlog",
                "--src-msg", f"{pub_dot},{safe_4seg}",
            ])
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            raw = ledger.read_text(encoding="utf-8")
            rec = json.loads(raw.splitlines()[0])
            red_part, keep_part = rec["title"].split(" keep ", 1)
            self.assertEqual(red_part, "seen [REDACTED_IP]. and [REDACTED_IP]. and [REDACTED] and [REDACTED].")
            for leak in (p10_dot[:-1], p192_dot[:-1], fake_xoxb, fake_3seg):
                self.assertNotIn(leak, red_part, f"leaked {leak}")
            self.assertIn(pub_dot, keep_part)
            self.assertIn(p10_double_dot, keep_part)
            self.assertIn(safe_4seg, keep_part)
            self._assert_fsm_verify(ledger, expected_ok=True)


if __name__ == "__main__":
    unittest.main()
