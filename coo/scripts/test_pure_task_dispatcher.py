#!/usr/bin/env python3
"""Regression & contract tests for pure-task-dispatcher.py and systemd .path unit.

Zero external dependencies (Python 3 stdlib only). Runs strictly inside
temporary directories and never touches live tasks.jsonl, chief-events.jsonl,
or ~/.config/systemd/user/.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DISPATCHER = REPO_ROOT / "coo" / "scripts" / "pure-task-dispatcher.py"
PATH_UNIT = REPO_ROOT / "coo" / "debian" / "pure-task-dispatcher.path"
SERVICE_UNIT = REPO_ROOT / "coo" / "debian" / "pure-task-dispatcher.service"
PURE_WATCH_BIN = REPO_ROOT / "coo" / "rust" / "target" / "release" / "pure-watch"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in records)
    path.write_text(text, encoding="utf-8")


def _read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s:
            out.append(json.loads(s))
    return out


class PureTaskDispatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="pure-task-dispatcher-test-")
        self.root = Path(self._td.name)
        self.ledger = self.root / "share" / "tasks.jsonl"
        self.events = self.root / "state" / "chief-events.jsonl"
        self.state = self.root / "state" / "task-dispatcher-state.json"

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(DISPATCHER),
                "--ledger",
                str(self.ledger),
                "--events",
                str(self.events),
                "--state",
                str(self.state),
                *extra,
            ],
            capture_output=True,
            text=True,
            timeout=15.0,
        )

    def test_emits_single_oldest_backlog_event_with_0600_and_envelope(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-newer",
                    "title": "Newer task",
                    "status": "backlog",
                    "repo": "Pure",
                    "ts": "2026-12-29T12:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-b",
                    "title": "Tie breaker B",
                    "status": "backlog",
                    "repo": "pure",
                    "ts": "2026-12-29T10:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-a",
                    "title": "Tie breaker A",
                    "status": "backlog",
                    "repo": "PURE",
                    "ts": "2026-12-29T10:00:00Z",
                },
            ],
        )

        res = self._run("--json")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["emitted_count"], 1)

        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        ev = evs[0]
        self.assertEqual(ev["event"], "TASK_READY")
        self.assertEqual(ev["repo"], "pure")
        self.assertEqual(ev["task_id"], "t-a")
        self.assertEqual(ev["title"], "Tie breaker A")
        self.assertEqual(ev["backlog_count"], 3)
        self.assertIsInstance(ev["event_id"], str)
        self.assertTrue(ev["event_id"].startswith("task-ready:pure:t-a:3"))
        self.assertIsInstance(ev["epoch"], int)
        self.assertIsInstance(ev["ts"], str)
        self.assertTrue(ev["ts"].endswith("Z") or "+08:00" in ev["ts"])

        ev_mode = stat.S_IMODE(self.events.stat().st_mode)
        st_mode = stat.S_IMODE(self.state.stat().st_mode)
        self.assertEqual(ev_mode, 0o600)
        self.assertEqual(st_mode, 0o600)
        self.assertTrue((self.events.parent / "chief-events.jsonl.lock").exists())
        self.assertTrue((self.state.parent / "task-dispatcher-state.json.lock").exists())

    def test_dedup_prevents_reemitting_unchanged_ledger(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-1",
                    "title": "First backlog",
                    "status": "backlog",
                    "repo": "alpha",
                    "ts": "2026-12-29T09:00:00Z",
                }
            ],
        )

        r1 = self._run()
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        r2 = self._run()
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)

    def test_rearms_after_open_and_close_for_next_task(self) -> None:
        records = [
            {
                "op": "add",
                "id": "t-1",
                "title": "Task one",
                "status": "backlog",
                "repo": "beta",
                "ts": "2026-12-29T08:00:00Z",
            },
            {
                "op": "add",
                "id": "t-2",
                "title": "Task two",
                "status": "backlog",
                "repo": "beta",
                "ts": "2026-12-29T09:00:00Z",
            },
        ]
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual([e["task_id"] for e in _read_jsonl(self.events)], ["t-1"])

        # Task becomes open: state clears for repo, 0 new events.
        records.append({"op": "set", "id": "t-1", "status": "open", "ts": "2026-12-29T10:00:00Z"})
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual([e["task_id"] for e in _read_jsonl(self.events)], ["t-1"])
        st = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertNotIn("beta", st["last_emitted"])

        # Task becomes done: next oldest backlog task emits.
        records.append(
            {
                "op": "set",
                "id": "t-1",
                "status": "done",
                "evidence": "abc123",
                "ts": "2026-12-29T11:00:00Z",
            }
        )
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        evs = _read_jsonl(self.events)
        self.assertEqual([e["task_id"] for e in evs], ["t-1", "t-2"])
        self.assertEqual(evs[1]["backlog_count"], 1)

    def test_rearms_when_same_task_reopened_to_backlog(self) -> None:
        records = [
            {
                "op": "add",
                "id": "t-same",
                "title": "Reopenable",
                "status": "backlog",
                "repo": "gamma",
                "ts": "2026-12-29T08:00:00Z",
            }
        ]
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 1)

        records.append({"op": "set", "id": "t-same", "status": "open", "ts": "2026-12-29T08:05:00Z"})
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 1)

        records.append({"op": "set", "id": "t-same", "status": "backlog", "ts": "2026-12-29T08:10:00Z"})
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 2)

    def test_skips_repo_with_open_task_respecting_wip1(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-open",
                    "title": "Active",
                    "status": "open",
                    "repo": "svc",
                    "ts": "2026-12-29T07:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-b1",
                    "title": "Queued 1",
                    "status": "backlog",
                    "repo": "svc",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-b2",
                    "title": "Queued 2",
                    "status": "backlog",
                    "repo": "svc",
                    "ts": "2026-12-29T09:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-b3",
                    "title": "Queued 3",
                    "status": "backlog",
                    "repo": "svc",
                    "ts": "2026-12-29T10:00:00Z",
                },
            ],
        )
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(_read_jsonl(self.events), [])

    def test_skips_blocked_owner_done_and_dropped_only(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-blk1",
                    "title": "Waiting on owner 1",
                    "status": "blocked_owner",
                    "repo": "owner-wait",
                    "ts": "2026-12-29T07:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-blk2",
                    "title": "Waiting on owner 2",
                    "status": "blocked_owner",
                    "repo": "owner-wait",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-done",
                    "title": "Done",
                    "status": "open",
                    "repo": "finished",
                    "ts": "2026-12-29T07:00:00Z",
                },
                {
                    "op": "set",
                    "id": "t-done",
                    "status": "done",
                    "evidence": "sha1",
                    "ts": "2026-12-29T07:30:00Z",
                },
                {
                    "op": "add",
                    "id": "t-drop",
                    "title": "Dropped",
                    "status": "backlog",
                    "repo": "finished",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "set",
                    "id": "t-drop",
                    "status": "dropped",
                    "evidence": "superseded",
                    "ts": "2026-12-29T08:30:00Z",
                },
            ],
        )
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(_read_jsonl(self.events), [])

    def test_multi_repo_emits_only_for_idle_repo_and_default_repo(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "a-open",
                    "title": "Busy A",
                    "status": "open",
                    "repo": "repo-a",
                    "ts": "2026-12-29T07:00:00Z",
                },
                {
                    "op": "add",
                    "id": "a-back",
                    "title": "Queued A",
                    "status": "backlog",
                    "repo": "repo-a",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "b-back",
                    "title": "Ready B",
                    "status": "backlog",
                    "repo": "repo-b",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "d-back",
                    "title": "Ready default",
                    "status": "backlog",
                    "repo": "",
                    "ts": "2026-12-29T08:00:00Z",
                },
            ],
        )
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = _read_jsonl(self.events)
        by_repo = {e["repo"]: e["task_id"] for e in evs}
        self.assertEqual(by_repo, {"_default": "d-back", "repo-b": "b-back"})

    def test_redacts_secrets_and_truncates_title(self) -> None:
        fake_secret = "sk-" + ("A" * 24)
        long_tail = "x" * 220
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-sec",
                    "title": f"Fix token {fake_secret} now\n{long_tail}",
                    "status": "backlog",
                    "repo": "sec",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        title = evs[0]["title"]
        self.assertNotIn(fake_secret, title)
        self.assertIn("[REDACTED]", title)
        self.assertNotIn("\n", title)
        self.assertLessEqual(len(title), 160)

    def test_dry_run_does_not_create_events_or_state(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-dry",
                    "title": "Preview only",
                    "status": "backlog",
                    "repo": "dry",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res = self._run("--dry-run", "--json")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["emitted_count"], 1)
        self.assertEqual(data["candidates"][0]["task_id"], "t-dry")
        self.assertFalse(self.events.exists())
        self.assertFalse(self.state.exists())

    def test_missing_ledger_exits_zero_without_side_effects(self) -> None:
        res = self._run("--json")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["emitted_count"], 0)
        self.assertFalse(self.events.exists())
        self.assertFalse(self.state.exists())

    def test_corrupted_state_fails_closed_without_emitting(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-1",
                    "title": "Should not storm",
                    "status": "backlog",
                    "repo": "safe",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        self.state.parent.mkdir(parents=True, exist_ok=True)
        self.state.write_text("{corrupt-json", encoding="utf-8")

        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("state", res.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])
        self.assertEqual(self.state.read_text(encoding="utf-8"), "{corrupt-json")

    def test_symlink_events_and_state_fail_closed(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-sym",
                    "title": "Symlink guard",
                    "status": "backlog",
                    "repo": "sym",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        self.events.parent.mkdir(parents=True, exist_ok=True)
        target_ev = self.root / "real-events.jsonl"
        target_ev.write_text("", encoding="utf-8")
        self.events.symlink_to(target_ev)
        r_ev = self._run()
        self.assertNotEqual(r_ev.returncode, 0)
        self.assertIn("symlink", r_ev.stderr.lower())
        self.assertEqual(target_ev.read_text(encoding="utf-8"), "")

        self.events.unlink()
        target_st = self.root / "real-state.json"
        target_st.write_text('{"version":1,"last_emitted":{}}', encoding="utf-8")
        self.state.symlink_to(target_st)
        r_st = self._run()
        self.assertNotEqual(r_st.returncode, 0)
        self.assertIn("symlink", r_st.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])

    def test_mutation_open_to_done_flips_emission_count_zero_to_one(self) -> None:
        base_records = [
            {
                "op": "add",
                "id": "t-open",
                "title": "Current work",
                "status": "open",
                "repo": "mut",
                "ts": "2026-12-29T08:00:00Z",
            },
            {
                "op": "add",
                "id": "t-next",
                "title": "Next work",
                "status": "backlog",
                "repo": "mut",
                "ts": "2026-12-29T08:30:00Z",
            },
        ]
        _write_jsonl(self.ledger, base_records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 0)

        mutated = list(base_records) + [
            {
                "op": "set",
                "id": "t-open",
                "status": "done",
                "evidence": "mut-proof",
                "ts": "2026-12-29T09:00:00Z",
            }
        ]
        _write_jsonl(self.ledger, mutated)
        self.assertEqual(self._run().returncode, 0)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["task_id"], "t-next")

    def test_pure_watch_compatibility(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-watch",
                    "title": "Wake pure-watch",
                    "status": "backlog",
                    "repo": "watch",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        ev = evs[0]
        for key in ("event", "event_id", "epoch", "ts", "repo", "task_id", "title", "backlog_count"):
            self.assertIn(key, ev)

        if PURE_WATCH_BIN.is_file() and os.access(PURE_WATCH_BIN, os.X_OK):
            watch_dir = self.root / "watch"
            watch_dir.mkdir(parents=True, exist_ok=True)
            empty_discord = watch_dir / "discord.jsonl"
            empty_report = watch_dir / "report.jsonl"
            mail_dir = watch_dir / "mail"
            mail_dir.mkdir(parents=True, exist_ok=True)
            w = subprocess.run(
                [
                    str(PURE_WATCH_BIN),
                    "wait-event",
                    "--timeout",
                    "2",
                    "--discord-inbox",
                    str(empty_discord),
                    "--inbox",
                    str(empty_report),
                    "--events-file",
                    str(self.events),
                    "--events-cursor",
                    str(watch_dir / "events.cursor"),
                    "--mail-dir",
                    str(mail_dir),
                    "--no-mail",
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            self.assertEqual(w.returncode, 0, msg=w.stderr)
            seen = json.loads(w.stdout)
            self.assertEqual(seen["event"], "TASK_READY")
            self.assertEqual(seen["event_id"], ev["event_id"])
            self.assertEqual(seen["task_id"], "t-watch")

    def test_systemd_units_are_event_driven_and_public_safe(self) -> None:
        self.assertTrue(PATH_UNIT.is_file(), msg="missing pure-task-dispatcher.path")
        self.assertTrue(SERVICE_UNIT.is_file(), msg="missing pure-task-dispatcher.service")

        path_txt = PATH_UNIT.read_text(encoding="utf-8")
        svc_txt = SERVICE_UNIT.read_text(encoding="utf-8")

        self.assertIn("PathChanged=%h/.local/share/chief/tasks.jsonl", path_txt)
        self.assertIn("Unit=pure-task-dispatcher.service", path_txt)
        self.assertIn("WantedBy=default.target", path_txt)
        self.assertNotIn("OnCalendar=", path_txt)
        self.assertNotIn("OnUnitActiveSec=", path_txt)

        self.assertIn("Type=oneshot", svc_txt)
        self.assertIn("StartLimitIntervalSec=", svc_txt)
        self.assertIn("StartLimitBurst=", svc_txt)
        self.assertIn("TimeoutStartSec=", svc_txt)
        self.assertNotIn("OnCalendar=", svc_txt)
        self.assertNotIn("OnUnitActiveSec=", svc_txt)

        home_pat = re.compile(r"/home/[a-zA-Z0-9._-]+")
        self.assertIsNone(home_pat.search(path_txt), msg="hardcoded /home path in .path unit")
        self.assertIsNone(home_pat.search(svc_txt), msg="hardcoded /home path in .service unit")


if __name__ == "__main__":
    unittest.main()
