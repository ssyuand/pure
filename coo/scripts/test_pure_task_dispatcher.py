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
        self.assertIn("ExecStart=%h/.local/bin/pure-task-dispatcher", svc_txt)
        self.assertNotIn("%h/pure/", svc_txt)
        self.assertNotIn("OnCalendar=", svc_txt)
        self.assertNotIn("OnUnitActiveSec=", svc_txt)

        home_pat = re.compile(r"/home/[a-zA-Z0-9._-]+")
        self.assertIsNone(home_pat.search(path_txt), msg="hardcoded /home path in .path unit")
        self.assertIsNone(home_pat.search(svc_txt), msg="hardcoded /home path in .service unit")

    def test_malformed_state_schema_fails_closed(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-schema",
                    "title": "Schema guard",
                    "status": "backlog",
                    "repo": "schema",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        self.state.parent.mkdir(parents=True, exist_ok=True)
        bad_payloads = [
            "[]",
            "null",
            "{}",
            '{"version":1,"last_emitted":"bad"}',
            '{"version":1,"last_emitted":{"schema":{"task_id":""}}}',
        ]
        for raw in bad_payloads:
            with self.subTest(raw=raw):
                self.state.write_text(raw, encoding="utf-8")
                res = self._run()
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("state", res.stderr.lower())
                self.assertEqual(_read_jsonl(self.events), [])
                self.assertEqual(self.state.read_text(encoding="utf-8"), raw)

    def test_corrupt_ledger_fails_closed_without_emitting_or_mutating_state(self) -> None:
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        self.state.parent.mkdir(parents=True, exist_ok=True)
        initial_state = '{"version":1,"last_emitted":{"keep":{"task_id":"old"}}}'
        self.state.write_text(initial_state, encoding="utf-8")
        raw = "\n".join(
            [
                json.dumps(
                    {
                        "op": "add",
                        "id": "t-ok",
                        "title": "Valid oldest",
                        "status": "backlog",
                        "repo": "resilient",
                        "ts": "2026-12-29T08:00:00Z",
                    }
                ),
                '{"op":"add","id":"t-trunc',
                '["not-an-object"]',
                json.dumps(
                    {
                        "op": "add",
                        "id": "t-later",
                        "title": "Valid newer",
                        "status": "backlog",
                        "repo": "resilient",
                        "ts": "2026-12-29T09:00:00Z",
                    }
                ),
                "",
            ]
        )
        self.ledger.write_text(raw, encoding="utf-8")
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("corrupt", res.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])
        self.assertEqual(self.state.read_text(encoding="utf-8"), initial_state)

    def test_symlink_ledger_and_lock_files_fail_closed(self) -> None:
        real_ledger = self.root / "real-tasks.jsonl"
        _write_jsonl(
            real_ledger,
            [
                {
                    "op": "add",
                    "id": "t-lsym",
                    "title": "Ledger symlink",
                    "status": "backlog",
                    "repo": "lsym",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        self.ledger.parent.mkdir(parents=True, exist_ok=True)

        # 1. Valid symlink at --ledger (live and --dry-run)
        self.ledger.symlink_to(real_ledger)
        r_valid = self._run()
        self.assertNotEqual(r_valid.returncode, 0)
        self.assertIn("symlink", r_valid.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])
        r_valid_dry = self._run("--dry-run")
        self.assertNotEqual(r_valid_dry.returncode, 0)
        self.assertIn("symlink", r_valid_dry.stderr.lower())
        self.ledger.unlink()

        # 2. Dangling symlink at --ledger
        self.ledger.symlink_to(self.root / "does-not-exist.jsonl")
        r_dangling = self._run()
        self.assertNotEqual(r_dangling.returncode, 0)
        self.assertIn("symlink", r_dangling.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])
        self.ledger.unlink()

        # Restore real ledger for lock-file symlink checks.
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-lock",
                    "title": "Lock symlink",
                    "status": "backlog",
                    "repo": "locksym",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        self.events.parent.mkdir(parents=True, exist_ok=True)
        lock_target = self.root / "real-lock"
        lock_target.write_text("", encoding="utf-8")

        # 3. Symlinked chief-events.jsonl.lock
        ev_lock = self.events.with_name(self.events.name + ".lock")
        ev_lock.symlink_to(lock_target)
        r_ev_lock = self._run()
        self.assertNotEqual(r_ev_lock.returncode, 0)
        self.assertIn("symlink", r_ev_lock.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])
        ev_lock.unlink()

        # 4. Symlinked task-dispatcher-state.json.lock
        st_lock = self.state.with_name(self.state.name + ".lock")
        st_lock.unlink(missing_ok=True)
        st_lock.symlink_to(lock_target)
        r_st_lock = self._run()
        self.assertNotEqual(r_st_lock.returncode, 0)
        self.assertIn("symlink", r_st_lock.stderr.lower())
        self.assertEqual(_read_jsonl(self.events), [])
        st_lock.unlink()

    def test_control_chars_stripped_from_title(self) -> None:
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-ctrl",
                    "title": "Alert\x1b[31m\x00\x07\x08\x0b\x0c\x0e\x1f\x7f\x85\x9f Clean\ttitle",
                    "status": "backlog",
                    "repo": "ctrl",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        title = evs[0]["title"]
        self.assertIsNone(re.search(r"[\x00-\x1f\x7f-\x9f]", title), msg=f"control char leaked: {title!r}")
        self.assertEqual(title, "Alert[31m Clean title")

    def test_clears_last_emitted_when_repo_becomes_blocked_owner_or_vanishes(self) -> None:
        records = [
            {
                "op": "add",
                "id": "t-b",
                "title": "Initially backlog",
                "status": "backlog",
                "repo": "repo-b",
                "ts": "2026-12-29T08:00:00Z",
            },
            {
                "op": "add",
                "id": "t-v",
                "title": "Will vanish",
                "status": "backlog",
                "repo": "repo-v",
                "ts": "2026-12-29T08:00:00Z",
            },
        ]
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 2)

        # repo-b becomes blocked_owner-only; repo-v vanishes completely.
        next_records = [
            records[0],
            {"op": "set", "id": "t-b", "status": "blocked_owner", "ts": "2026-12-29T08:30:00Z"},
        ]
        _write_jsonl(self.ledger, next_records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 2)
        st = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertNotIn("repo-b", st["last_emitted"])
        self.assertNotIn("repo-v", st["last_emitted"])

        # Returning t-b to backlog re-arms and emits again.
        next_records.append({"op": "set", "id": "t-b", "status": "backlog", "ts": "2026-12-29T09:00:00Z"})
        _write_jsonl(self.ledger, next_records)
        self.assertEqual(self._run().returncode, 0)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 3)
        self.assertEqual(evs[2]["repo"], "repo-b")
        self.assertEqual(evs[2]["task_id"], "t-b")

    def _load_mod(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("pure_task_dispatcher_under_test", DISPATCHER)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_priority_ordering_and_enriched_task_ready_fields(self) -> None:
        fake_sk = "sk-" + ("P" * 24)
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-old-p2",
                    "title": "Older p2 task",
                    "status": "backlog",
                    "repo": "prio",
                    "priority": "p2",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-new-p0",
                    "title": "Urgent p0 task",
                    "status": "backlog",
                    "repo": "prio",
                    "priority": "p0",
                    "attempts": 2,
                    "why": f"prod outage key={fake_sk}",
                    "ts": "2026-12-29T10:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-no-why",
                    "title": "No why task",
                    "status": "backlog",
                    "repo": "nowhy",
                    "priority": "p1",
                    "ts": "2026-12-29T09:00:00Z",
                },
            ],
        )
        res = self._run("--now", "2026-12-29T12:00:00Z", "--json")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = {e["repo"]: e for e in _read_jsonl(self.events)}
        self.assertEqual(set(evs), {"prio", "nowhy"})

        p_ev = evs["prio"]
        self.assertEqual(p_ev["task_id"], "t-new-p0")
        self.assertEqual(p_ev["priority"], "p0")
        self.assertEqual(p_ev["attempts"], 2)
        self.assertEqual(p_ev["ready_count"], 2)
        self.assertEqual(p_ev["backlog_count"], 2)
        self.assertIn("why", p_ev)
        self.assertNotIn(fake_sk, p_ev["why"])
        self.assertIn("[REDACTED]", p_ev["why"])

        n_ev = evs["nowhy"]
        self.assertEqual(n_ev["priority"], "p1")
        self.assertEqual(n_ev["attempts"], 0)
        self.assertEqual(n_ev["ready_count"], 1)
        self.assertNotIn("why", n_ev)

    def test_deps_and_cycle_block_until_resolved(self) -> None:
        records = [
            {
                "op": "add",
                "id": "dep-root",
                "title": "Root blocker",
                "status": "open",
                "repo": "root",
                "ts": "2026-12-29T08:00:00Z",
            },
            {
                "op": "add",
                "id": "t-dep",
                "title": "Depends on root",
                "status": "backlog",
                "repo": "app",
                "depends_on": ["dep-root"],
                "ts": "2026-12-29T08:05:00Z",
            },
            {
                "op": "add",
                "id": "t-cyc-a",
                "title": "Cycle A",
                "status": "backlog",
                "repo": "cyc",
                "depends_on": ["t-cyc-b"],
                "ts": "2026-12-29T08:00:00Z",
            },
            {
                "op": "add",
                "id": "t-cyc-b",
                "title": "Cycle B",
                "status": "backlog",
                "repo": "cyc",
                "depends_on": ["t-cyc-a"],
                "ts": "2026-12-29T08:01:00Z",
            },
        ]
        _write_jsonl(self.ledger, records)
        r1 = self._run("--now", "2026-12-29T10:00:00Z")
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        self.assertEqual(_read_jsonl(self.events), [])

        records.append(
            {
                "op": "set",
                "id": "dep-root",
                "status": "done",
                "evidence": "merged",
                "ts": "2026-12-29T10:05:00Z",
            }
        )
        _write_jsonl(self.ledger, records)
        r2 = self._run("--now", "2026-12-29T10:10:00Z")
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["task_id"], "t-dep")
        self.assertEqual(evs[0]["ready_count"], 1)

    def test_retry_wait_holds_until_retry_after_and_reports_wakeup(self) -> None:
        retry_at = 1798538460  # 2026-12-29T10:01:00Z
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-wait",
                    "title": "Backoff task",
                    "status": "backlog",
                    "repo": "retry",
                    "attempts": 1,
                    "retry_after": retry_at,
                    "ts": "2026-12-29T09:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-ready",
                    "title": "Ready sibling",
                    "status": "backlog",
                    "repo": "retry",
                    "ts": "2026-12-29T09:30:00Z",
                },
            ],
        )
        r1 = self._run("--now", str(retry_at - 60), "--json")
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        data1 = json.loads(r1.stdout)
        self.assertEqual(data1["wakeup_at"], retry_at)
        evs1 = _read_jsonl(self.events)
        self.assertEqual(len(evs1), 1)
        self.assertEqual(evs1[0]["task_id"], "t-ready")
        self.assertEqual(evs1[0]["ready_count"], 1)
        self.assertEqual(evs1[0]["backlog_count"], 2)

        # Now drop ready sibling so only retry_wait task remains before retry_at.
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-wait",
                    "title": "Backoff task",
                    "status": "backlog",
                    "repo": "retry",
                    "attempts": 1,
                    "retry_after": retry_at,
                    "ts": "2026-12-29T09:00:00Z",
                }
            ],
        )
        r2 = self._run("--now", str(retry_at - 10), "--json")
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        self.assertEqual(json.loads(r2.stdout)["emitted_count"], 0)
        self.assertEqual(json.loads(r2.stdout)["wakeup_at"], retry_at)

        # At retry_at, emits TASK_READY and clears wakeup_at.
        r3 = self._run("--now", str(retry_at), "--json")
        self.assertEqual(r3.returncode, 0, msg=r3.stderr)
        data3 = json.loads(r3.stdout)
        self.assertEqual(data3["emitted_count"], 1)
        self.assertIsNone(data3["wakeup_at"])
        self.assertEqual(_read_jsonl(self.events)[-1]["task_id"], "t-wait")

    def test_review_task_holds_wip1_and_clears_dedup(self) -> None:
        records = [
            {
                "op": "add",
                "id": "t-1",
                "title": "Task one",
                "status": "backlog",
                "repo": "rev",
                "ts": "2026-12-29T08:00:00Z",
            },
            {
                "op": "add",
                "id": "t-2",
                "title": "Task two",
                "status": "backlog",
                "repo": "rev",
                "ts": "2026-12-29T09:00:00Z",
            },
        ]
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual([e["task_id"] for e in _read_jsonl(self.events)], ["t-1"])

        records.append({"op": "set", "id": "t-1", "status": "open", "ts": "2026-12-29T09:30:00Z"})
        records.append({"op": "set", "id": "t-1", "status": "review", "ts": "2026-12-29T09:45:00Z"})
        _write_jsonl(self.ledger, records)
        res = self._run()
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual([e["task_id"] for e in _read_jsonl(self.events)], ["t-1"])
        st = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertNotIn("rev", st["last_emitted"])

        records.append(
            {
                "op": "set",
                "id": "t-1",
                "status": "done",
                "evidence": "approved",
                "ts": "2026-12-29T10:00:00Z",
            }
        )
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual([e["task_id"] for e in _read_jsonl(self.events)], ["t-1", "t-2"])

    def test_lease_expired_emits_deduped_event_without_mutating_ledger(self) -> None:
        lease_1 = 1798538400
        lease_2 = lease_1 + 600
        fake_tok = "sk-" + ("L" * 24)
        records = [
            {
                "op": "add",
                "id": "t-leased",
                "title": f"Working {fake_tok}",
                "status": "open",
                "repo": "lease-repo",
                "owner": "worker-1",
                "attempts": 1,
                "lease_until": lease_1,
                "ts": "2026-12-29T09:00:00Z",
            }
        ]
        _write_jsonl(self.ledger, records)
        before_raw = self.ledger.read_text(encoding="utf-8")

        # Before lease expires: 0 events, wakeup_at == lease_1.
        r_pre = self._run("--now", str(lease_1 - 30), "--json")
        self.assertEqual(r_pre.returncode, 0, msg=r_pre.stderr)
        pre_data = json.loads(r_pre.stdout)
        self.assertEqual(pre_data["emitted_count"], 0)
        self.assertEqual(pre_data["wakeup_at"], lease_1)
        self.assertEqual(_read_jsonl(self.events), [])

        # At expiry: emits TASK_LEASE_EXPIRED once and leaves ledger untouched.
        r_exp = self._run("--now", str(lease_1), "--json")
        self.assertEqual(r_exp.returncode, 0, msg=r_exp.stderr)
        self.assertEqual(self.ledger.read_text(encoding="utf-8"), before_raw)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        ev = evs[0]
        self.assertEqual(ev["event"], "TASK_LEASE_EXPIRED")
        self.assertEqual(ev["task_id"], "t-leased")
        self.assertEqual(ev["repo"], "lease-repo")
        self.assertEqual(ev["lease_until"], lease_1)
        self.assertEqual(ev["attempts"], 1)
        self.assertEqual(ev["owner"], "worker-1")
        self.assertNotIn(fake_tok, ev["title"])
        self.assertIn("[REDACTED]", ev["title"])

        # Repeated run with same (task_id, lease_until) is deduped.
        r_dup = self._run("--now", str(lease_1 + 5), "--json")
        self.assertEqual(r_dup.returncode, 0, msg=r_dup.stderr)
        self.assertEqual(len(_read_jsonl(self.events)), 1)

        # Renewed lease with new lease_until re-arms and emits when expired again.
        records.append(
            {
                "op": "set",
                "id": "t-leased",
                "lease_until": lease_2,
                "ts": "2026-12-29T10:01:00Z",
            }
        )
        _write_jsonl(self.ledger, records)
        self.assertEqual(self._run("--now", str(lease_2 - 10)).returncode, 0)
        self.assertEqual(len(_read_jsonl(self.events)), 1)
        self.assertEqual(self._run("--now", str(lease_2)).returncode, 0)
        evs_after = _read_jsonl(self.events)
        self.assertEqual(len(evs_after), 2)
        self.assertEqual(evs_after[1]["lease_until"], lease_2)

    def test_fifo_and_truncated_tail_fail_closed(self) -> None:
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        # Missing trailing newline fails closed.
        self.ledger.write_text(
            json.dumps(
                {
                    "op": "add",
                    "id": "t-notail",
                    "title": "No newline",
                    "status": "backlog",
                    "repo": "tail",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        r_tail = self._run()
        self.assertNotEqual(r_tail.returncode, 0)
        self.assertEqual(_read_jsonl(self.events), [])
        self.assertFalse(self.state.exists())
        self.ledger.unlink()

        # FIFO fails closed without blocking.
        os.mkfifo(self.ledger)
        r_fifo = self._run()
        self.assertNotEqual(r_fifo.returncode, 0)
        self.assertEqual(_read_jsonl(self.events), [])
        self.assertFalse(self.state.exists())

    def test_symlink_invocation_imports_pure_tasks_cleanly(self) -> None:
        link = self.root / "bin" / "pure-task-dispatcher"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(DISPATCHER)
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-link",
                    "title": "Via symlink",
                    "status": "backlog",
                    "repo": "symbin",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res = subprocess.run(
            [
                sys.executable,
                str(link),
                "--ledger",
                str(self.ledger),
                "--events",
                str(self.events),
                "--state",
                str(self.state),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = _read_jsonl(self.events)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["task_id"], "t-link")

    def test_bounded_stat_rescan_converges_and_caps_at_three_passes(self) -> None:
        mod = self._load_mod()
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-scan",
                    "title": "Rescan test",
                    "status": "backlog",
                    "repo": "scan",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        # Converges on pass 2 when stat changes once between before/after.
        seq_once = iter([(1, 10, 1), (2, 20, 1), (2, 20, 1), (2, 20, 1)])
        res_conv = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=1798538400,
            stat_fn=lambda _p: next(seq_once),
        )
        self.assertEqual(res_conv["passes"], 2)
        self.assertFalse(res_conv["rescan_truncated"])

        # Continuously changing stat caps strictly at 3 passes.
        counter = {"n": 0}

        def always_changes(_p):
            counter["n"] += 1
            return (counter["n"], counter["n"] * 10, 1)

        res_cap = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=1798538400,
            stat_fn=always_changes,
        )
        self.assertEqual(res_cap["passes"], 3)
        self.assertTrue(res_cap["rescan_truncated"])

    def test_wakeup_timer_clamped_and_skipped_when_idle(self) -> None:
        mod = self._load_mod()
        now_ep = 1798538400
        calls: list[list[str]] = []

        # Idle ledger (no future retry_after / lease_until): zero wakeup armed.
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-idle",
                    "title": "No timer",
                    "status": "backlog",
                    "repo": "wake",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res_idle = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_runner=lambda cmd: (calls.append(cmd), True)[1],
        )
        self.assertFalse(res_idle["wakeup_armed"])
        self.assertEqual(calls, [])

        # Future retry_after (45s) and lease_until (300s): arms min = 45s.
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-retry",
                    "title": "Retry soon",
                    "status": "backlog",
                    "repo": "w1",
                    "retry_after": now_ep + 45,
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-lease",
                    "title": "Lease later",
                    "status": "open",
                    "repo": "w2",
                    "lease_until": now_ep + 300,
                    "ts": "2026-12-29T08:00:00Z",
                },
            ],
        )
        res_arm = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_runner=lambda cmd: (calls.append(cmd), True)[1],
        )
        self.assertTrue(res_arm["wakeup_armed"])
        self.assertEqual(res_arm["wakeup_delay_s"], 45)
        self.assertEqual(len(calls), 1)
        self.assertIn("systemd-run", calls[0])
        self.assertIn("--user", calls[0])
        self.assertIn("--expand-environment=no", calls[0])
        self.assertTrue(
            any(tok.startswith("--unit=pure-task-wakeup-") for tok in calls[0]),
            msg=f"expected non-colliding custom unit prefix in {calls[0]}",
        )
        self.assertIn("--on-active=45s", calls[0])

        # Far-future retry_after clamps to 86400s.
        calls.clear()
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-far",
                    "title": "Far retry",
                    "status": "backlog",
                    "repo": "w3",
                    "retry_after": now_ep + 500_000,
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        res_far = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_runner=lambda cmd: (calls.append(cmd), True)[1],
        )
        self.assertEqual(res_far["wakeup_delay_s"], 86400)
        self.assertIn("--on-active=86400s", calls[0])

    def test_default_wakeup_cmd_is_timer_only_without_service_collision(self) -> None:
        mod = self._load_mod()
        cmd = mod._build_wakeup_cmd(30, mod.DEFAULT_LEDGER, mod.DEFAULT_EVENTS, mod.DEFAULT_STATE)
        self.assertEqual(
            cmd,
            [
                "systemd-run",
                "--user",
                "--collect",
                "--unit=pure-task-dispatcher",
                "--on-active=30s",
                "--timer-property=AccuracySec=1s",
            ],
        )
        self.assertNotIn("systemctl", cmd)

    def test_custom_wakeup_cmd_uses_abspath_no_expand_and_unique_unit(self) -> None:
        mod = self._load_mod()
        rel_dir = self.root / "rel$HOME"
        rel_dir.mkdir(parents=True, exist_ok=True)
        prev_cwd = os.getcwd()
        try:
            os.chdir(str(rel_dir))
            c1 = mod._build_wakeup_cmd(
                15,
                Path("tasks.jsonl"),
                Path("chief-events.jsonl"),
                Path("state.json"),
            )
            c2 = mod._build_wakeup_cmd(
                15,
                Path("tasks.jsonl"),
                Path("chief-events.jsonl"),
                Path("state.json"),
            )
        finally:
            os.chdir(prev_cwd)
        self.assertIn("--expand-environment=no", c1)
        u1 = next(tok for tok in c1 if tok.startswith("--unit="))
        u2 = next(tok for tok in c2 if tok.startswith("--unit="))
        self.assertTrue(u1.startswith("--unit=pure-task-wakeup-"), msg=u1)
        self.assertNotEqual(u1, u2)
        self.assertIn(os.path.realpath(rel_dir / "tasks.jsonl"), c1)
        self.assertIn(os.path.realpath(rel_dir / "chief-events.jsonl"), c1)
        self.assertIn(os.path.realpath(rel_dir / "state.json"), c1)
        self.assertTrue(os.path.isabs(c1[c1.index("--ledger") + 1]))
        self.assertTrue(os.path.isabs(c1[c1.index("--events") + 1]))
        self.assertTrue(os.path.isabs(c1[c1.index("--state") + 1]))

    def test_wakeup_runner_failure_and_timeout_return_unarmed_without_crash(self) -> None:
        from unittest import mock

        mod = self._load_mod()
        now_ep = 1798538400
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-fail-wake",
                    "title": "Wake failure",
                    "status": "backlog",
                    "repo": "wf",
                    "retry_after": now_ep + 60,
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        # Injected runner returning False -> wakeup_armed False.
        res_false = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_runner=lambda _cmd: False,
        )
        self.assertFalse(res_false["wakeup_armed"])

        # Default runner with non-zero rc -> False, no crash.
        fake_fail = subprocess.CompletedProcess(args=["systemd-run"], returncode=1, stdout="", stderr="unit exists")
        with mock.patch.object(mod.subprocess, "run", return_value=fake_fail):
            self.assertFalse(mod._default_wakeup_runner(["systemd-run", "--user"]))

        # Default runner raising TimeoutExpired -> False, no crash.
        with mock.patch.object(
            mod.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd="systemd-run", timeout=10.0),
        ):
            self.assertFalse(mod._default_wakeup_runner(["systemd-run", "--user"]))

    def test_idle_dispatch_disarms_stale_wakeup_timer_except_dry_run(self) -> None:
        mod = self._load_mod()
        now_ep = 1798538400
        disarmed: list[str] = []
        armed: list[list[str]] = []

        # 1. First arm a custom wakeup timer so state records the active unit name.
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-w",
                    "title": "Retry soon",
                    "status": "backlog",
                    "repo": "idle-test",
                    "retry_after": now_ep + 60,
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        r_arm = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_runner=lambda cmd: (armed.append(cmd), True)[1],
            wakeup_disarmer=lambda unit: (disarmed.append(unit), True)[1],
        )
        self.assertTrue(r_arm["wakeup_armed"])
        st_armed = json.loads(self.state.read_text(encoding="utf-8"))
        saved_unit = st_armed["wakeup_unit"]
        self.assertTrue(saved_unit.startswith("pure-task-wakeup-"))

        # 2. Switch ledger to idle (no future retry_after / lease_until).
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-idle-now",
                    "title": "No future timer",
                    "status": "backlog",
                    "repo": "idle-test",
                    "ts": "2026-12-29T08:00:00Z",
                }
            ],
        )
        # dry-run must NOT disarm.
        disarmed.clear()
        mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            dry_run=True,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_disarmer=lambda unit: (disarmed.append(unit), True)[1],
        )
        self.assertEqual(disarmed, [])

        # Live idle run MUST disarm the previously armed timer and clear wakeup_unit.
        r_idle = mod.dispatch(
            self.ledger,
            self.events,
            self.state,
            now_epoch=now_ep,
            arm_wakeup=True,
            wakeup_disarmer=lambda unit: (disarmed.append(unit), True)[1],
        )
        self.assertFalse(r_idle["wakeup_armed"])
        self.assertTrue(r_idle["wakeup_disarmed"])
        self.assertEqual(disarmed, [f"{saved_unit}.timer"])
        st_after = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertNotIn("wakeup_unit", st_after)

    def test_repo_with_secret_or_private_ip_is_redacted_in_emitted_events(self) -> None:
        fake_sk = "sk-" + ("R" * 24)
        priv_ip = ".".join(("10", "20", "30", "40"))
        _write_jsonl(
            self.ledger,
            [
                {
                    "op": "add",
                    "id": "t-rsec",
                    "title": "Repo secret check",
                    "status": "backlog",
                    "repo": f"svc-{fake_sk}",
                    "ts": "2026-12-29T08:00:00Z",
                },
                {
                    "op": "add",
                    "id": "t-rip",
                    "title": "Repo IP lease",
                    "status": "open",
                    "repo": f"host-{priv_ip}",
                    "lease_until": 1798538400,
                    "ts": "2026-12-29T08:00:00Z",
                },
            ],
        )
        res = self._run("--now", "1798538400", "--json")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        evs = {e["task_id"]: e for e in _read_jsonl(self.events)}
        self.assertEqual(set(evs), {"t-rsec", "t-rip"})

        ev_ready = evs["t-rsec"]
        self.assertNotIn(fake_sk, ev_ready["repo"])
        self.assertNotIn(fake_sk, ev_ready["event_id"])
        self.assertIn("[REDACTED]", ev_ready["repo"])

        ev_lease = evs["t-rip"]
        self.assertNotIn(priv_ip, ev_lease["repo"])
        self.assertNotIn(priv_ip, ev_lease["event_id"])
        self.assertIn("[REDACTED_IP]", ev_lease["repo"])

        st_raw = self.state.read_text(encoding="utf-8")
        self.assertNotIn(fake_sk, st_raw)
        self.assertNotIn(priv_ip, st_raw)

    def test_systemd_service_has_start_limit_action_none_and_wakeup(self) -> None:
        svc_txt = SERVICE_UNIT.read_text(encoding="utf-8")
        self.assertIn("StartLimitAction=none", svc_txt)
        self.assertIn("ExecStart=%h/.local/bin/pure-task-dispatcher --arm-wakeup", svc_txt)


if __name__ == "__main__":
    unittest.main()
