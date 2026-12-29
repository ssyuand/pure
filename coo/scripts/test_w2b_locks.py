#!/usr/bin/env python3
"""Wave-2 Batch B regressions for pure-tasks.py and coo/debian/pure_lib.py."""

from __future__ import annotations

import errno
import importlib.util
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[2]
PURE_TASKS_PATH = REPO / "coo/scripts/pure-tasks.py"
PURE_LIB_PATH = REPO / "coo/debian/pure_lib.py"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pure_tasks = _load("pure_tasks_w2b", PURE_TASKS_PATH)
pure_lib = _load("pure_lib_w2b", PURE_LIB_PATH)


class TestPureTasksW2B(unittest.TestCase):
    def test_replay_ledger_rejects_symlink_with_eloop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-w2b-") as td:
            root = pathlib.Path(td)
            real = root / "real.jsonl"
            real.write_text(
                json.dumps({"op": "add", "id": "t1", "title": "hi", "status": "open"}) + "\n",
                encoding="utf-8",
            )
            link = root / "tasks.jsonl"
            link.symlink_to(real)
            with self.assertRaises(OSError) as ctx:
                pure_tasks.replay_ledger(link)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)

    def test_append_event_unlocked_handles_short_writes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tasks-short-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            event = {"op": "add", "id": "short-1", "title": "payload-text-check", "status": "open"}
            real_write = os.write
            calls = []

            def partial_write(fd: int, buf) -> int:
                view = bytes(buf)
                chunk = view[:5]
                calls.append(len(chunk))
                return real_write(fd, chunk)

            with mock.patch("os.write", side_effect=partial_write):
                pure_tasks._append_event_unlocked(ledger, event)

            self.assertGreater(len(calls), 1)
            loaded = json.loads(ledger.read_text(encoding="utf-8").strip())
            self.assertEqual(loaded, event)


class TestPureLibW2B(unittest.TestCase):
    def test_flock_guard_rejects_symlink_without_chmodding_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-lib-flock-") as td:
            root = pathlib.Path(td)
            decoy = root / "decoy.txt"
            decoy.write_text("untouched", encoding="utf-8")
            os.chmod(decoy, 0o644)
            link = root / "target.lock"
            link.symlink_to(decoy)

            with self.assertRaises(OSError) as ctx:
                with pure_lib.flock_guard(link):
                    pass
            self.assertEqual(ctx.exception.errno, errno.ELOOP)
            self.assertEqual(stat.S_IMODE(decoy.stat().st_mode), 0o644)
            self.assertEqual(decoy.read_text(encoding="utf-8"), "untouched")

    def test_atomic_write_0600_rejects_symlink_and_fsyncs_parent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-lib-atomic-") as td:
            root = pathlib.Path(td)
            decoy = root / "decoy.txt"
            decoy.write_text("original", encoding="utf-8")
            os.chmod(decoy, 0o644)
            link = root / "out.json"
            link.symlink_to(decoy)

            with self.assertRaises(OSError) as ctx:
                pure_lib.atomic_write_0600(link, '{"bad":true}\n')
            self.assertEqual(ctx.exception.errno, errno.ELOOP)
            self.assertTrue(link.is_symlink())
            self.assertEqual(decoy.read_text(encoding="utf-8"), "original")

            target = root / "regular.json"
            fsync_calls = []
            real_fsync = os.fsync

            def spy_fsync(fd: int) -> None:
                fsync_calls.append(stat.S_ISDIR(os.fstat(fd).st_mode))
                real_fsync(fd)

            with mock.patch("os.fsync", side_effect=spy_fsync):
                pure_lib.atomic_write_0600(target, '{"ok":true}\n')
            self.assertIn(True, fsync_calls, "atomic_write_0600 must fsync parent directory")

    def test_rotate_jsonl_acquires_flock_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-lib-rotate-") as td:
            ev = pathlib.Path(td) / "events.jsonl"
            ev.write_text("\n".join(f'{{"i":{i}}}' for i in range(40)) + "\n", encoding="utf-8")
            with mock.patch.object(pure_lib, "flock_guard", wraps=pure_lib.flock_guard) as spy:
                rotated = pure_lib.rotate_jsonl(ev, keep_lines=5, max_bytes=50)
            self.assertTrue(rotated)
            spy.assert_called_once()
            self.assertEqual(len(ev.read_text(encoding="utf-8").splitlines()), 5)

    def test_rotate_jsonl_rejects_symlink_before_creating_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-lib-rotate-sym-") as td:
            root = pathlib.Path(td)
            real = root / "real.jsonl"
            real.write_text("\n".join(f'{{"i":{i}}}' for i in range(40)) + "\n", encoding="utf-8")
            link = root / "events.jsonl"
            link.symlink_to(real)
            lock_path = root / "events.jsonl.lock"

            with self.assertRaises(OSError) as ctx:
                pure_lib.rotate_jsonl(link, keep_lines=5, max_bytes=50)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)
            self.assertFalse(lock_path.exists(), "rotate_jsonl must not create lock for symlink path")


if __name__ == "__main__":
    unittest.main()
