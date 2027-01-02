#!/usr/bin/env python3
"""Wave-2 Batch B regressions for coo/debian/pure_lib.py.

Note: pure-tasks W2B regressions are covered natively in Rust by
`coo/rust/pure-tasks/tests/mirror_and_security.rs`.
"""

from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[2]
PURE_LIB_PATH = REPO / "coo/debian/pure_lib.py"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pure_lib = _load("pure_lib_w2b", PURE_LIB_PATH)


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

    def test_atomic_write_0600_permissions_and_rotate_noop_below_limit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-lib-perms-") as td:
            root = pathlib.Path(td)
            nested = root / "sub" / "state.json"
            pure_lib.atomic_write_0600(nested, '{"v":1}\n')
            self.assertEqual(stat.S_IMODE(nested.stat().st_mode), 0o600)
            self.assertEqual(nested.read_text(encoding="utf-8"), '{"v":1}\n')

            lock_file = root / "sub" / "state.lock"
            with pure_lib.flock_guard(lock_file):
                self.assertEqual(stat.S_IMODE(lock_file.stat().st_mode), 0o600)

            small = root / "small.jsonl"
            small.write_text('{"i":1}\n', encoding="utf-8")
            self.assertFalse(pure_lib.rotate_jsonl(small, keep_lines=5, max_bytes=4096))
            self.assertEqual(small.read_text(encoding="utf-8"), '{"i":1}\n')


if __name__ == "__main__":
    unittest.main()
