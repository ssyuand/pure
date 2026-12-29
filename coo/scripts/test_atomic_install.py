#!/usr/bin/env python3
"""Fault-injection & rollback regression tests for atomic install/deploy paths.

Covers:
  1. coo/scripts/atomic-install.py (swap, first-time install, health-check failure
     rollback, timeout killpg rollback, input validation, symlink refusal,
     mutation sanity check).
  2. launch.sh install_dotfile() (atomic install via helper, collision-free
     backups, symlink target protection, same-source symlink no-op).
  3. coo/debian/sync-agent-rules.sh --import (rollback on failed --check).
  4. coo/bin/chief-context-backup restore_file_atomic() (stage before moving dst,
     rollback on replace failure, rollback on corrupt post-restore DB).

Zero external dependencies; runs strictly inside temporary directories.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
ATOMIC_INSTALL = REPO_ROOT / "coo" / "scripts" / "atomic-install.py"
LAUNCH_SH = REPO_ROOT / "launch.sh"
SYNC_RULES_SH = REPO_ROOT / "coo" / "debian" / "sync-agent-rules.sh"
CONTEXT_BACKUP = REPO_ROOT / "coo" / "bin" / "chief-context-backup"


def _run_atomic_install(*args: str, script: Path = ATOMIC_INSTALL, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _stray_entries(directory: Path, name: str) -> list[str]:
    return sorted(
        p.name
        for p in directory.iterdir()
        if p.name != name and (".stage" in p.name or ".rollback" in p.name or p.name.endswith(".tmp"))
    )


def _load_context_backup_module():
    loader = importlib.machinery.SourceFileLoader("chief_context_backup_mod", str(CONTEXT_BACKUP))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _make_sqlite_db(path: Path, value: str) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        conn.execute("INSERT INTO kv (k, v) VALUES ('state', ?)", (value,))
        conn.commit()
    finally:
        conn.close()


class AtomicInstallHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="pure-atomic-install-test-")
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_file(self, rel: str, content: bytes, mode: int = 0o644) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        os.chmod(p, mode)
        return p

    def test_swap_existing_binary_with_passing_check(self) -> None:
        src = self._write_file("src/tool", b"#!/bin/sh\necho v2\n", 0o755)
        dst = self._write_file("dst/tool", b"#!/bin/sh\necho v1\n", 0o755)

        res = _run_atomic_install(
            "--src", str(src),
            "--dst", str(dst),
            "--mode", "0755",
            "--check", 'test "$("$ATOMIC_INSTALL_DST")" = "v2"',
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout!r} stderr={res.stderr!r}")
        self.assertEqual(dst.read_bytes(), b"#!/bin/sh\necho v2\n")
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o755)
        self.assertEqual(_stray_entries(dst.parent, dst.name), [])
        self.assertIn("ATOMIC_INSTALL_OK", res.stdout)

    def test_swap_preserves_existing_mode_when_omitted(self) -> None:
        src = self._write_file("src/app.conf", b"v=2\n", 0o644)
        dst = self._write_file("dst/app.conf", b"v=1\n", 0o640)

        res = _run_atomic_install("--src", str(src), "--dst", str(dst))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(dst.read_bytes(), b"v=2\n")
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o640)
        self.assertEqual(_stray_entries(dst.parent, dst.name), [])

    def test_first_time_install_with_passing_check(self) -> None:
        src = self._write_file("src/newbin", b"#!/bin/sh\necho ok\n", 0o751)
        dst = self.root / "dst" / "newbin"

        res = _run_atomic_install(
            "--src", str(src),
            "--dst", str(dst),
            "--check", 'test -x "$ATOMIC_INSTALL_DST"',
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(dst.is_file())
        self.assertEqual(dst.read_bytes(), b"#!/bin/sh\necho ok\n")
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o751)
        self.assertEqual(_stray_entries(dst.parent, dst.name), [])

    def test_fault_injection_failing_check_rolls_back_content_and_mode(self) -> None:
        old_bytes = b"#!/bin/sh\necho stable-v1\n"
        new_bytes = b"#!/bin/sh\necho broken-v2\n"
        src = self._write_file("src/tool", new_bytes, 0o755)
        dst = self._write_file("dst/tool", old_bytes, 0o750)

        res = _run_atomic_install(
            "--src", str(src),
            "--dst", str(dst),
            "--mode", "0755",
            "--check", "exit 1",
        )
        self.assertNotEqual(res.returncode, 0, "failing check must exit non-zero")
        self.assertEqual(dst.read_bytes(), old_bytes, "old content must be restored identically")
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o750, "old mode must be restored identically")
        self.assertEqual(_stray_entries(dst.parent, dst.name), [], "no staging/rollback leftovers allowed")
        self.assertIn("rollback", res.stderr.lower())

    def test_fault_injection_timeout_kills_process_group_and_rolls_back(self) -> None:
        old_bytes = b"stable-config\n"
        new_bytes = b"hanging-config\n"
        src = self._write_file("src/cfg", new_bytes, 0o644)
        dst = self._write_file("dst/cfg", old_bytes, 0o600)
        pid_file = self.root / "grandchild.pid"

        check_cmd = f"sleep 30 & echo $! > {shlex.quote(str(pid_file))}; wait"
        start = time.monotonic()
        res = _run_atomic_install(
            "--src", str(src),
            "--dst", str(dst),
            "--timeout", "0.5",
            "--check", check_cmd,
            timeout=10.0,
        )
        elapsed = time.monotonic() - start
        self.assertNotEqual(res.returncode, 0)
        self.assertLess(elapsed, 5.0, "timeout check must not hang")
        self.assertEqual(dst.read_bytes(), old_bytes)
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
        self.assertEqual(_stray_entries(dst.parent, dst.name), [])
        self.assertIn("timeout", res.stderr.lower())

        time.sleep(0.1)
        self.assertTrue(pid_file.is_file(), "expected hanging health check to write grandchild.pid")
        if pid_file.is_file():
            gpid = int(pid_file.read_text(encoding="utf-8").strip())
            with self.assertRaises(ProcessLookupError, msg="grandchild must be killed with process group"):
                os.kill(gpid, 0)

    def test_fault_injection_first_time_install_failing_check_removes_target(self) -> None:
        src = self._write_file("src/newcfg", b"bad=1\n", 0o644)
        dst = self.root / "dst" / "newcfg"

        res = _run_atomic_install(
            "--src", str(src),
            "--dst", str(dst),
            "--check", "exit 42",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(dst.exists() or dst.is_symlink(), "failed first-time install must leave no target")
        self.assertEqual(_stray_entries(dst.parent, dst.name), [])

    def test_invalid_inputs_do_not_touch_existing_target(self) -> None:
        old_bytes = b"untouched\n"
        dst = self._write_file("dst/live", old_bytes, 0o640)
        valid_src = self._write_file("src/ok", b"new\n", 0o644)
        src_dir = self.root / "src_dir"
        src_dir.mkdir()
        dst_dir = self.root / "dst_dir"
        dst_dir.mkdir()

        cases = [
            ("--src", str(self.root / "src" / "missing"), "--dst", str(dst)),
            ("--src", str(src_dir), "--dst", str(dst)),
            ("--src", str(valid_src), "--dst", str(dst_dir)),
            ("--src", str(valid_src), "--dst", str(dst), "--mode", "notoctal"),
            ("--src", str(valid_src), "--dst", str(dst), "--timeout", "0"),
            ("--src", str(valid_src), "--dst", str(dst), "--timeout", "-1"),
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                res = _run_atomic_install(*argv)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(dst.read_bytes(), old_bytes)
                self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o640)
                self.assertEqual(_stray_entries(dst.parent, dst.name), [])

    def test_symlink_destination_refused_without_clobbering_target(self) -> None:
        src = self._write_file("src/new", b"evil-overwrite\n", 0o644)
        real_target = self._write_file("real/target", b"keep-me\n", 0o644)
        link = self.root / "dst" / "link"
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(real_target, link)

        res = _run_atomic_install("--src", str(src), "--dst", str(link))
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(link.is_symlink(), "symlink must remain intact")
        self.assertEqual(os.readlink(link), str(real_target))
        self.assertEqual(real_target.read_bytes(), b"keep-me\n")
        self.assertIn("symlink", res.stderr.lower())

    def test_mutation_sanity_check_detects_disabled_rollback(self) -> None:
        if not ATOMIC_INSTALL.is_file():
            self.fail(f"missing {ATOMIC_INSTALL}")
        src_code = ATOMIC_INSTALL.read_text(encoding="utf-8")
        # Mutate helper copy so rollback is skipped.
        self.assertIn("def _rollback(", src_code, "expected _rollback helper for mutation check")
        marker = 'if __name__ == "__main__":'
        self.assertIn(marker, src_code)
        patched = src_code.replace("def _rollback(", "def _rollback_orig(", 1).replace(
            marker,
            "def _rollback(*args, **kwargs):\n    return True\n\n\n" + marker,
            1,
        )
        mut_script = self.root / "mutated-atomic-install.py"
        mut_script.write_text(patched, encoding="utf-8")

        src = self._write_file("src/mut", b"BAD_V2\n", 0o644)
        dst = self._write_file("dst/mut", b"GOOD_V1\n", 0o644)
        res = _run_atomic_install("--src", str(src), "--dst", str(dst), "--check", "exit 1", script=mut_script)
        self.assertNotEqual(res.returncode, 0)
        # Assert our verification catches the bug: disabled rollback leaves BAD_V2 behind.
        self.assertNotEqual(dst.read_bytes(), b"GOOD_V1\n", "mutation check failed: test did not catch disabled rollback")

    def _load_atomic_install_mod(self):
        loader = importlib.machinery.SourceFileLoader("atomic_install_mod", str(ATOMIC_INSTALL))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_non_finite_timeout_rejected(self) -> None:
        old_bytes = b"untouched\n"
        src = self._write_file("src/ok", b"new\n", 0o644)
        dst = self._write_file("dst/live", old_bytes, 0o640)
        for bad in ("nan", "inf", "-inf", "NaN", "INF"):
            with self.subTest(timeout=bad):
                res = _run_atomic_install("--src", str(src), "--dst", str(dst), "--timeout", bad)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(dst.read_bytes(), old_bytes)

    def test_fifo_source_fails_without_hanging(self) -> None:
        fifo = self.root / "src.fifo"
        os.mkfifo(fifo)
        dst = self._write_file("dst/live", b"keep\n", 0o644)

        start = time.monotonic()
        res = _run_atomic_install("--src", str(fifo), "--dst", str(dst), timeout=3.0)
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(dst.read_bytes(), b"keep\n")

    def test_dangling_symlink_destination_refused(self) -> None:
        src = self._write_file("src/new", b"payload\n", 0o644)
        missing_target = self.root / "real" / "does-not-exist"
        link = self.root / "dst" / "dangling"
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(missing_target, link)

        res = _run_atomic_install("--src", str(src), "--dst", str(link))
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(link.is_symlink())
        self.assertFalse(missing_target.exists())
        self.assertIn("symlink", res.stderr.lower())

    def test_post_commit_fsync_dir_failure_does_not_rollback_installed_file(self) -> None:
        mod = self._load_atomic_install_mod()
        # First-time install: swap dir fsync succeeds (call 1), post-commit cleanup fsync fails (call 2).
        src = self._write_file("src/new", b"v2-good\n", 0o644)
        dst = self.root / "dst" / "brandnew"
        src2 = self._write_file("src/new2", b"v2-existing\n", 0o644)
        dst2 = self._write_file("dst/existing", b"v1-old\n", 0o644)

        real_fsync = mod._fsync_dir
        calls = {"n": 0}

        def fail_on_nth(n: int):
            calls["n"] = 0
            def _inner(d: Path) -> None:
                calls["n"] += 1
                if calls["n"] == n:
                    raise OSError("simulated post-commit dir fsync error")
                real_fsync(d)
            return _inner

        with mock.patch.object(mod, "_fsync_dir", side_effect=fail_on_nth(2)):
            rc = mod.atomic_install(src, dst, check_cmd="exit 0")
        self.assertEqual(rc, 0, "first-time install must stay committed if post-commit dir fsync fails")
        self.assertTrue(dst.is_file(), "committed first-time file must NOT be unlinked")
        self.assertEqual(dst.read_bytes(), b"v2-good\n")

        # Existing target: bak fsync (1), swap fsync (2), post-commit cleanup fsync (3).
        with mock.patch.object(mod, "_fsync_dir", side_effect=fail_on_nth(3)):
            rc2 = mod.atomic_install(src2, dst2, check_cmd="exit 0")
        self.assertEqual(rc2, 0, "existing install must stay committed if post-commit dir fsync fails")
        self.assertEqual(dst2.read_bytes(), b"v2-existing\n")

    def test_rollback_failure_exits_3_with_critical_and_preserves_backup(self) -> None:
        import io
        from contextlib import redirect_stderr

        mod = self._load_atomic_install_mod()
        src = self._write_file("src/bad", b"v2-bad\n", 0o644)
        dst = self._write_file("dst/live", b"v1-good\n", 0o644)
        real_replace = os.replace
        calls = {"n": 0}

        def fail_rollback_replace(a, b):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("simulated rollback rename failure")
            return real_replace(a, b)

        err = io.StringIO()
        with mock.patch.object(mod.os, "replace", side_effect=fail_rollback_replace), redirect_stderr(err):
            rc = mod.atomic_install(src, dst, check_cmd="exit 1")
        self.assertEqual(rc, 3, f"expected exit 3 on rollback failure, got {rc} stderr={err.getvalue()!r}")
        self.assertIn("CRITICAL", err.getvalue())
        leftovers = [p for p in dst.parent.iterdir() if ".rollback" in p.name]
        self.assertEqual(len(leftovers), 1, "rollback backup must be preserved on rollback failure")
        self.assertEqual(leftovers[0].read_bytes(), b"v1-good\n")

    def test_step5_first_time_install_race_refused(self) -> None:
        mod = self._load_atomic_install_mod()
        src = self._write_file("src/new", b"v2\n", 0o644)
        dst = self.root / "dst" / "raced"
        dst.parent.mkdir(parents=True, exist_ok=True)
        real_lstat = os.lstat
        seen = {"dst_calls": 0}

        def racing_lstat(p):
            if Path(p) == dst:
                seen["dst_calls"] += 1
                if seen["dst_calls"] == 1:
                    raise FileNotFoundError(str(p))
                # Materialize a concurrent file before step-5 re-check.
                dst.write_bytes(b"concurrent-owner\n")
            return real_lstat(p)

        with mock.patch.object(mod.os, "lstat", side_effect=racing_lstat):
            rc = mod.atomic_install(src, dst)
        self.assertNotEqual(rc, 0, "first-time install must refuse newly appeared target before swap")
        self.assertEqual(dst.read_bytes(), b"concurrent-owner\n")


class LaunchShInstallDotfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="pure-launch-install-test-")
        self.root = Path(self._td.name)
        self.home = self.root / "home"
        self.home.mkdir()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _call_install_dotfile(self, src: Path, dst: Path, mode: str = "644") -> subprocess.CompletedProcess[str]:
        script = f"""
set -euo pipefail
PURE_DIR={shlex.quote(str(REPO_ROOT))}
eval "$(sed -n '/^install_dotfile()/,/^}}/p' {shlex.quote(str(LAUNCH_SH))})"
install_dotfile {shlex.quote(str(src))} {shlex.quote(str(dst))} {shlex.quote(mode)}
"""
        env = os.environ.copy()
        env["HOME"] = str(self.home)
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=15.0)

    def test_install_dotfile_collision_free_backups_and_mode(self) -> None:
        src1 = self.root / "src1"
        src2 = self.root / "src2"
        src3 = self.root / "src3"
        src1.write_text("v1\n", encoding="utf-8")
        src2.write_text("v2\n", encoding="utf-8")
        src3.write_text("v3\n", encoding="utf-8")
        dst = self.home / ".config" / "debian" / "demo.conf"

        r1 = self._call_install_dotfile(src1, dst, "644")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        r2 = self._call_install_dotfile(src2, dst, "640")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        r3 = self._call_install_dotfile(src3, dst, "600")
        self.assertEqual(r3.returncode, 0, r3.stderr)

        self.assertEqual(dst.read_text(encoding="utf-8"), "v3\n")
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
        bak_dir = self.home / ".config" / "debian" / ".backups"
        baks = sorted(p for p in bak_dir.iterdir() if p.name.startswith("demo.conf.bak."))
        contents = sorted(p.read_text(encoding="utf-8") for p in baks)
        self.assertEqual(contents, ["v1\n", "v2\n"], f"expected two distinct backups, got {baks}")

    def test_install_dotfile_refuses_foreign_symlink_and_preserves_same_source_symlink(self) -> None:
        src = self.root / "canonical.sh"
        src.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        other = self.root / "other.sh"
        other.write_text("keep-other\n", encoding="utf-8")

        foreign_link = self.home / ".local" / "bin" / "tool"
        foreign_link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(other, foreign_link)

        r_foreign = self._call_install_dotfile(src, foreign_link, "755")
        self.assertNotEqual(r_foreign.returncode, 0, "foreign symlink destination must be refused")
        self.assertTrue(foreign_link.is_symlink())
        self.assertEqual(other.read_text(encoding="utf-8"), "keep-other\n")

        same_link = self.home / ".config" / "debian" / "canonical.sh"
        same_link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(src, same_link)
        r_same = self._call_install_dotfile(src, same_link, "755")
        self.assertEqual(r_same.returncode, 0, r_same.stderr)
        self.assertTrue(same_link.is_symlink())
        self.assertEqual(os.readlink(same_link), str(src))

    def test_install_dotfile_missing_helper_leaves_no_backup(self) -> None:
        src = self.root / "src.conf"
        src.write_text("v2\n", encoding="utf-8")
        dst = self.home / ".config" / "debian" / "nohelper.conf"
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("v1\n", encoding="utf-8")

        empty_repo = self.root / "empty-repo"
        empty_repo.mkdir()
        script = f"""
set -euo pipefail
PURE_DIR={shlex.quote(str(empty_repo))}
eval "$(sed -n '/^install_dotfile()/,/^}}/p' {shlex.quote(str(LAUNCH_SH))})"
install_dotfile {shlex.quote(str(src))} {shlex.quote(str(dst))} 644
"""
        env = os.environ.copy()
        env["HOME"] = str(self.home)
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=10.0)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(dst.read_text(encoding="utf-8"), "v1\n")
        bak_dir = self.home / ".config" / "debian" / ".backups"
        self.assertFalse(bak_dir.exists() and any(bak_dir.iterdir()), "must not create backup when helper is missing")

    def test_install_dotfile_refuses_dangling_symlink_matching_missing_src(self) -> None:
        missing_src = self.root / "missing.conf"
        link = self.home / ".config" / "debian" / "missing.conf"
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(missing_src, link)

        res = self._call_install_dotfile(missing_src, link, "644")
        self.assertNotEqual(res.returncode, 0, "dangling symlink matching missing src must fail loudly")
        self.assertTrue(link.is_symlink())


class SyncAgentRulesImportRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="pure-sync-rules-test-")
        self.root = Path(self._td.name)
        self.home = self.root / "home"
        self.master = self.root / "repo" / "rules" / "AGENTS.md"
        self.master.parent.mkdir(parents=True, exist_ok=True)
        self.master.write_text("# original master rules\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_import_rolls_back_master_when_post_import_check_fails(self) -> None:
        # Leave HOME targets unlinked so --check fails after --import.
        self.home.mkdir(parents=True, exist_ok=True)
        candidate = self.root / "candidate.md"
        candidate.write_text("# new unverified rules\n", encoding="utf-8")

        env = os.environ.copy()
        env["HOME"] = str(self.home)
        env["AGENT_RULES_MASTER"] = str(self.master)
        env["AGENT_SKILLS_SRC"] = str(self.root / "no-skills")
        res = subprocess.run(
            ["bash", str(SYNC_RULES_SH), "--import", str(candidate)],
            capture_output=True,
            text=True,
            env=env,
            timeout=15.0,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(
            self.master.read_text(encoding="utf-8"),
            "# original master rules\n",
            "master rules must be rolled back when post-import --check fails",
        )
        self.assertIn("rollback", res.stderr.lower())


class ContextBackupRestoreRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="pure-ctx-restore-test-")
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_restore_file_atomic_keeps_dst_when_staging_fails(self) -> None:
        mod = _load_context_backup_module()
        src = self.root / "src.db"
        dst = self.root / "dst.db"
        src.write_bytes(b"new-db")
        dst.write_bytes(b"live-db")
        backups: list[str] = []

        with mock.patch.object(mod.shutil, "copyfileobj", side_effect=OSError("disk full")), \
             mock.patch.object(mod.shutil, "copy2", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                mod.restore_file_atomic(src, dst, "20261230-000000", backups)

        self.assertTrue(dst.exists(), "dst must stay intact if staging fails before swap")
        self.assertEqual(dst.read_bytes(), b"live-db")
        self.assertEqual(backups, [])

    def test_run_restore_rolls_back_when_post_restore_integrity_check_fails(self) -> None:
        mod = _load_context_backup_module()
        conv_id = "11111111-2222-3333-4444-555555555555"
        dest_dir = self.root / "backups"
        snap_dir = dest_dir / "snapshots" / "20261230-000000"
        (snap_dir / "db").mkdir(parents=True)
        snap_db = snap_dir / "db" / f"{conv_id}.db"
        _make_sqlite_db(snap_db, "snapshot")
        (snap_dir / "manifest.json").write_text(f'{{"conv_id": "{conv_id}"}}', encoding="utf-8")

        target_root = self.root / "target-home"
        dst_db = target_root / ".gemini" / "antigravity-cli" / "conversations" / f"{conv_id}.db"
        dst_db.parent.mkdir(parents=True)
        _make_sqlite_db(dst_db, "live")
        orig_bytes = dst_db.read_bytes()

        calls = {"n": 0}
        real_check = mod.check_sqlite_integrity

        def flaky_check(path: Path) -> str:
            calls["n"] += 1
            if calls["n"] == 1:
                return real_check(path)
            raise mod.BackupError("simulated post-restore integrity failure")

        with mock.patch.object(mod, "check_sqlite_integrity", side_effect=flaky_check):
            with self.assertRaises(mod.BackupError):
                mod.run_restore(
                    snapshot_ref="20261230-000000",
                    dest_dir=dest_dir,
                    target_root=target_root,
                    dry_run=False,
                )

        self.assertTrue(dst_db.exists(), "dst_db must exist after rollback")
        self.assertEqual(dst_db.read_bytes(), orig_bytes, "dst_db must be rolled back to live bytes")

    def test_restore_file_atomic_second_replace_failure_rolls_back(self) -> None:
        mod = _load_context_backup_module()
        src = self.root / "src.db"
        dst = self.root / "dst.db"
        src.write_bytes(b"new-db")
        dst.write_bytes(b"live-db")
        backups: list[str] = []

        real_replace = os.replace

        def fail_dst_swap(a, b):
            if Path(b) == dst:
                raise OSError("simulated swap failure")
            return real_replace(a, b)

        with mock.patch.object(mod.os, "replace", side_effect=fail_dst_swap):
            with self.assertRaises(OSError):
                mod.restore_file_atomic(src, dst, "20261230-000000", backups)

        self.assertTrue(dst.exists())
        self.assertEqual(dst.read_bytes(), b"live-db")
        self.assertEqual(backups, [])

    def test_run_restore_multi_db_failure_rolls_back_all_prior_dbs_and_sidecars(self) -> None:
        mod = _load_context_backup_module()
        conv_id = "11111111-2222-3333-4444-555555555555"
        dest_dir = self.root / "backups"
        snap_dir = dest_dir / "snapshots" / "20261230-000000"
        (snap_dir / "db").mkdir(parents=True)
        _make_sqlite_db(snap_dir / "db" / f"{conv_id}.db", "snap-conv")
        _make_sqlite_db(snap_dir / "db" / "conversation_summaries.db", "snap-sum")
        (snap_dir / "manifest.json").write_text(f'{{"conv_id": "{conv_id}"}}', encoding="utf-8")

        target_root = self.root / "target-home"
        ag = target_root / ".gemini" / "antigravity-cli"
        conv_db = ag / "conversations" / f"{conv_id}.db"
        sum_db = ag / "conversation_summaries.db"
        conv_db.parent.mkdir(parents=True)
        _make_sqlite_db(conv_db, "live-conv")
        _make_sqlite_db(sum_db, "live-sum")
        conv_wal = Path(f"{conv_db}-wal")
        conv_shm = Path(f"{conv_db}-shm")
        conv_wal.write_bytes(b"live-wal")
        conv_shm.write_bytes(b"live-shm")

        orig_conv = conv_db.read_bytes()
        orig_sum = sum_db.read_bytes()

        real_check = mod.check_sqlite_integrity
        calls = {"n": 0}

        def fail_on_second_post_restore_check(path: Path) -> str:
            calls["n"] += 1
            # Calls 1 & 2 verify snapshot DBs; call 3 verifies DB #1 restored; call 4 fails DB #2.
            if calls["n"] == 4:
                raise mod.BackupError("simulated DB #2 post-restore integrity failure")
            return real_check(path)

        with mock.patch.object(mod, "check_sqlite_integrity", side_effect=fail_on_second_post_restore_check):
            with self.assertRaises(mod.BackupError):
                mod.run_restore(
                    snapshot_ref="20261230-000000",
                    dest_dir=dest_dir,
                    target_root=target_root,
                    dry_run=False,
                )

        self.assertEqual(conv_db.read_bytes(), orig_conv, "DB #1 must be rolled back on DB #2 failure")
        self.assertEqual(sum_db.read_bytes(), orig_sum, "DB #2 must be rolled back on DB #2 failure")
        self.assertEqual(conv_wal.read_bytes(), b"live-wal", "DB #1 -wal sidecar must be rolled back")
        self.assertEqual(conv_shm.read_bytes(), b"live-shm", "DB #1 -shm sidecar must be rolled back")

    def test_run_restore_partial_sidecar_move_failure_rolls_back_sidecars_and_db(self) -> None:
        mod = _load_context_backup_module()
        conv_id = "11111111-2222-3333-4444-555555555555"
        dest_dir = self.root / "backups"
        snap_dir = dest_dir / "snapshots" / "20261230-000000"
        (snap_dir / "db").mkdir(parents=True)
        _make_sqlite_db(snap_dir / "db" / f"{conv_id}.db", "snap-conv")
        (snap_dir / "manifest.json").write_text(f'{{"conv_id": "{conv_id}"}}', encoding="utf-8")

        target_root = self.root / "target-home"
        dst_db = target_root / ".gemini" / "antigravity-cli" / "conversations" / f"{conv_id}.db"
        dst_db.parent.mkdir(parents=True)
        _make_sqlite_db(dst_db, "live-conv")
        wal = Path(f"{dst_db}-wal")
        shm = Path(f"{dst_db}-shm")
        wal.write_bytes(b"wal-bytes")
        shm.write_bytes(b"shm-bytes")
        orig_db = dst_db.read_bytes()

        real_replace = os.replace

        def fail_on_shm_move(a, b):
            if Path(a) == shm:
                raise OSError("simulated shm move failure")
            return real_replace(a, b)

        with mock.patch.object(mod.os, "replace", side_effect=fail_on_shm_move):
            with self.assertRaises(OSError):
                mod.run_restore(
                    snapshot_ref="20261230-000000",
                    dest_dir=dest_dir,
                    target_root=target_root,
                    dry_run=False,
                )

        self.assertEqual(dst_db.read_bytes(), orig_db)
        self.assertEqual(wal.read_bytes(), b"wal-bytes")
        self.assertEqual(shm.read_bytes(), b"shm-bytes")


class W2cSubprocessHardeningTests(unittest.TestCase):
    def test_systemd_units_have_bounded_timeout_start_sec(self) -> None:
        compact_unit = (REPO_ROOT / "coo" / "debian" / "chief-auto-compact.service").read_text(encoding="utf-8")
        compact_sec = None
        for line in compact_unit.splitlines():
            if line.startswith("TimeoutStartSec="):
                raw = line.split("=", 1)[1].strip().rstrip("s")
                compact_sec = int(raw)
        self.assertIsNotNone(compact_sec, "chief-auto-compact.service missing TimeoutStartSec")
        assert compact_sec is not None
        self.assertGreaterEqual(compact_sec, 360)

        watchdog_unit = (REPO_ROOT / "coo" / "debian" / "chief-watchdog.system.service").read_text(encoding="utf-8")
        wd_sec = None
        for line in watchdog_unit.splitlines():
            if line.startswith("TimeoutStartSec="):
                raw = line.split("=", 1)[1].strip().rstrip("s")
                wd_sec = int(raw)
        self.assertIsNotNone(wd_sec, "chief-watchdog.system.service missing TimeoutStartSec")
        assert wd_sec is not None
        self.assertGreater(wd_sec, 0)
        self.assertLessEqual(wd_sec, 60)

    def test_chief_watchdog_run_as_user_has_timeout_and_devnull(self) -> None:
        script = (REPO_ROOT / "coo" / "debian" / "chief-watchdog").read_text(encoding="utf-8")
        start = script.index("run_as_user() {")
        end = script.index("\n}", start)
        body = script[start:end]
        self.assertIn("timeout 10s ", body)
        self.assertIn("</dev/null", body)

    def test_pure_lib_run_cmd_nulls_stdin_and_closes_pipes_on_timeout(self) -> None:
        pure_lib_py = REPO_ROOT / "coo" / "debian" / "pure_lib.py"
        code = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('pure_lib', {str(pure_lib_py)!r})\n"
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
            "rc, out, _ = mod.run_cmd(['sh', '-c', 'cat'], timeout_s=2.0)\n"
            "assert rc == 0 and out == '', f'stole stdin: {out!r}'\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", code],
            input="SECRET_STDIN\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout} stderr={res.stderr}")

        src = pure_lib_py.read_text(encoding="utf-8")
        self.assertIn("stdin=subprocess.DEVNULL", src)
        self.assertIn("proc.stdout.close()", src)
        self.assertIn("proc.stderr.close()", src)

    def test_atomic_install_health_check_nulls_stdin(self) -> None:
        code = (
            "import importlib.util, pathlib\n"
            f"spec = importlib.util.spec_from_file_location('ai', {str(ATOMIC_INSTALL)!r})\n"
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
            "ok, msg = mod._run_health_check('read line && exit 1 || exit 0', pathlib.Path('/tmp/x'), 2.0)\n"
            "assert ok, f'health check stole stdin: {msg}'\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", code],
            input="SECRET_STDIN\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout} stderr={res.stderr}")

    def test_agy_model_watch_nulls_stdin(self) -> None:
        script = REPO_ROOT / "coo" / "debian" / "agy-model-watch"
        with tempfile.TemporaryDirectory(prefix="pure-mw-stdin-") as td:
            fake_agy = Path(td) / "agy"
            log = Path(td) / "stdin.log"
            fake_agy.write_text(
                f"#!/bin/sh\ncat > {str(log)!r}\nprintf 'gemini-2.5-pro\\tGemini 2.5 Pro\\n'\n",
                encoding="utf-8",
            )
            os.chmod(fake_agy, 0o755)
            code = (
                "import importlib.machinery, importlib.util, os\n"
                f"loader = importlib.machinery.SourceFileLoader('amw', {str(script)!r})\n"
                "spec = importlib.util.spec_from_loader(loader.name, loader)\n"
                "mod = importlib.util.module_from_spec(spec); loader.exec_module(mod)\n"
                f"mod.find_model_cli_candidates = lambda: [('agy', {str(fake_agy)!r})]\n"
                "mod.fetch_live_models()\n"
            )
            res = subprocess.run(
                [sys.executable, "-c", code],
                input="SECRET_STDIN\n",
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout} stderr={res.stderr}")
            self.assertEqual(log.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
