#!/usr/bin/env python3
"""Regression tests ensuring Python chief-context-backup names snapshots in UTC."""

from __future__ import annotations

import datetime as dt
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO / "coo" / "bin" / "chief-context-backup"
TAIPEI_TZ = dt.timezone(dt.timedelta(hours=8))
STAMP_RE = re.compile(r"^(\d{8})-(\d{6})(?:-(\d+))?$")


def _load_backup_module():
    loader = importlib.machinery.SourceFileLoader("chief_context_backup_utc_test", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _parse_stamp(stamp: str) -> dt.datetime:
    match = STAMP_RE.match(stamp)
    assert match is not None, f"Unexpected snapshot stamp format: {stamp!r}"
    return dt.datetime.strptime(f"{match.group(1)}-{match.group(2)}", "%Y%m%d-%H%M%S").replace(
        tzinfo=dt.timezone.utc
    )


def _create_isolated_source_tree(home_dir: pathlib.Path, conv_id: str) -> None:
    ag_dir = home_dir / ".gemini" / "antigravity-cli"
    conv_dir = ag_dir / "conversations"
    logs_dir = ag_dir / "brain" / conv_id / ".system_generated" / "logs"
    asst_dir = home_dir / ".local" / "state" / "assistant"
    conv_dir.mkdir(parents=True)
    logs_dir.mkdir(parents=True)
    asst_dir.mkdir(parents=True)

    conv_db = conv_dir / f"{conv_id}.db"
    conn = sqlite3.connect(str(conv_db))
    try:
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, body TEXT);")
        conn.execute("INSERT INTO msgs (body) VALUES ('utc regression');")
        conn.commit()
    finally:
        conn.close()

    sum_db = ag_dir / "conversation_summaries.db"
    sconn = sqlite3.connect(str(sum_db))
    try:
        sconn.execute("CREATE TABLE summaries (id TEXT PRIMARY KEY, title TEXT);")
        sconn.execute("INSERT INTO summaries VALUES ('1', 'utc summary');")
        sconn.commit()
    finally:
        sconn.close()

    (logs_dir / "transcript.jsonl").write_text('{"turn":1}\n', encoding="utf-8")
    (asst_dir / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")


def _isolated_tz_env(tz: str, *, home_dir: pathlib.Path | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k != "CHIEF_CONV_ID" and not k.startswith("CHIEF_BACKUP_")
    }
    env["TZ"] = tz
    if home_dir is not None:
        env["HOME"] = str(home_dir)
    return env


def _run_py_in_tz(
    tz: str,
    code: str,
    *,
    home_dir: pathlib.Path | None = None,
    expected_offset_hours: int | None = None,
) -> str:
    env = _isolated_tz_env(tz, home_dir=home_dir)
    prefix = ""
    if expected_offset_hours is not None:
        prefix = (
            "import datetime as _dt\n"
            f"_off = _dt.datetime.now().astimezone().utcoffset()\n"
            f"assert _off == _dt.timedelta(hours={expected_offset_hours}), "
            f"f'Expected UTC+{expected_offset_hours} offset, got {{_off}}'\n"
        )
    proc = subprocess.run(
        [sys.executable, "-c", prefix + code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.strip()


class _NullOffsetTz(dt.tzinfo):
    """Minimal tzinfo whose utcoffset() returns None (still naive per Python semantics)."""

    def utcoffset(self, dt_obj: dt.datetime | None) -> dt.timedelta | None:
        return None

    def dst(self, dt_obj: dt.datetime | None) -> dt.timedelta | None:
        return None

    def tzname(self, dt_obj: dt.datetime | None) -> str | None:
        return None


class TestChiefContextBackupUtc(unittest.TestCase):
    def test_next_snapshot_name_uses_utc_under_taipei_tz(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ccb-utc-name-") as td:
            utc_before = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            snap = _run_py_in_tz(
                "Asia/Taipei",
                f"""
import importlib.machinery, importlib.util, pathlib
loader = importlib.machinery.SourceFileLoader("ccb", {str(SCRIPT_PATH)!r})
spec = importlib.util.spec_from_loader("ccb", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
print(mod.next_snapshot_name(pathlib.Path({td!r})))
""",
                expected_offset_hours=8,
            )
            utc_after = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            snap_dt = _parse_stamp(snap)
            self.assertGreaterEqual(snap_dt, utc_before)
            self.assertLessEqual(snap_dt, utc_after)

    def test_next_snapshot_name_converts_aware_non_utc_datetime(self) -> None:
        mod = _load_backup_module()
        with tempfile.TemporaryDirectory(prefix="ccb-utc-aware-") as td:
            taipei_now = dt.datetime(2026, 12, 30, 1, 30, 0, tzinfo=TAIPEI_TZ)
            snap = mod.next_snapshot_name(pathlib.Path(td), now=taipei_now)
            self.assertEqual(snap, "20261229-173000")

    def test_next_snapshot_name_rejects_naive_datetime(self) -> None:
        mod = _load_backup_module()
        with tempfile.TemporaryDirectory(prefix="ccb-utc-naive-") as td:
            naive_now = dt.datetime(2026, 12, 30, 1, 30)
            with self.assertRaises(ValueError):
                mod.next_snapshot_name(pathlib.Path(td), now=naive_now)

    def test_next_snapshot_name_rejects_null_utcoffset_tzinfo(self) -> None:
        mod = _load_backup_module()
        with tempfile.TemporaryDirectory(prefix="ccb-utc-nulloff-") as td:
            pseudo_aware = dt.datetime(2026, 12, 30, 1, 30, tzinfo=_NullOffsetTz())
            with self.assertRaises(ValueError):
                mod.next_snapshot_name(pathlib.Path(td), now=pseudo_aware)

    def test_next_snapshot_name_collision_suffix_deterministic_aware(self) -> None:
        mod = _load_backup_module()
        with tempfile.TemporaryDirectory(prefix="ccb-utc-det-collision-") as td:
            snaps_dir = pathlib.Path(td)
            taipei_now = dt.datetime(2026, 12, 30, 1, 30, 0, tzinfo=TAIPEI_TZ)
            (snaps_dir / "20261229-173000").mkdir()
            self.assertEqual(mod.next_snapshot_name(snaps_dir, now=taipei_now), "20261229-173000-1")
            (snaps_dir / "20261229-173000-1").mkdir()
            self.assertEqual(mod.next_snapshot_name(snaps_dir, now=taipei_now), "20261229-173000-2")

    def test_next_snapshot_name_collision_suffix_uses_utc_under_taipei_tz(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ccb-utc-collision-") as td:
            snaps_dir = pathlib.Path(td)
            utc_now = dt.datetime.now(dt.timezone.utc)
            # Pre-create a wide window around now so a collision is guaranteed on loaded CI hosts.
            for offset in range(-2, 30):
                base = (utc_now + dt.timedelta(seconds=offset)).strftime("%Y%m%d-%H%M%S")
                (snaps_dir / base).mkdir(exist_ok=True)
            utc_before = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            snap = _run_py_in_tz(
                "Asia/Taipei",
                f"""
import importlib.machinery, importlib.util, pathlib
loader = importlib.machinery.SourceFileLoader("ccb", {str(SCRIPT_PATH)!r})
spec = importlib.util.spec_from_loader("ccb", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
print(mod.next_snapshot_name(pathlib.Path({td!r})))
""",
                expected_offset_hours=8,
            )
            utc_after = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            match = STAMP_RE.match(snap)
            self.assertIsNotNone(match)
            assert match is not None
            self.assertEqual(match.group(3), "1")
            snap_dt = _parse_stamp(snap)
            self.assertGreaterEqual(snap_dt, utc_before)
            self.assertLessEqual(snap_dt, utc_after)

    def test_utc_midnight_rollover_does_not_skew_retention_cutoff(self) -> None:
        mod = _load_backup_module()
        with tempfile.TemporaryDirectory(prefix="ccb-utc-ret-") as td:
            snaps_dir = pathlib.Path(td)
            (snaps_dir / "20261228-120000").mkdir()
            (snaps_dir / "20261229-120000").mkdir()

            # 2026-12-30 04:00:00+08:00 == 2026-12-29 20:00:00Z (same UTC day as Dec 29).
            taipei_now = dt.datetime(2026, 12, 30, 4, 0, 0, tzinfo=TAIPEI_TZ)
            snap_name = mod.next_snapshot_name(snaps_dir, now=taipei_now)
            self.assertEqual(snap_name, "20261229-200000")
            (snaps_dir / snap_name).mkdir()

            removed = mod.apply_retention(
                snaps_dir,
                protected_name=snap_name,
                retain_recent=1,
                retain_days=2,
            )
            self.assertEqual(removed, ["20261229-120000"])
            remaining = sorted(p.name for p in snaps_dir.iterdir() if p.is_dir())
            self.assertEqual(
                remaining,
                ["20261228-120000", "20261229-200000"],
            )

    def test_cli_backup_under_taipei_tz_matches_utc_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ccb-utc-cli-") as td:
            root = pathlib.Path(td)
            fake_home = root / "home"
            dest_dir = root / "dest"
            conv_id = "utc-test-conv-0001"
            _create_isolated_source_tree(fake_home, conv_id)

            env = _isolated_tz_env("Asia/Taipei", home_dir=fake_home)
            utc_before = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--conv-id",
                    conv_id,
                    "--dest",
                    str(dest_dir),
                    "--no-remote",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            utc_after = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            self.assertIn("LOCAL OK snap=", proc.stdout)

            latest = dest_dir / "latest"
            self.assertTrue(latest.is_symlink())
            snap_name = latest.resolve().name
            manifest = json.loads((latest / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["snapshot_id"], snap_name)
            self.assertTrue(
                manifest["timestamp_local"].endswith("+08:00"),
                f"Expected +08:00 timestamp_local, got {manifest['timestamp_local']!r}",
            )

            snap_dt = _parse_stamp(snap_name)
            self.assertGreaterEqual(snap_dt, utc_before)
            self.assertLessEqual(snap_dt, utc_after)

            manifest_utc = dt.datetime.strptime(
                manifest["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=dt.timezone.utc)
            self.assertGreaterEqual(manifest_utc, snap_dt)
            self.assertLessEqual(manifest_utc, utc_after)

    def test_restore_pre_restore_stamp_uses_utc_under_taipei_tz(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ccb-utc-restore-") as td:
            root = pathlib.Path(td)
            fake_home = root / "home"
            dest_dir = root / "dest"
            target_root = root / "restore-target"
            conv_id = "utc-restore-conv-0001"
            _create_isolated_source_tree(fake_home, conv_id)

            env = _isolated_tz_env("Asia/Taipei", home_dir=fake_home)
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--conv-id",
                    conv_id,
                    "--dest",
                    str(dest_dir),
                    "--no-remote",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            manifest = json.loads((dest_dir / "latest" / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(
                manifest["timestamp_local"].endswith("+08:00"),
                f"Expected +08:00 timestamp_local, got {manifest['timestamp_local']!r}",
            )

            existing_dir = target_root / ".gemini" / "antigravity-cli" / "conversations"
            existing_dir.mkdir(parents=True)
            (existing_dir / f"{conv_id}.db").write_bytes(b"current-db")
            (existing_dir / f"{conv_id}.db.pre-restore").write_bytes(b"older-pre-restore")

            utc_before = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--dest",
                    str(dest_dir),
                    "--restore",
                    "latest",
                    "--target-root",
                    str(target_root),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            utc_after = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

            prefix = f"{conv_id}.db.pre-restore."
            rotated = [p.name for p in existing_dir.iterdir() if p.name.startswith(prefix)]
            self.assertEqual(len(rotated), 1, f"Expected 1 timestamped pre-restore backup, got {rotated}")
            stamp = rotated[0][len(prefix) :]
            stamp_dt = _parse_stamp(stamp)
            self.assertGreaterEqual(stamp_dt, utc_before)
            self.assertLessEqual(stamp_dt, utc_after)


if __name__ == "__main__":
    unittest.main()
