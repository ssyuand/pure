#!/usr/bin/env python3
"""Unit tests for coo/scripts/audit-routines.py (stdlib only, hermetic)."""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "audit-routines.py"
FIXED_NOW = "2026-12-30T12:00:00Z"
FIXED_NOW_TS = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.timezone.utc).timestamp()


def _run_audit(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _set_mtime(path: Path, days_ago: float) -> None:
    ts = FIXED_NOW_TS - days_ago * 86400
    os.utime(path, (ts, ts))


def _write_unit(systemd_dir: Path, name: str, content: str, enabled: bool = False) -> Path:
    systemd_dir.mkdir(parents=True, exist_ok=True)
    path = systemd_dir / name
    path.write_text(content, encoding="utf-8")
    if enabled and name.endswith(".timer"):
        wants = systemd_dir / "timers.target.wants"
        wants.mkdir(parents=True, exist_ok=True)
        link = wants / name
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(path)
    return path


class FixtureEnv:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.systemd_dir = root / "systemd"
        self.config_dir = root / "config"
        self.state_dir = root / "state"
        self.data_dir = root / "data"
        self.docs_dir = root / "plugin" / "docs"
        self.rules_dir = root / "plugin" / "rules"
        for d in (
            self.systemd_dir,
            self.config_dir / "pure",
            self.state_dir / "pure",
            self.data_dir / "chief",
            self.docs_dir,
            self.rules_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def args(self, *extra: str) -> list[str]:
        return [
            "--systemd-dir",
            str(self.systemd_dir),
            "--config-dir",
            str(self.config_dir),
            "--state-dir",
            str(self.state_dir),
            "--data-dir",
            str(self.data_dir),
            "--docs-dir",
            str(self.docs_dir),
            "--now",
            FIXED_NOW,
            *extra,
        ]


def _snapshot_tree(root: Path) -> dict[str, tuple[int, int, bytes | str]]:
    snap: dict[str, tuple[int, int, bytes | str]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for name in filenames:
            p = Path(dirpath) / name
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                snap[str(p.relative_to(root))] = (st.st_mode, st.st_mtime_ns, os.readlink(p))
            elif stat.S_ISREG(st.st_mode):
                snap[str(p.relative_to(root))] = (st.st_mode, st.st_mtime_ns, p.read_bytes())
            else:
                snap[str(p.relative_to(root))] = (st.st_mode, st.st_mtime_ns, "<special>")
    return snap


class AuditRoutinesTest(unittest.TestCase):
    def _run_json(self, env: FixtureEnv, *extra: str) -> dict:
        proc = _run_audit(*env.args("--json", *extra))
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        return json.loads(proc.stdout)

    def test_multi_on_calendar_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            _write_unit(
                env.systemd_dir,
                "alpha-sync.timer",
                "[Unit]\n"
                "Description=Sync alpha twice daily\n"
                "[Timer]\n"
                "OnCalendar=*-*-* 00:00:00 Asia/Taipei\n"
                "OnCalendar=*-*-* 12:00:00 Asia/Taipei\n"
                "Unit=alpha-sync.service\n",
                enabled=True,
            )
            _write_unit(
                env.systemd_dir,
                "alpha-sync.service",
                "[Unit]\nDescription=Sync alpha service\n"
                "[Service]\nExecStart=/usr/local/bin/alpha-sync run\n",
            )
            data = self._run_json(env)
            timers = {t["timer"]: t for t in data["timers"]}
            self.assertIn("alpha-sync.timer", timers)
            t = timers["alpha-sync.timer"]
            self.assertEqual(
                t["on_calendar"],
                [
                    "*-*-* 00:00:00 Asia/Taipei",
                    "*-*-* 12:00:00 Asia/Taipei",
                ],
            )
            self.assertTrue(t["enabled"])
            self.assertEqual(t["exec_bin"], "alpha-sync")
            self.assertEqual(t["exec_subcommand"], "run")
            self.assertEqual(t["target_key"], "alpha-sync")

    def test_binary_overlap_and_interpreter_script_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            # Two timers calling pure-patrol -> SHOULD overlap
            for name in ("patrol-a", "patrol-b"):
                _write_unit(
                    env.systemd_dir,
                    f"{name}.timer",
                    f"[Unit]\nDescription={name}\n[Timer]\nOnCalendar=*:0/15\n",
                    enabled=True,
                )
                _write_unit(
                    env.systemd_dir,
                    f"{name}.service",
                    f"[Service]\nExecStart=/opt/bin/pure-patrol\n",
                )
            # Two timers using python3 with DIFFERENT scripts -> must NOT overlap
            for idx, script_path in enumerate(("/x/foo.py", "/y/bar.py")):
                name = f"py-job-{idx}"
                _write_unit(
                    env.systemd_dir,
                    f"{name}.timer",
                    f"[Unit]\nDescription={name}\n[Timer]\nOnCalendar=0{idx}:00 UTC\n",
                    enabled=True,
                )
                _write_unit(
                    env.systemd_dir,
                    f"{name}.service",
                    f"[Service]\nExecStart=/usr/bin/python3 -u {script_path}\n",
                )
            # Two timers using python3 with SAME script basename -> SHOULD overlap
            for idx, script_path in enumerate(("/a/shared.py", "/b/shared.py")):
                name = f"shared-job-{idx}"
                _write_unit(
                    env.systemd_dir,
                    f"{name}.timer",
                    f"[Unit]\nDescription={name}\n[Timer]\nOnCalendar=0{idx + 3}:00 UTC\n",
                    enabled=True,
                )
                _write_unit(
                    env.systemd_dir,
                    f"{name}.service",
                    f"[Service]\nExecStart=/usr/bin/python3 {script_path}\n",
                )

            data = self._run_json(env)
            bin_overlaps = {item["target_key"]: item for item in data["overlaps"]["binary_overlaps"]}
            self.assertIn("pure-patrol", bin_overlaps)
            self.assertEqual(sorted(bin_overlaps["pure-patrol"]["timers"]), ["patrol-a.timer", "patrol-b.timer"])
            self.assertIn("shared.py", bin_overlaps)
            self.assertNotIn("python3", bin_overlaps)
            self.assertNotIn("foo.py", bin_overlaps)
            self.assertNotIn("bar.py", bin_overlaps)

    def test_identical_on_calendar_and_tight_cadence_cluster(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            for name in ("cal-a", "cal-b"):
                _write_unit(
                    env.systemd_dir,
                    f"{name}.timer",
                    "[Unit]\nDescription=Quarter hour\n[Timer]\nOnCalendar=*:0/15\n",
                    enabled=True,
                )
                _write_unit(env.systemd_dir, f"{name}.service", f"[Service]\nExecStart=/bin/{name}\n")
            for name, directive in (("fast-a", "OnUnitActiveSec=30s"), ("fast-b", "OnUnitActiveSec=1min")):
                _write_unit(
                    env.systemd_dir,
                    f"{name}.timer",
                    f"[Unit]\nDescription=Fast job\n[Timer]\n{directive}\n",
                    enabled=True,
                )
                _write_unit(env.systemd_dir, f"{name}.service", f"[Service]\nExecStart=/bin/{name}\n")

            data = self._run_json(env)
            sched = data["overlaps"]["schedule_overlaps"]
            identical = [s for s in sched if s["kind"] == "identical_on_calendar"]
            tight = [s for s in sched if s["kind"] == "tight_cadence_cluster"]
            self.assertEqual(len(identical), 1)
            self.assertEqual(identical[0]["expression"], "*:0/15")
            self.assertEqual(sorted(identical[0]["timers"]), ["cal-a.timer", "cal-b.timer"])
            self.assertEqual(len(tight), 1)
            self.assertEqual(tight[0]["severity"], "info")
            self.assertEqual(sorted(tight[0]["timers"]), ["fast-a.timer", "fast-b.timer"])

    def test_drift_heuristics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            _write_unit(
                env.systemd_dir,
                "doc-hourly.timer",
                "[Unit]\nDescription=Run hourly maintenance\n[Timer]\nOnCalendar=*:0/10\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "doc-hourly.service", "[Service]\nExecStart=/bin/job-h\n")

            _write_unit(
                env.systemd_dir,
                "utc-check.timer",
                "[Unit]\nDescription=Daily backup at 03:00 UTC\n[Timer]\nOnCalendar=*-*-* 03:00:00\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "utc-check.service", "[Service]\nExecStart=/bin/job-u\n")

            _write_unit(
                env.systemd_dir,
                "daily-digest.timer",
                "[Unit]\nDescription=Digest job\n[Timer]\nOnCalendar=*:0/5:00\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "daily-digest.service", "[Service]\nExecStart=/bin/job-d\n")

            data = self._run_json(env)
            drift_pairs = {(d["timer"], d["kind"]) for d in data["overlaps"]["drift"]}
            self.assertIn(("doc-hourly.timer", "hourly_subhourly_drift"), drift_pairs)
            self.assertIn(("utc-check.timer", "utc_missing_tz_drift"), drift_pairs)
            self.assertIn(("daily-digest.timer", "daily_high_frequency_drift"), drift_pairs)

    def test_disabled_timer_flagged_and_failed_or_stale_trigger_via_mock_systemctl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            _write_unit(
                env.systemd_dir,
                "retired.timer",
                "[Unit]\nDescription=Old job\n[Timer]\nOnCalendar=daily\n",
                enabled=False,
            )
            _write_unit(env.systemd_dir, "retired.service", "[Service]\nExecStart=/bin/retired\n")

            _write_unit(
                env.systemd_dir,
                "broken.timer",
                "[Unit]\nDescription=Broken job\n[Timer]\nOnCalendar=02:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "broken.service", "[Service]\nExecStart=/bin/broken\n")

            _write_unit(
                env.systemd_dir,
                "stale.timer",
                "[Unit]\nDescription=Stale job\n[Timer]\nOnCalendar=04:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "stale.service", "[Service]\nExecStart=/bin/stale\n")

            _write_unit(
                env.systemd_dir,
                "never-ran.timer",
                "[Unit]\nDescription=Never ran\n[Timer]\nOnCalendar=05:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "never-ran.service", "[Service]\nExecStart=/bin/never-ran\n")

            # Use a fake systemctl on PATH while omitting --systemd-dir? No, override HOME/XDG_CONFIG_HOME
            # so live systemctl mode is active without touching real user systemd.
            fake_home = Path(td) / "fake_home"
            fake_bin = Path(td) / "fake_bin"
            fake_bin.mkdir()
            (fake_home / ".config" / "systemd").mkdir(parents=True)
            (fake_home / ".config" / "systemd" / "user").symlink_to(env.systemd_dir)
            fake_systemctl = fake_bin / "systemctl"
            fake_systemctl.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if 'list-unit-files' in args:\n"
                "    print('broken.timer enabled enabled')\n"
                "    print('stale.timer enabled enabled')\n"
                "    print('never-ran.timer enabled enabled')\n"
                "    print('retired.timer disabled enabled')\n"
                "elif 'show' in args:\n"
                "    if '--' not in args:\n"
                "        sys.stderr.write('missing -- separator\\n')\n"
                "        sys.exit(99)\n"
                "    dd = args.index('--')\n"
                "    units = args[dd + 1:]\n"
                "    blocks = []\n"
                "    for u in units:\n"
                "        if u == 'broken.timer':\n"
                "            blocks.append('Id=broken.timer\\nUnit=broken.service\\nLastTriggerUSec=Wed 2026-12-30 02:00:00 UTC\\nNextElapseUSecRealtime=Thu 2026-12-31 02:00:00 UTC')\n"
                "        elif u == 'broken.service':\n"
                "            blocks.append('Id=broken.service\\nActiveState=failed\\nSubState=failed\\nResult=exit-code')\n"
                "        elif u == 'stale.timer':\n"
                "            blocks.append('Id=stale.timer\\nUnit=stale.service\\nLastTriggerUSec=Mon 2026-10-01 04:00:00 UTC\\nNextElapseUSecRealtime=Thu 2026-12-31 04:00:00 UTC')\n"
                "        elif u == 'stale.service':\n"
                "            blocks.append('Id=stale.service\\nActiveState=inactive\\nSubState=dead\\nResult=success')\n"
                "        elif u == 'never-ran.timer':\n"
                "            blocks.append('Id=never-ran.timer\\nUnit=never-ran.service\\nLastTriggerUSec=\\nNextElapseUSecRealtime=Thu 2026-12-31 05:00:00 UTC')\n"
                "        elif u == 'never-ran.service':\n"
                "            blocks.append('Id=never-ran.service\\nActiveState=inactive\\nSubState=dead\\nResult=success')\n"
                "        elif u == 'retired.timer':\n"
                "            blocks.append('Id=retired.timer\\nUnit=retired.service\\nLastTriggerUSec=\\nNextElapseUSecRealtime=')\n"
                "        elif u == 'retired.service':\n"
                "            blocks.append('Id=retired.service\\nActiveState=inactive\\nSubState=dead\\nResult=success')\n"
                "    print('\\n\\n'.join(blocks))\n",
                encoding="utf-8",
            )
            fake_systemctl.chmod(0o755)

            sub_env = os.environ.copy()
            sub_env["HOME"] = str(fake_home)
            sub_env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
            sub_env["PATH"] = f"{fake_bin}:{sub_env.get('PATH', '')}"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--json",
                    "--config-dir",
                    str(env.config_dir),
                    "--state-dir",
                    str(env.state_dir),
                    "--data-dir",
                    str(env.data_dir),
                    "--docs-dir",
                    str(env.docs_dir),
                    "--now",
                    FIXED_NOW,
                ],
                env=sub_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            iof = data["idle_or_failed"]
            self.assertEqual([x["timer"] for x in iof["disabled"]], ["retired.timer"])
            self.assertEqual([x["timer"] for x in iof["failed"]], ["broken.timer"])
            self.assertEqual([x["timer"] for x in iof["stale_triggers"]], ["stale.timer"])
            self.assertEqual([x["timer"] for x in iof["never_triggered"]], ["never-ran.timer"])

    def test_waivers_jsonl_stale_docs_and_orphaned_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            waivers = [
                {"key": "k-expired", "reason": "old mute", "expires_at": "2026-12-01"},
                {"key": "k-soon", "reason": "expiring soon", "expires_at": "2027-01-05"},
                {"key": "k-valid", "reason": "still fine", "expires_at": "2027-06-01"},
            ]
            (env.config_dir / "pure" / "alert-waivers.json").write_text(
                json.dumps(waivers), encoding="utf-8"
            )

            sig = env.state_dir / "pure" / "learn-signals.jsonl"
            sig.write_text(
                "\n".join(
                    [
                        json.dumps({"ts": "2026-10-01T00:00:00Z", "status": "open"}),
                        json.dumps({"ts": "2026-10-15T00:00:00Z", "status": "closed"}),
                        json.dumps({"ts": "2026-12-29T00:00:00Z", "status": "open"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            _set_mtime(sig, 1)

            tasks = env.data_dir / "chief" / "tasks.jsonl"
            tasks.write_text(
                json.dumps({"updated_at": "2026-09-01T00:00:00Z", "status": "done"}) + "\n",
                encoding="utf-8",
            )
            _set_mtime(tasks, 45)

            insights = env.docs_dir / "INSIGHTS.local.md"
            insights.write_text("# insights\n", encoding="utf-8")
            _set_mtime(insights, 60)

            fresh_doc = env.docs_dir / "OPS-INDEX.local.md"
            fresh_doc.write_text("# ops\n", encoding="utf-8")
            _set_mtime(fresh_doc, 2)

            # Orphaned lock in sibling rules/ dir
            orphan_lock = env.rules_dir / "INSIGHTS.local.md.lock"
            orphan_lock.write_text("", encoding="utf-8")
            # Non-orphaned lock in docs/ dir
            valid_lock = env.docs_dir / "OPS-INDEX.local.md.lock"
            valid_lock.write_text("", encoding="utf-8")

            data = self._run_json(env, "--stale-days", "30", "--expiry-warn-days", "14")
            ms = data["memory_and_state"]
            aw = ms["alert_waivers"]
            self.assertEqual(aw["total"], 3)
            self.assertEqual(aw["expired"], 1)
            self.assertEqual(aw["expiring_soon"], 1)
            self.assertEqual(aw["active"], 2)
            self.assertEqual(aw["soonest_expires_at"], "2027-01-05")

            jmap = {j["label"]: j for j in ms["jsonl_files"]}
            sig_info = jmap["learn-signals.jsonl"]
            self.assertEqual(sig_info["line_count"], 3)
            self.assertEqual(sig_info["older_than_stale_days"], 2)
            self.assertEqual(sig_info["status_counts"], {"open": 2, "closed": 1})
            self.assertFalse(sig_info["stale"])
            self.assertTrue(jmap["tasks.jsonl"]["stale"])

            smap = {s["label"]: s for s in ms["state_files"]}
            self.assertTrue(smap["INSIGHTS.local.md"]["stale"])
            self.assertFalse(smap["OPS-INDEX.local.md"]["stale"])

            orphan_names = [Path(o["path"]).name for o in ms["orphaned_locks"]]
            self.assertEqual(orphan_names, ["INSIGHTS.local.md.lock"])

    def test_clean_fresh_fixture_has_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            _write_unit(
                env.systemd_dir,
                "alpha-daily.timer",
                "[Unit]\nDescription=Daily alpha UTC check\n[Timer]\nOnCalendar=*-*-* 01:00:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "alpha-daily.service", "[Service]\nExecStart=/bin/alpha\n")
            _write_unit(
                env.systemd_dir,
                "beta-hourly.timer",
                "[Unit]\nDescription=Hourly beta UTC check\n[Timer]\nOnCalendar=*-*-* *:00:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "beta-hourly.service", "[Service]\nExecStart=/bin/beta\n")

            (env.config_dir / "pure" / "alert-waivers.json").write_text(
                json.dumps([{"key": "ok", "reason": "valid", "expires_at": "2027-08-01"}]),
                encoding="utf-8",
            )
            sig = env.state_dir / "pure" / "learn-signals.jsonl"
            sig.write_text(json.dumps({"ts": FIXED_NOW, "status": "open"}) + "\n", encoding="utf-8")
            _set_mtime(sig, 1)
            doc = env.docs_dir / "INSIGHTS.local.md"
            doc.write_text("# fresh\n", encoding="utf-8")
            _set_mtime(doc, 1)

            data = self._run_json(env)
            s = data["summary"]
            self.assertEqual(s["binary_overlap_count"], 0)
            self.assertEqual(s["schedule_overlap_count"], 0)
            self.assertEqual(s["drift_count"], 0)
            self.assertEqual(s["failed_count"], 0)
            self.assertEqual(s["stale_trigger_count"], 0)
            self.assertEqual(s["never_triggered_count"], 0)
            self.assertEqual(s["disabled_timer_count"], 0)
            self.assertEqual(s["waiver_expired_count"], 0)
            self.assertEqual(s["waiver_expiring_soon_count"], 0)
            self.assertEqual(s["stale_jsonl_count"], 0)
            self.assertEqual(s["stale_state_file_count"], 0)
            self.assertEqual(s["orphaned_lock_count"], 0)

    def test_missing_dirs_and_malformed_json_degrade_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "cfg"
            (cfg / "pure").mkdir(parents=True)
            (cfg / "pure" / "alert-waivers.json").write_text("{not valid json", encoding="utf-8")
            state = root / "state"
            (state / "pure").mkdir(parents=True)
            (state / "pure" / "learn-signals.jsonl").write_text("bad-json\n", encoding="utf-8")

            proc = _run_audit(
                "--systemd-dir",
                str(root / "missing-systemd"),
                "--config-dir",
                str(cfg),
                "--state-dir",
                str(state),
                "--data-dir",
                str(root / "missing-data"),
                "--docs-dir",
                str(root / "missing-docs"),
                "--now",
                FIXED_NOW,
                "--json",
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertIsNotNone(data["memory_and_state"]["alert_waivers"]["error"])
            sig = {j["label"]: j for j in data["memory_and_state"]["jsonl_files"]}["learn-signals.jsonl"]
            self.assertEqual(sig["malformed_lines"], 1)
            self.assertTrue(len(data["warnings"]) >= 1)

    def test_privacy_guard_never_leaks_tokens_env_or_waiver_reason(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            secret_arg = "SECRET_ARG_TOKEN_987654321"
            secret_env = "SECRET_ENV_VALUE_123456789"
            secret_reason = "SECRET_WAIVER_REASON_555666"
            secret_extra = "SECRET_WAIVER_EXTRA_777888"
            secret_key = "SECRET_WAIVER_KEY_999000"

            _write_unit(
                env.systemd_dir,
                "secret-job.timer",
                "[Unit]\nDescription=Secret guard test\n[Timer]\nOnCalendar=06:00 UTC\n",
                enabled=True,
            )
            _write_unit(
                env.systemd_dir,
                "secret-job.service",
                "[Service]\n"
                f"Environment=API_KEY={secret_env}\n"
                f"EnvironmentFile=/etc/secret-env\n"
                f"ExecStart=/opt/bin/my-worker --token={secret_arg} {secret_arg}\n",
            )
            (env.config_dir / "pure" / "alert-waivers.json").write_text(
                json.dumps(
                    [
                        {
                            "key": secret_key,
                            "reason": secret_reason,
                            "extra_field": secret_extra,
                            "expires_at": "2026-12-10",
                        }
                    ]
                ),
                encoding="utf-8",
            )

            for fmt in ((), ("--json",)):
                proc = _run_audit(*env.args(*fmt))
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
                combined = proc.stdout + proc.stderr
                for needle in (secret_arg, secret_env, secret_reason, secret_extra, secret_key):
                    self.assertNotIn(needle, combined)

    def test_read_only_guarantee(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            _write_unit(
                env.systemd_dir,
                "ro-job.timer",
                "[Unit]\nDescription=RO check\n[Timer]\nOnCalendar=01:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "ro-job.service", "[Service]\nExecStart=/bin/ro-job\n")
            (env.config_dir / "pure" / "alert-waivers.json").write_text("[]", encoding="utf-8")
            (env.docs_dir / "INSIGHTS.local.md").write_text("# doc\n", encoding="utf-8")
            (env.rules_dir / "ORPHAN.local.md.lock").write_text("", encoding="utf-8")

            before = _snapshot_tree(env.root)
            for fmt in ((), ("--json",)):
                proc = _run_audit(*env.args(*fmt))
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            after = _snapshot_tree(env.root)
            self.assertEqual(before, after)

    def test_determinism_with_now(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            _write_unit(
                env.systemd_dir,
                "det.timer",
                "[Unit]\nDescription=Det check\n[Timer]\nOnCalendar=01:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "det.service", "[Service]\nExecStart=/bin/det\n")
            (env.config_dir / "pure" / "alert-waivers.json").write_text(
                json.dumps([{"key": "k", "reason": "r", "expires_at": "2027-01-05"}]),
                encoding="utf-8",
            )
            sig = env.state_dir / "pure" / "learn-signals.jsonl"
            sig.write_text(json.dumps({"ts": "2026-11-01T00:00:00Z", "status": "open"}) + "\n", encoding="utf-8")
            _set_mtime(sig, 5)

            d1 = self._run_json(env)
            d2 = self._run_json(env)
            self.assertEqual(d1, d2)

            # Shifting --now forward turns the waiver expired and signal older
            proc = _run_audit(
                "--systemd-dir",
                str(env.systemd_dir),
                "--config-dir",
                str(env.config_dir),
                "--state-dir",
                str(env.state_dir),
                "--data-dir",
                str(env.data_dir),
                "--docs-dir",
                str(env.docs_dir),
                "--now",
                "2027-01-10T00:00:00+00:00",
                "--json",
            )
            self.assertEqual(proc.returncode, 0)
            d3 = json.loads(proc.stdout)
            self.assertEqual(d3["memory_and_state"]["alert_waivers"]["expired"], 1)

    def test_hardened_read_refuses_fifo_and_symlink_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            real_secret = Path(td) / "outside.json"
            real_secret.write_text('[{"key":"SECRET_SYMLINK","reason":"SECRET_SYMLINK","expires_at":"2026-12-01"}]', encoding="utf-8")

            # Symlink waiver file must be refused
            waiver_link = env.config_dir / "pure" / "alert-waivers.json"
            waiver_link.symlink_to(real_secret)

            # FIFO JSONL file must not block
            fifo_path = env.state_dir / "pure" / "learn-signals.jsonl"
            os.mkfifo(fifo_path)

            # Symlink systemd unit must be refused
            ext_unit = Path(td) / "ext.timer"
            ext_unit.write_text("[Timer]\nOnCalendar=01:00 UTC\n", encoding="utf-8")
            (env.systemd_dir / "link.timer").symlink_to(ext_unit)

            data = self._run_json(env)
            self.assertIsNotNone(data["memory_and_state"]["alert_waivers"]["error"])
            sig = {j["label"]: j for j in data["memory_and_state"]["jsonl_files"]}["learn-signals.jsonl"]
            self.assertIsNotNone(sig["error"])
            self.assertNotIn("SECRET_SYMLINK", json.dumps(data))
            self.assertTrue(len(data["warnings"]) >= 2)

    def test_jsonl_status_allowlist_redacts_secrets_and_caps_cardinality(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            secrets = [
                "AKIA" + "IOSFODNN7EXAMPLE",
                "eyJ" + "hbGciOiJIUzI1NiJ9",
                "AIza" + "SyD-1234567890abcdef",
                "a1b2c3d4e5f60718293a4b5c",
            ]
            # 20 distinct valid allowlisted statuses (>16 cap) + 4 secret statuses
            allowlisted = [
                "open",
                "backlog",
                "review",
                "blocked_owner",
                "done",
                "dropped",
                "applied",
                "deferred_cap",
                "pending",
                "approved",
                "rejected",
                "owner_correction",
                "repeat_failure",
                "rule_delta",
                "warn",
                "bad",
                "error",
                "ok",
                "info",
                "failed",
            ]
            lines = [json.dumps({"ts": FIXED_NOW, "status": s}) for s in secrets]
            for idx, st_val in enumerate(allowlisted):
                # Give earlier keys higher counts so cap behavior is deterministic
                repeat = 2 if idx < 16 else 1
                for _ in range(repeat):
                    lines.append(json.dumps({"ts": FIXED_NOW, "status": st_val}))
            sig = env.state_dir / "pure" / "learn-signals.jsonl"
            sig.write_text("\n".join(lines) + "\n", encoding="utf-8")

            for fmt in ((), ("--json",)):
                proc = _run_audit(*env.args(*fmt))
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
                combined = proc.stdout + proc.stderr
                for secret in secrets:
                    self.assertNotIn(secret, combined)

            data = self._run_json(env)
            sig_info = {j["label"]: j for j in data["memory_and_state"]["jsonl_files"]}["learn-signals.jsonl"]
            counts = sig_info["status_counts"]
            non_other = [k for k in counts if k != "other"]
            self.assertLessEqual(len(non_other), 16)
            self.assertEqual(counts.get("other"), len(secrets) + (len(allowlisted) - 16))

    def test_exec_start_positional_secret_redacted_and_env_unwrap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            secrets = [
                "SECRET_ARG_TOKEN_987654321",
                "a1b2c3d4e5f60718293a4b5c",
                "MyToken1234567890123",
            ]
            for idx, secret in enumerate(secrets):
                _write_unit(
                    env.systemd_dir,
                    f"pos-{idx}.timer",
                    "[Unit]\nDescription=Positional secret test\n[Timer]\nOnCalendar=01:00 UTC\n",
                    enabled=True,
                )
                _write_unit(
                    env.systemd_dir,
                    f"pos-{idx}.service",
                    f"[Service]\nExecStart=/usr/local/bin/worker {secret}\n",
                )
            _write_unit(
                env.systemd_dir,
                "env-unwrap.timer",
                "[Unit]\nDescription=Env unwrap test\n[Timer]\nOnCalendar=02:00 UTC\n",
                enabled=True,
            )
            _write_unit(
                env.systemd_dir,
                "env-unwrap.service",
                "[Service]\nExecStart=/usr/bin/env -u API_KEY -C /tmp /usr/local/bin/worker run\n",
            )

            for fmt in ((), ("--json",)):
                proc = _run_audit(*env.args(*fmt))
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
                combined = proc.stdout + proc.stderr
                for secret in secrets:
                    self.assertNotIn(secret, combined)

            data = self._run_json(env)
            timers = {t["timer"]: t for t in data["timers"]}
            self.assertEqual(timers["env-unwrap.timer"]["exec_bin"], "worker")
            self.assertEqual(timers["env-unwrap.timer"]["exec_subcommand"], "run")
            for idx in range(len(secrets)):
                self.assertIsNone(timers[f"pos-{idx}.timer"]["exec_subcommand"])

    def test_unsafe_unit_names_refused_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            bad_units = [
                ("abs-path", "/etc/os-release"),
                ("traversal", "../../other.service"),
                ("opt-inject", "--property=Environment"),
            ]
            for name, unit_val in bad_units:
                _write_unit(
                    env.systemd_dir,
                    f"{name}.timer",
                    f"[Unit]\nDescription=Bad unit ref\n[Timer]\nOnCalendar=03:00 UTC\nUnit={unit_val}\n",
                    enabled=True,
                )
            data = self._run_json(env)
            self.assertGreaterEqual(len(data["warnings"]), len(bad_units))
            timers = {t["timer"]: t for t in data["timers"]}
            for name, unit_val in bad_units:
                self.assertEqual(timers[f"{name}.timer"]["unit"], "")
                self.assertNotIn(unit_val, json.dumps(data))

    def test_negative_cli_flags_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            for bad_args in (
                ("--stale-days", "0"),
                ("--expiry-warn-days", "-1"),
                ("--now", "bad-date"),
            ):
                proc = _run_audit(
                    "--systemd-dir",
                    str(env.systemd_dir),
                    "--config-dir",
                    str(env.config_dir),
                    "--state-dir",
                    str(env.state_dir),
                    "--data-dir",
                    str(env.data_dir),
                    "--docs-dir",
                    str(env.docs_dir),
                    *bad_args,
                )
                self.assertEqual(proc.returncode, 2, f"args={bad_args} stdout={proc.stdout} stderr={proc.stderr}")

    def test_startup_schedule_rendered_and_rules_dir_dedup_and_home_collapsed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rules_dir = root / "rules"
            rules_dir.mkdir()
            (rules_dir / "ORPHAN.md.lock").write_text("", encoding="utf-8")
            systemd_dir = root / "systemd"
            _write_unit(
                systemd_dir,
                "booty.timer",
                "[Unit]\nDescription=Startup job\n[Timer]\nOnStartupSec=45s\n",
                enabled=True,
            )
            _write_unit(systemd_dir, "booty.service", "[Service]\nExecStart=/bin/booty\n")

            # Use a fake HOME so we verify $HOME collapsing in JSON paths
            fake_home = root / "home_dir"
            cfg = fake_home / "cfg"
            (cfg / "pure").mkdir(parents=True)
            (cfg / "pure" / "alert-waivers.json").write_text("[]", encoding="utf-8")
            state = fake_home / "state"
            (state / "pure").mkdir(parents=True)
            (state / "pure" / "learn-signals.jsonl").write_text("", encoding="utf-8")

            sub_env = os.environ.copy()
            sub_env["HOME"] = str(fake_home)
            proc_txt = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--systemd-dir",
                    str(systemd_dir),
                    "--config-dir",
                    str(cfg),
                    "--state-dir",
                    str(state),
                    "--data-dir",
                    str(root / "data"),
                    "--docs-dir",
                    str(rules_dir),
                    "--now",
                    FIXED_NOW,
                ],
                env=sub_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc_txt.returncode, 0, f"stderr={proc_txt.stderr}")
            self.assertIn("45s", proc_txt.stdout)

            proc_json = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--json",
                    "--systemd-dir",
                    str(systemd_dir),
                    "--config-dir",
                    str(cfg),
                    "--state-dir",
                    str(state),
                    "--data-dir",
                    str(root / "data"),
                    "--docs-dir",
                    str(rules_dir),
                    "--now",
                    FIXED_NOW,
                ],
                env=sub_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc_json.returncode, 0, f"stderr={proc_json.stderr}")
            data = json.loads(proc_json.stdout)
            self.assertEqual(len(data["memory_and_state"]["orphaned_locks"]), 1)
            self.assertTrue(data["memory_and_state"]["alert_waivers"]["path"].startswith("~/"))
            sig = {j["label"]: j for j in data["memory_and_state"]["jsonl_files"]}["learn-signals.jsonl"]
            self.assertTrue(sig["path"].startswith("~/"))


if __name__ == "__main__":
    unittest.main()
