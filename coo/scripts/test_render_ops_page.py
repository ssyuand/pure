#!/usr/bin/env python3
"""Unit and security regression tests for coo/scripts/render-ops-page.py (stdlib only, hermetic)."""

from __future__ import annotations

import ast
import datetime as dt
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "render-ops-page.py"
FIXED_NOW = "2026-12-30T12:00:00Z"
FIXED_NOW_TS = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.timezone.utc).timestamp()

FORBIDDEN_COLOR_RE = re.compile(
    r"orange|#fab387|#fe640b|#ef9f76|#f5a97f|#ff[0-9a-f]{1,4}\b",
    re.IGNORECASE,
)


def _run_render(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
        check=False,
    )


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


def _set_mtime(path: Path, days_ago: float) -> None:
    ts = FIXED_NOW_TS - days_ago * 86400
    os.utime(path, (ts, ts))


class FixtureEnv:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.systemd_dir = root / "systemd"
        self.config_dir = root / "config"
        self.state_dir = root / "state"
        self.data_dir = root / "data"
        self.docs_dir = root / "plugin" / "docs"
        self.rules_dir = root / "plugin" / "rules"
        self.ledger = self.data_dir / "chief" / "tasks.jsonl"
        for d in (
            self.systemd_dir,
            self.config_dir / "pure",
            self.state_dir / "pure",
            self.data_dir / "chief",
            self.docs_dir,
            self.rules_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def write_ledger(self, events: list[dict | str]) -> Path:
        lines = [ev if isinstance(ev, str) else json.dumps(ev, ensure_ascii=False) for ev in events]
        self.ledger.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return self.ledger

    def args(self, *extra: str) -> list[str]:
        return [
            "--offline",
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
            "--tasks-ledger",
            str(self.ledger),
            "--now",
            FIXED_NOW,
            *extra,
        ]


class RenderOpsPageTest(unittest.TestCase):
    def test_blocked_owner_section_appears_first(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "dec-urgent-1",
                        "title": "核准備份輪替策略",
                        "status": "blocked_owner",
                        "priority": "p0",
                        "repo": "pure",
                        "why": "需要你確認保留天數",
                        "note": "7 天或 30 天",
                        "ts": "2026-12-28T06:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "open-1",
                        "title": "進行中任務",
                        "status": "open",
                        "priority": "p1",
                        "repo": "pure",
                        "ts": "2026-12-29T06:00:00Z",
                    },
                ]
            )
            proc = _run_render(*env.args())
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            html = proc.stdout
            idx_header = html.find("pure 維運狀態與待決策總覽")
            idx_blocked = html.find("待你拍板")
            idx_audit = html.find("排程與記憶健檢")
            idx_health = html.find("系統健康快照")
            self.assertGreaterEqual(idx_header, 0)
            self.assertGreater(idx_blocked, idx_header)
            self.assertGreater(idx_audit, idx_blocked)
            self.assertGreater(idx_health, idx_audit)
            self.assertIn("dec-urgent-1", html)
            self.assertIn("核准備份輪替策略", html)
            self.assertIn("需要你確認保留天數", html)
            self.assertIn("有待決策", html)

    def test_catppuccin_mocha_palette_and_zero_orange(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "dec-1",
                        "title": "確認配色",
                        "status": "blocked_owner",
                        "priority": "p1",
                        "ts": "2026-12-29T00:00:00Z",
                    }
                ]
            )
            proc = _run_render(*env.args())
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            html = proc.stdout
            self.assertIn("#1e1e2e", html.lower())
            self.assertIn("#cdd6f4", html.lower())
            match = FORBIDDEN_COLOR_RE.search(html)
            self.assertIsNone(match, f"forbidden color token found: {match.group(0) if match else ''}")

        # Also inspect script source itself to ensure zero orange literals
        if SCRIPT.exists():
            src = SCRIPT.read_text(encoding="utf-8")
            src_match = FORBIDDEN_COLOR_RE.search(src)
            self.assertIsNone(src_match, f"forbidden color token in source: {src_match.group(0) if src_match else ''}")

    def test_csp_xss_escape_and_no_external_urls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            xss_title = '<script>alert(1)</script> "><img src=x onerror=alert(1)>'
            xss_why = "<svg onload=alert(2)> & 'quoted'"
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "xss-1",
                        "title": xss_title,
                        "status": "blocked_owner",
                        "priority": "p0",
                        "why": xss_why,
                        "note": "<b>not-bold</b>",
                        "ts": "2026-12-29T00:00:00Z",
                    }
                ]
            )
            proc = _run_render(*env.args())
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            html = proc.stdout
            self.assertIn(
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
                html,
            )
            self.assertIsNone(re.search(r"<script\b", html, re.IGNORECASE))
            self.assertIsNone(re.search(r"<img\b", html, re.IGNORECASE))
            self.assertIsNone(re.search(r"<svg\b", html, re.IGNORECASE))
            self.assertIsNone(re.search(r"https?://", html, re.IGNORECASE))
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
            self.assertIn("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;", html)
            self.assertIn("&lt;svg onload=alert(2)&gt;", html)

    def test_privacy_redaction_in_html_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            fake_email = "owner-test" + "@" + "example.invalid"
            fake_aws = "AKIA" + "1234567890ABCDEF"
            fake_jwt = ".".join(
                [
                    "eyJ" + "hbGciOiJIUzI1NiJ9",
                    "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0",
                    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                ]
            )
            fake_google = "AIza" + "SyD1234567890abcdef123456789"
            fake_bearer = "tok_" + "secretvalue1234567890"
            fake_priv_ip = ".".join(["10", "42", "9", "7"])
            fake_cgnat_ip = ".".join(["100", "77", "12", "34"])
            fake_env_val = "SECRET_UNIT_ENV_" + "99887766"
            fake_waiver_reason = "SECRET_WAIVER_REASON_" + "445566"
            fake_home = str(Path.home())

            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "priv-1",
                        "title": f"Contact {fake_email} key {fake_aws} from {fake_priv_ip}",
                        "status": "blocked_owner",
                        "priority": "p1",
                        "why": f"Bearer {fake_bearer} jwt={fake_jwt}",
                        "note": f"g={fake_google} host={fake_cgnat_ip} path={fake_home}/secret/file.txt",
                        "ts": "2026-12-29T00:00:00Z",
                    }
                ]
            )
            _write_unit(
                env.systemd_dir,
                "priv-job.timer",
                "[Unit]\nDescription=Privacy unit\n[Timer]\nOnCalendar=03:00 UTC\n",
                enabled=True,
            )
            _write_unit(
                env.systemd_dir,
                "priv-job.service",
                f"[Service]\nEnvironment=API_KEY={fake_env_val}\nExecStart=/opt/bin/worker --secret={fake_bearer}\n",
            )
            (env.config_dir / "pure" / "alert-waivers.json").write_text(
                json.dumps([{"key": "priv-key", "reason": fake_waiver_reason, "expires_at": "2027-06-01"}]),
                encoding="utf-8",
            )

            needles = (
                fake_email,
                fake_aws,
                fake_jwt,
                fake_google,
                fake_bearer,
                fake_priv_ip,
                fake_cgnat_ip,
                fake_env_val,
                fake_waiver_reason,
                fake_home + "/secret/file.txt",
            )
            for fmt in ((), ("--json",)):
                proc = _run_render(*env.args(*fmt))
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
                combined = proc.stdout + proc.stderr
                for needle in needles:
                    self.assertNotIn(needle, combined, f"leaked {needle!r} in fmt={fmt}")

            data = json.loads(_run_render(*env.args("--json")).stdout)
            card = data["decisions"]["blocked_owner"][0]
            self.assertIn("~/secret/file.txt", card["note"])

    def test_atomic_0600_output_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger([])
            out_path = Path(td) / "ops.html"
            proc = _run_render(*env.args("--out", str(out_path)))
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            self.assertEqual(proc.stdout, "")
            st = os.lstat(out_path)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            leftovers = [p.name for p in Path(td).iterdir() if p.name.startswith(".") or ".tmp" in p.name]
            self.assertEqual(leftovers, [])

            # Existing symlink must be refused without modifying its target
            target = Path(td) / "victim.txt"
            target.write_text("KEEP_ME", encoding="utf-8")
            link = Path(td) / "link.html"
            link.symlink_to(target)
            proc2 = _run_render(*env.args("--out", str(link)))
            self.assertNotEqual(proc2.returncode, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), "KEEP_ME")

            # '-' writes to stdout
            proc3 = _run_render(*env.args("--out", "-"))
            self.assertEqual(proc3.returncode, 0)
            self.assertIn("pure 維運狀態與待決策總覽", proc3.stdout)

    def test_hardened_ledger_read_symlink_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            outside = Path(td) / "outside.jsonl"
            outside.write_text(
                json.dumps(
                    {
                        "op": "add",
                        "id": "leak-sym",
                        "title": "SYMLINK_SECRET_TITLE",
                        "status": "blocked_owner",
                        "ts": FIXED_NOW,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            env.ledger.symlink_to(outside)
            proc = _run_render(*env.args("--json"))
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            self.assertNotIn("SYMLINK_SECRET_TITLE", proc.stdout)
            data = json.loads(proc.stdout)
            self.assertIsNotNone(data["decisions"]["error"])

            # FIFO must not block and must exit 0 gracefully
            env.ledger.unlink()
            os.mkfifo(env.ledger)
            proc2 = _run_render(*env.args("--json"))
            self.assertEqual(proc2.returncode, 0, f"stderr={proc2.stderr}")
            data2 = json.loads(proc2.stdout)
            self.assertIsNotNone(data2["decisions"]["error"])

    def test_clean_empty_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger([])
            _write_unit(
                env.systemd_dir,
                "clean-daily.timer",
                "[Unit]\nDescription=Daily UTC clean job\n[Timer]\nOnCalendar=*-*-* 01:00:00 UTC\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "clean-daily.service", "[Service]\nExecStart=/bin/clean\n")
            (env.config_dir / "pure" / "alert-waivers.json").write_text("[]", encoding="utf-8")
            doc = env.docs_dir / "INSIGHTS.local.md"
            doc.write_text("# fresh\n", encoding="utf-8")
            _set_mtime(doc, 1)

            proc = _run_render(*env.args("--json"))
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertEqual(data["decisions"]["blocked_owner"], [])
            self.assertEqual(data["decisions"]["counts"]["corrupt_lines"], 0)
            self.assertEqual(data["audit"]["summary"]["drift_count"], 0)
            self.assertEqual(data["audit"]["summary"]["orphaned_lock_count"], 0)
            self.assertEqual(data["overall_status_label"], "正常")
            self.assertEqual(data["system_health"]["mode"], "offline")

            html = _run_render(*env.args()).stdout
            self.assertIn("離線快照模式", html)
            self.assertIn("正常", html)

    def test_latest_state_reduction_and_corrupt_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "resolved-1",
                        "title": "已拍板的舊決策",
                        "status": "blocked_owner",
                        "priority": "p0",
                        "ts": "2026-12-20T00:00:00Z",
                    },
                    {
                        "op": "set",
                        "id": "resolved-1",
                        "status": "done",
                        "evidence": "sha:1234",
                        "ts": "2026-12-25T00:00:00Z",
                    },
                    "{not valid json",
                    {
                        "op": "add",
                        "id": "still-blocked",
                        "title": "尚未拍板的新決策",
                        "status": "blocked_owner",
                        "priority": "p1",
                        "ts": "2026-12-29T00:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "rev-1",
                        "title": "審查中",
                        "status": "open",
                        "ts": "2026-12-29T01:00:00Z",
                    },
                    {
                        "op": "set",
                        "id": "rev-1",
                        "status": "review",
                        "ts": "2026-12-29T02:00:00Z",
                    },
                ]
            )
            proc = _run_render(*env.args("--json"))
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            ids = [t["id"] for t in data["decisions"]["blocked_owner"]]
            self.assertEqual(ids, ["still-blocked"])
            self.assertNotIn("已拍板的舊決策", json.dumps(data, ensure_ascii=False))
            c = data["decisions"]["counts"]
            self.assertEqual(c["blocked_owner"], 1)
            self.assertEqual(c["done"], 1)
            self.assertEqual(c["review"], 1)
            self.assertEqual(c["corrupt_lines"], 1)

    def test_determinism_with_now_and_offline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "det-1",
                        "title": "決定性測試",
                        "status": "blocked_owner",
                        "priority": "p2",
                        "ts": "2026-12-28T12:00:00Z",
                    }
                ]
            )
            p1 = _run_render(*env.args())
            p2 = _run_render(*env.args())
            self.assertEqual(p1.returncode, 0)
            self.assertEqual(p1.stdout, p2.stdout)
            j1 = json.loads(_run_render(*env.args("--json")).stdout)
            self.assertEqual(j1["generated_at_utc"], "2026-12-30T12:00:00Z")
            self.assertEqual(j1["generated_at_tpe"], "2026-12-30T20:00:00+08:00")
            self.assertEqual(j1["decisions"]["blocked_owner"][0]["age_days"], 2.0)

    def test_audit_table_shows_drift_overlaps_orphans_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger([])
            _write_unit(
                env.systemd_dir,
                "hourly-drift.timer",
                "[Unit]\nDescription=Run hourly job\n[Timer]\nOnCalendar=*:0/10\n",
                enabled=True,
            )
            _write_unit(env.systemd_dir, "hourly-drift.service", "[Service]\nExecStart=/bin/shared-bin\n")
            _write_unit(
                env.systemd_dir,
                "retired-job.timer",
                "[Unit]\nDescription=Old disabled timer\n[Timer]\nOnCalendar=daily\n",
                enabled=False,
            )
            _write_unit(env.systemd_dir, "retired-job.service", "[Service]\nExecStart=/bin/shared-bin\n")
            (env.rules_dir / "GHOST.local.md.lock").write_text("", encoding="utf-8")

            proc = _run_render(*env.args())
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            html = proc.stdout
            self.assertIn("hourly-drift.timer", html)
            self.assertIn("hourly_subhourly_drift", html)
            self.assertIn("shared-bin", html)
            self.assertIn("retired-job.timer", html)
            self.assertIn("GHOST.local.md.lock", html)

    def test_live_pure_discord_health_states_and_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger([])
            fake_bin = Path(td) / "fake_bin"
            fake_bin.mkdir()
            stub = fake_bin / "pure-discord"

            def _install_stub(rc: int, payload: str) -> dict[str, str]:
                stub.write_text(
                    f"#!{sys.executable}\n"
                    "import sys\n"
                    f"sys.stdout.write({payload!r})\n"
                    f"sys.exit({rc})\n",
                    encoding="utf-8",
                )
                stub.chmod(0o755)
                sub_env = os.environ.copy()
                sub_env["PATH"] = f"{fake_bin}"
                return sub_env

            def _live_args(*extra: str) -> list[str]:
                return [a for a in env.args(*extra) if a != "--offline"]

            # 1) PASS (rc=0) -> badge-green, header 正常
            sub_env = _install_stub(
                0,
                json.dumps(
                    {
                        "ok": True,
                        "status": "PASS",
                        "service": "active",
                        "state": "READY",
                        "pid_alive": True,
                        "listener_alive": True,
                        "deaf": False,
                        "uptime_s": 120.5,
                        "heartbeat_ms": 42,
                        "reply_lag_p50_s": 1.2,
                        "reply_lag_p95_s": 2.4,
                        "ack_age_s": 5.0,
                        "missed_acks": 0,
                        "reconnects": 0,
                        "reasons": [],
                        "inbox": {"unread_count": 0, "oldest_unread_age_s": 0.0},
                    }
                ),
            )
            p_pass = _run_render(*_live_args(), env=sub_env)
            self.assertEqual(p_pass.returncode, 0, f"stderr={p_pass.stderr}")
            self.assertIn("badge-green", p_pass.stdout)
            self.assertIn("正常", p_pass.stdout)
            self.assertIn(">PASS<", p_pass.stdout)

            # 2) WARN (rc=0) -> badge-yellow, header 需留意
            sub_env = _install_stub(
                0,
                json.dumps(
                    {
                        "ok": True,
                        "status": "WARN",
                        "service": "active",
                        "state": "READY",
                        "pid_alive": True,
                        "listener_alive": True,
                        "deaf": False,
                        "heartbeat_ms": 180,
                        "reasons": ["slow_reply_lag"],
                        "inbox": {"unread_count": 1},
                    }
                ),
            )
            p_warn = _run_render(*_live_args(), env=sub_env)
            self.assertEqual(p_warn.returncode, 0, f"stderr={p_warn.stderr}")
            self.assertIn("badge-yellow", p_warn.stdout)
            self.assertIn("需留意", p_warn.stdout)
            self.assertIn(">WARN<", p_warn.stdout)

            # 3) FAIL (rc=1 WITH JSON telemetry) -> preserves fields, redacts secrets, coerces bad numbers
            fake_email = "ops-bot" + "@" + "example.invalid"
            fake_ip = ".".join(["192", "168", "1", "44"])
            fake_bearer = "tok_" + "livefailsecret9988"
            fake_home = str(Path.home())
            raw_fail = (
                '{"ok": false, "status": "FAIL", '
                f'"service": "inactive {fake_email}", '
                f'"state": "DOWN {fake_ip}", '
                '"pid_alive": false, "listener_alive": false, "deaf": true, '
                '"uptime_s": "not-a-num", "heartbeat_ms": true, '
                '"reply_lag_p50_s": Infinity, "reply_lag_p95_s": NaN, '
                '"ack_age_s": -Infinity, "missed_acks": false, "reconnects": "3", '
                f'"reasons": ["Bearer {fake_bearer} at {fake_home}/bot.log"], '
                '"inbox": {"unread_count": 7, "oldest_unread_age_s": "bad"}}'
            )
            sub_env = _install_stub(1, raw_fail)
            pj = _run_render(*_live_args("--json"), env=sub_env)
            self.assertEqual(pj.returncode, 0, f"stderr={pj.stderr}")
            for needle in (fake_email, fake_ip, fake_bearer, fake_home + "/bot.log"):
                self.assertNotIn(needle, pj.stdout)
            d_fail = json.loads(pj.stdout)
            sh = d_fail["system_health"]
            self.assertTrue(sh["available"])
            self.assertEqual(sh["status"], "FAIL")
            self.assertEqual(d_fail["overall_status_label"], "需留意")
            self.assertEqual(sh["summary"]["inbox_unread_count"], 7)
            self.assertIn("inactive", sh["summary"]["service"])
            self.assertIn("DOWN", sh["summary"]["state"])
            self.assertIn("~/bot.log", sh["reasons"][0])
            for bad_key in (
                "uptime_s",
                "heartbeat_ms",
                "reply_lag_p50_s",
                "reply_lag_p95_s",
                "ack_age_s",
                "missed_acks",
                "reconnects",
                "inbox_oldest_unread_age_s",
            ):
                self.assertIsNone(sh["summary"][bad_key], f"{bad_key} should be coerced to None")

            ph = _run_render(*_live_args(), env=sub_env)
            self.assertEqual(ph.returncode, 0)
            self.assertIn("badge-red", ph.stdout)
            self.assertIn("需留意", ph.stdout)

            # 4) Missing binary (UNAVAILABLE) -> header 需留意
            stub.unlink()
            empty_env = os.environ.copy()
            empty_env["PATH"] = str(fake_bin)
            p_unavail = _run_render(*_live_args("--json"), env=empty_env)
            self.assertEqual(p_unavail.returncode, 0, f"stderr={p_unavail.stderr}")
            d_unavail = json.loads(p_unavail.stdout)
            self.assertEqual(d_unavail["system_health"]["status"], "UNAVAILABLE")
            self.assertEqual(d_unavail["overall_status_label"], "需留意")

    def test_blocked_owner_sort_order_and_mixed_tz(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "p3-old",
                        "title": "p3",
                        "status": "blocked_owner",
                        "priority": "p3",
                        "ts": "2026-12-01T00:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "p1-b",
                        "title": "p1 tie b",
                        "status": "blocked_owner",
                        "priority": "p1",
                        "ts": "2026-12-20T12:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "p1-a",
                        "title": "p1 tie a",
                        "status": "blocked_owner",
                        "priority": "p1",
                        "ts": "2026-12-20T20:00:00+08:00",
                    },
                    {
                        "op": "add",
                        "id": "p1-older-tpe",
                        "title": "p1 earlier in UTC",
                        "status": "blocked_owner",
                        "priority": "p1",
                        "ts": "2026-12-20T18:00:00+08:00",
                    },
                    {
                        "op": "add",
                        "id": "p2-mid",
                        "title": "p2",
                        "status": "blocked_owner",
                        "priority": "p2",
                        "ts": "2026-12-10T00:00:00Z",
                    },
                    {
                        "op": "add",
                        "id": "p0-new",
                        "title": "p0 newest",
                        "status": "blocked_owner",
                        "priority": "p0",
                        "ts": "2026-12-29T00:00:00Z",
                    },
                ]
            )
            proc = _run_render(*env.args("--json"))
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            ids = [item["id"] for item in data["decisions"]["blocked_owner"]]
            self.assertEqual(
                ids,
                ["p0-new", "p1-older-tpe", "p1-a", "p1-b", "p2-mid", "p3-old"],
            )

    def test_out_parent_symlink_refused_without_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger([])
            real_dir = Path(td) / "real_out"
            real_dir.mkdir()
            link_dir = Path(td) / "link_out"
            link_dir.symlink_to(real_dir)
            out_file = link_dir / "ops.html"

            proc = _run_render(*env.args("--out", str(out_file)))
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(list(real_dir.iterdir()), [])
            self.assertFalse(out_file.exists())

    def test_waiver_error_marks_overall_needs_attention(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger([])
            (env.config_dir / "pure" / "alert-waivers.json").write_text("{bad json", encoding="utf-8")
            proc = _run_render(*env.args("--json"))
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertIsNotNone(data["audit"]["waivers"]["error"])
            self.assertEqual(data["overall_status_label"], "需留意")

    def test_failing_pure_tasks_stub_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = FixtureEnv(Path(td))
            env.write_ledger(
                [
                    {
                        "op": "add",
                        "id": "dec-hidden",
                        "title": "Should not silently fallback",
                        "status": "blocked_owner",
                        "priority": "p0",
                        "ts": "2026-12-29T00:00:00Z",
                    }
                ]
            )
            stub = Path(td) / "failing-pure-tasks"
            stub.write_text(
                f"#!{sys.executable}\nimport sys\nsys.stderr.write('boom\\n')\nsys.exit(2)\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            sub_env = os.environ.copy()
            sub_env["PURE_TASKS_BIN"] = str(stub)
            proc = _run_render(*env.args("--json"), env=sub_env)
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertIsNotNone(data["decisions"]["error"])
            self.assertIn("rc=2", data["decisions"]["error"])
            self.assertEqual(data["decisions"]["blocked_owner"], [])
            self.assertEqual(data["overall_status"], "attention")
            self.assertEqual(data["overall_status_label"], "需留意")

            # Also test invalid JSON emitted with rc=0 fails closed
            stub.write_text(
                f"#!{sys.executable}\nimport sys\nsys.stdout.write('not-json\\n')\nsys.exit(0)\n",
                encoding="utf-8",
            )
            proc2 = _run_render(*env.args("--json"), env=sub_env)
            self.assertEqual(proc2.returncode, 0, f"stderr={proc2.stderr}")
            data2 = json.loads(proc2.stdout)
            self.assertIsNotNone(data2["decisions"]["error"])
            self.assertEqual(data2["overall_status"], "attention")

    def test_fallback_mode_strict_jsonl_corruption_checks(self) -> None:
        import contextlib
        import importlib.util
        import io
        from unittest import mock

        spec = importlib.util.spec_from_file_location("render_ops_page_fb_test", SCRIPT)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        def _eval_raw(raw_bytes: bytes) -> dict:
            with tempfile.TemporaryDirectory() as td:
                env = FixtureEnv(Path(td))
                env.ledger.write_bytes(raw_bytes)
                buf = io.StringIO()
                with mock.patch.object(mod, "_find_pure_tasks_bin", return_value=None):
                    with contextlib.redirect_stdout(buf):
                        rc = mod.main(env.args("--json"))
                self.assertEqual(rc, 0)
                return json.loads(buf.getvalue())

        # 1. Corrupt UTF-8 bytes
        d_utf8 = _eval_raw(b'{"op":"add","id":"u1","title":"\xff\xfe","status":"open"}\n')
        self.assertGreater(d_utf8["decisions"]["counts"]["corrupt_lines"], 0)
        self.assertEqual(d_utf8["overall_status"], "attention")

        # 2. Missing trailing newline
        d_nonl = _eval_raw(b'{"op":"add","id":"n1","title":"no nl","status":"open"}')
        self.assertGreater(d_nonl["decisions"]["counts"]["corrupt_lines"], 0)
        self.assertEqual(d_nonl["overall_status"], "attention")

        # 3. Duplicate JSON keys
        d_dupkey = _eval_raw(b'{"op":"add","op":"add","id":"dk1","title":"dup","status":"open"}\n')
        self.assertGreater(d_dupkey["decisions"]["counts"]["corrupt_lines"], 0)
        self.assertEqual(d_dupkey["overall_status"], "attention")

        # 4. NaN constant rejected
        d_nan = _eval_raw(b'{"op":"add","id":"nan1","title":"nan","status":"open","attempts":NaN}\n')
        self.assertGreater(d_nan["decisions"]["counts"]["corrupt_lines"], 0)
        self.assertEqual(d_nan["overall_status"], "attention")

        # 5. Duplicate add, unknown set, unsupported op:link_msg, and invalid status
        d_ops = _eval_raw(
            (
                '{"op":"add","id":"t1","title":"first","status":"open","ts":"2026-12-29T00:00:00Z"}\n'
                '{"op":"add","id":"t1","title":"dup add","status":"open","ts":"2026-12-29T01:00:00Z"}\n'
                '{"op":"set","id":"ghost","status":"done","ts":"2026-12-29T02:00:00Z"}\n'
                '{"op":"link_msg","id":"t1","src_msgs":["m1"],"ts":"2026-12-29T03:00:00Z"}\n'
                '{"op":"add","id":"t2","title":"bad status","status":"bogus","ts":"2026-12-29T04:00:00Z"}\n'
            ).encode("utf-8")
        )
        self.assertEqual(d_ops["decisions"]["counts"]["corrupt_lines"], 4)
        self.assertEqual(d_ops["decisions"]["counts"]["open"], 1)
        self.assertEqual(d_ops["overall_status"], "attention")

        # 6. Omitted status on add defaults to backlog cleanly (corrupt_lines == 0)
        d_def = _eval_raw(b'{"op":"add","id":"bl1","title":"default backlog","ts":"2026-12-29T00:00:00Z"}\n')
        self.assertEqual(d_def["decisions"]["counts"]["corrupt_lines"], 0)
        self.assertEqual(d_def["decisions"]["counts"]["backlog"], 1)
        self.assertEqual(d_def["overall_status"], "ok")

    def test_zero_external_imports(self) -> None:
        self.assertTrue(SCRIPT.is_file(), f"missing script: {SCRIPT}")
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), filename=str(SCRIPT))
        stdlib = set(getattr(sys, "stdlib_module_names", ()))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"non-stdlib import: {top}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"non-stdlib import-from: {top}")


if __name__ == "__main__":
    unittest.main()
