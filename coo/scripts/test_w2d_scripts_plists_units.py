#!/usr/bin/env python3
"""Wave-2 Batch D regressions for scripts, macOS plists, legacy fallbacks, and user systemd units."""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[2]
ISO_PATH = REPO / "coo/scripts/check-worktree-isolation.py"
MACOS_DIR = REPO / "coo/macos"
DEBIAN_DIR = REPO / "coo/debian"
FORBIDDEN_USER_HOME = "/home/" + "syuan"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


iso_mod = _load("check_worktree_isolation_w2d", ISO_PATH)


class TestWorktreeIsolationFailClosed(unittest.TestCase):
    def test_discover_test_files_raises_when_git_ls_files_fails(self) -> None:
        fake = subprocess.CompletedProcess(
            args=["git", "-C", "/nonexistent", "ls-files"],
            returncode=128,
            stdout="",
            stderr="fatal: not a git repository",
        )
        with mock.patch.object(iso_mod.subprocess, "run", return_value=fake):
            with self.assertRaises(RuntimeError):
                iso_mod.discover_test_files(pathlib.Path("/nonexistent"))

    def test_scan_cli_exits_nonzero_on_non_git_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2d-nongit-") as td:
            r = subprocess.run(
                [sys.executable, str(ISO_PATH), "scan", "--repo", td],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(r.returncode, 0, f"expected fail-closed non-zero exit, stdout={r.stdout!r}")
            self.assertNotIn("PASS scanned=0", r.stdout)
            self.assertTrue(r.stderr.strip(), "expected error detail on stderr")


class TestMacosPlists(unittest.TestCase):
    EXPECTED_ARGS = {
        "com.pure.chief-proactive.plist": ["__HOME__/.local/bin/pure-patrol", "proactive-pulse"],
        "com.pure.tmux-fleet-patrol.plist": ["__HOME__/.local/bin/pure-patrol", "patrol-check"],
        "com.pure.chief-discord.plist": ["__HOME__/.local/bin/pure-discord", "daemon"],
        "com.pure.auto-sync.plist": ["__HOME__/.local/bin/pure-sync"],
    }

    def test_all_plists_valid_xml_and_modern_targets(self) -> None:
        plists = sorted(MACOS_DIR.glob("*.plist"))
        self.assertGreaterEqual(len(plists), len(self.EXPECTED_ARGS))
        for p in plists:
            raw = p.read_bytes()
            data = plistlib.loads(raw)
            self.assertIsInstance(data, dict, f"{p.name} root must be dict")
            txt = raw.decode("utf-8")
            self.assertNotIn("tmux-ai-engine.py", txt, f"{p.name} references retired tmux-ai-engine.py")
            self.assertNotIn("chief-discord.py", txt, f"{p.name} references legacy chief-discord.py")
            self.assertNotIn("pure/coo/bin/pure-sync", txt, f"{p.name} hardcodes ~/pure/coo/bin/pure-sync")
            if p.name in self.EXPECTED_ARGS:
                self.assertEqual(data.get("ProgramArguments"), self.EXPECTED_ARGS[p.name], p.name)


class TestSyncAgentRulesPortability(unittest.TestCase):
    def _run_sync_in_relocated_repo(self, *, via_symlink: bool) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="w2d-rules-") as td:
            root = pathlib.Path(td)
            alt_repo = root / "alt-pure"
            script_dir = alt_repo / "coo/debian"
            rules_dir = alt_repo / "coo/gemini/plugins/syuan-core/rules"
            script_dir.mkdir(parents=True)
            rules_dir.mkdir(parents=True)
            master = rules_dir / "AGENTS.md"
            master.write_text("# Test rules\n", encoding="utf-8")
            dst_script = script_dir / "sync-agent-rules.sh"
            shutil.copy2(DEBIAN_DIR / "sync-agent-rules.sh", dst_script)
            os.chmod(dst_script, 0o755)

            fake_home = root / "fake-home"
            fake_home.mkdir()
            invoked = dst_script
            if via_symlink:
                link_dir = fake_home / ".config/debian"
                link_dir.mkdir(parents=True)
                invoked = link_dir / "sync-agent-rules.sh"
                invoked.symlink_to(dst_script)

            env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_RULES_") and not k.startswith("AGENT_SKILLS_")}
            env["HOME"] = str(fake_home)

            sync_r = subprocess.run([str(invoked)], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(sync_r.returncode, 0, f"sync failed: stdout={sync_r.stdout!r} stderr={sync_r.stderr!r}")
            check_r = subprocess.run([str(invoked), "--check"], env=env, capture_output=True, text=True, timeout=15)
            return check_r

    def test_derives_master_relative_to_script(self) -> None:
        r = self._run_sync_in_relocated_repo(via_symlink=False)
        self.assertEqual(r.returncode, 0, f"check failed: stdout={r.stdout!r} stderr={r.stderr!r}")

    def test_derives_master_when_invoked_via_symlink(self) -> None:
        r = self._run_sync_in_relocated_repo(via_symlink=True)
        self.assertEqual(r.returncode, 0, f"check failed: stdout={r.stdout!r} stderr={r.stderr!r}")


class TestLegacyFallbackDrift(unittest.TestCase):
    def test_chief_auto_compact_treats_pure_tmux_mcp_as_idle(self) -> None:
        txt = (DEBIAN_DIR / "chief-auto-compact").read_text(encoding="utf-8")
        m = re.search(r"IDLE_CHILD_PATTERNS\s*=\s*\((.*?)\)", txt, flags=re.S)
        self.assertIsNotNone(m, "IDLE_CHILD_PATTERNS not found")
        self.assertIn("pure-tmux-mcp", m.group(1))

    def test_chief_discord_watch_pid_regex_matches_pure_watch(self) -> None:
        txt = (DEBIAN_DIR / "chief-discord.py").read_text(encoding="utf-8")
        m = re.search(r"def _find_chief_watch_pids\(\):.*?(?=\n\ndef |\Z)", txt, flags=re.S)
        self.assertIsNotNone(m, "_find_chief_watch_pids not found")
        body = m.group(0)
        pm = re.search(r'\["pgrep",\s*"-f",\s*("[^"]+")\]', body)
        self.assertIsNotNone(pm, "pgrep -f pattern not found in _find_chief_watch_pids")
        pat = ast.literal_eval(pm.group(1))
        self.assertRegex("pure-watch wait-event --timeout 60", pat)
        self.assertRegex("tmux-ai-engine.py wait-event --interval 0.2", pat)

    def test_chief_portal_chief_guard_and_tmux_hub_drop_retired_refs(self) -> None:
        portal = (DEBIAN_DIR / "chief-portal").read_text(encoding="utf-8")
        guard = (DEBIAN_DIR / "chief-guard").read_text(encoding="utf-8")
        hub = (DEBIAN_DIR / "tmux-hub").read_text(encoding="utf-8")

        self.assertNotIn("tmux-ai-engine.py", portal)
        self.assertIn("pure-engine", portal)
        self.assertIn("chief-read", portal)

        self.assertNotIn("tmux-ai-engine.py", guard)
        self.assertIn("pure-engine json", guard)

        self.assertNotIn("tmux-ai-engine.py", hub)
        self.assertNotIn("tmux-mcp.py", hub)


class TestTrackedSystemdUnits(unittest.TestCase):
    UNITS = (
        "pure-daily-digest.service",
        "pure-daily-digest.timer",
        "pure-watchdog.service",
        "pure-watchdog.timer",
        "upstream-watch.service",
        "upstream-watch.timer",
        "chief-ops-drift.service",
        "chief-ops-drift.timer",
    )

    def test_live_user_units_tracked_and_sanitized(self) -> None:
        for name in self.UNITS:
            p = DEBIAN_DIR / name
            self.assertTrue(p.is_file(), f"missing tracked unit: {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn(FORBIDDEN_USER_HOME, txt, f"{name} contains hardcoded user home")
            if name.endswith(".service"):
                self.assertIn("ExecStart=%h/.local/bin/", txt, f"{name} should use %h/.local/bin/")


class TestP2Hardening(unittest.TestCase):
    def test_agy_safe_trailing_settings_and_json_timeout(self) -> None:
        txt = (DEBIAN_DIR / "agy-safe").read_text(encoding="utf-8")
        self.assertIn("if i + 1 < len(sub_args):", txt)
        m = re.search(r"r\s*=\s*subprocess\.run\(\[agy_bin\]\s*\+\s*final_usage_args,[^)]*\)", txt)
        self.assertIsNotNone(m, "usage --json subprocess.run call not found")
        self.assertIn("timeout=", m.group(0))

    def test_agy_model_watch_service_has_timeout(self) -> None:
        txt = (DEBIAN_DIR / "agy-model-watch.service").read_text(encoding="utf-8")
        self.assertIn("TimeoutStartSec=90s", txt)

    def test_chief_guard_refuses_symlink_lock_and_sets_umask(self) -> None:
        guard_path = DEBIAN_DIR / "chief-guard"
        txt = guard_path.read_text(encoding="utf-8")
        self.assertIn("umask 077", txt)
        with tempfile.TemporaryDirectory(prefix="w2d-guard-") as td:
            root = pathlib.Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            decoy = root / "decoy.txt"
            decoy.write_text("keep", encoding="utf-8")
            os.chmod(decoy, 0o644)
            (state_dir / "chief-guard.lock").symlink_to(decoy)

            env = os.environ.copy()
            env["CHIEF_GUARD_STATE_DIR"] = str(state_dir)
            env["CHIEF_GUARD_NO_SHELL"] = "1"
            env["CHIEF_GUARD_AGY_CMD"] = "/bin/true"
            env["CHIEF_GUARD_MAX_RAPID_EXITS"] = "1"
            env["CHIEF_GUARD_BACKOFF_SCHEDULE"] = "0"
            (state_dir / "chief-guard.stop").write_text("", encoding="utf-8")
            r = subprocess.run(["bash", str(guard_path)], env=env, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(r.returncode, 0, "chief-guard must refuse symlink lock file")
            self.assertIn("symlink", (r.stdout + r.stderr).lower())
            self.assertEqual(stat.S_IMODE(decoy.stat().st_mode), 0o644)
            self.assertEqual(decoy.read_text(encoding="utf-8"), "keep")

    def test_bashrc_picker_sets_trap_for_mktemp(self) -> None:
        txt = (DEBIAN_DIR / "bashrc").read_text(encoding="utf-8")
        m = re.search(r"__tmux_session_picker\(\)\s*\{.*?\n\}", txt, flags=re.S)
        self.assertIsNotNone(m, "__tmux_session_picker not found")
        body = m.group(0)
        self.assertIn("mktemp", body)
        self.assertIn("trap ", body)
        self.assertIn("cmd_file", body)

    def test_chief_core_and_watchdog_use_mktemp(self) -> None:
        core = (DEBIAN_DIR / "chief-core").read_text(encoding="utf-8")
        wd = (DEBIAN_DIR / "chief-watchdog").read_text(encoding="utf-8")
        self.assertNotIn(".tmp.$$", core)
        self.assertIn("mktemp", core)
        self.assertNotIn(".tmp.$$", wd)
        self.assertIn("mktemp", wd)


if __name__ == "__main__":
    unittest.main()
