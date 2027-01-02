#!/usr/bin/env python3
"""Wave-2 Batch D regressions for scripts, macOS plists, legacy fallbacks, and user systemd units."""

from __future__ import annotations

import ast
import io
import os
import pathlib
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[2]
MACOS_DIR = REPO / "coo/macos"
DEBIAN_DIR = REPO / "coo/debian"
FORBIDDEN_USER_HOME = "/home/" + "syuan"


def _find_pure_guards_bin() -> pathlib.Path:
    candidates: list[pathlib.Path] = []
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        candidates.append(pathlib.Path(env_dir).expanduser() / "pure-guards")
    candidates.extend([
        REPO / "coo/rust/target/release/pure-guards",
        REPO / "coo/rust/target/debug/pure-guards",
        pathlib.Path.home() / ".local/bin/pure-guards",
    ])
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise AssertionError(f"missing compiled pure-guards binary; checked {[str(c) for c in candidates]}")


class TestWorktreeIsolationFailClosed(unittest.TestCase):
    def test_scan_cli_exits_nonzero_when_repo_is_missing(self) -> None:
        guards_bin = _find_pure_guards_bin()
        self.assertFalse(
            (REPO / "coo/scripts/check-worktree-isolation.py").exists(),
            "retired Python check-worktree-isolation.py must stay absent",
        )
        with tempfile.TemporaryDirectory(prefix="w2d-missing-") as td:
            missing_repo = pathlib.Path(td) / "nonexistent-repo"
            for extra in ([], ["--json"]):
                r = subprocess.run(
                    [str(guards_bin), "check-worktree-isolation", "scan", "--repo", str(missing_repo), *extra],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"expected fail-closed rc=2, stdout={r.stdout!r} stderr={r.stderr!r}")
                self.assertNotIn("PASS scanned=0", r.stdout)
                self.assertTrue(r.stderr.strip(), "expected error detail on stderr")

    def test_scan_cli_exits_nonzero_on_non_git_dir(self) -> None:
        guards_bin = _find_pure_guards_bin()
        with tempfile.TemporaryDirectory(prefix="w2d-nongit-") as td:
            for extra in ([], ["--json"]):
                r = subprocess.run(
                    [str(guards_bin), "check-worktree-isolation", "scan", "--repo", td, *extra],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(r.returncode, 0, f"expected fail-closed non-zero exit, stdout={r.stdout!r}")
                self.assertEqual(r.returncode, 2, f"expected rc=2, got {r.returncode} stderr={r.stderr!r}")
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
    EXPECTED_SERVICE_TIMEOUTS = {
        "pure-daily-digest.service": "90s",
        "pure-watchdog.service": "150s",
        "upstream-watch.service": "90s",
        "chief-ops-drift.service": "90s",
    }

    def test_live_user_units_tracked_and_sanitized(self) -> None:
        for name in self.UNITS:
            p = DEBIAN_DIR / name
            self.assertTrue(p.is_file(), f"missing tracked unit: {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn(FORBIDDEN_USER_HOME, txt, f"{name} contains hardcoded user home")
            if name.endswith(".service"):
                self.assertIn("ExecStart=%h/.local/bin/", txt, f"{name} should use %h/.local/bin/")
                self.assertIn(
                    "Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin",
                    txt,
                    f"{name} missing standard PATH Environment",
                )
                expected_timeout = self.EXPECTED_SERVICE_TIMEOUTS[name]
                self.assertIn(
                    f"TimeoutStartSec={expected_timeout}",
                    txt,
                    f"{name} missing TimeoutStartSec={expected_timeout}",
                )

    def test_pure_watchdog_service_timeout_exceeds_max_heal_timeout(self) -> None:
        svc_txt = (DEBIAN_DIR / "pure-watchdog.service").read_text(encoding="utf-8")
        m_svc = re.search(r"^TimeoutStartSec=(\d+)s$", svc_txt, flags=re.M)
        self.assertIsNotNone(m_svc, "pure-watchdog.service missing TimeoutStartSec=<N>s")
        svc_timeout = int(m_svc.group(1))
        self.assertEqual(svc_timeout, 150)

        rs_txt = (REPO / "coo/rust/pure-watchdog/src/lib.rs").read_text(encoding="utf-8")
        m_max = re.search(r"pub const MAX_HEAL_TIMEOUT_S:\s*f64\s*=\s*([0-9]+(?:\.[0-9]+)?);", rs_txt)
        self.assertIsNotNone(m_max, "pure-watchdog/src/lib.rs missing MAX_HEAL_TIMEOUT_S")
        max_heal = float(m_max.group(1))
        self.assertGreater(
            svc_timeout,
            max_heal,
            f"pure-watchdog.service TimeoutStartSec={svc_timeout}s must exceed MAX_HEAL_TIMEOUT_S={max_heal}s",
        )

    def test_patrol_and_proactive_oneshot_units_have_timeout_start_sec(self) -> None:
        for name in ("tmux-fleet-patrol.service", "chief-proactive.service"):
            p = DEBIAN_DIR / name
            self.assertTrue(p.is_file(), f"missing tracked unit: {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertIn("TimeoutStartSec=90s", txt, f"{name} missing TimeoutStartSec=90s")

    def test_pure_task_dispatcher_service_and_path_units(self) -> None:
        svc_p = DEBIAN_DIR / "pure-task-dispatcher.service"
        path_p = DEBIAN_DIR / "pure-task-dispatcher.path"
        self.assertTrue(svc_p.is_file(), f"missing tracked unit: {svc_p}")
        self.assertTrue(path_p.is_file(), f"missing tracked unit: {path_p}")

        svc_txt = svc_p.read_text(encoding="utf-8")
        path_txt = path_p.read_text(encoding="utf-8")
        self.assertIn("StartLimitAction=none", svc_txt)
        self.assertIn("--arm-wakeup", svc_txt)
        self.assertIn("ExecStart=%h/.local/bin/pure-task-dispatcher", svc_txt)
        self.assertIn("PathChanged=%h/.local/share/chief/tasks.jsonl", path_txt)
        self.assertIn("Unit=pure-task-dispatcher.service", path_txt)
        for name, txt in (("pure-task-dispatcher.service", svc_txt), ("pure-task-dispatcher.path", path_txt)):
            self.assertIsNone(
                re.search(r"/home/[A-Za-z0-9._-]+", txt),
                f"{name} must use %h instead of hardcoded /home/<user>",
            )


class TestP2Hardening(unittest.TestCase):
    def test_agy_safe_trailing_settings_and_json_timeout(self) -> None:
        txt = (DEBIAN_DIR / "agy-safe").read_text(encoding="utf-8")
        self.assertIn("if i + 1 < len(sub_args):", txt)
        m = re.search(r"r\s*=\s*subprocess\.run\(\[agy_bin\]\s*\+\s*final_usage_args,[^)]*\)", txt)
        self.assertIsNotNone(m, "usage --json subprocess.run call not found")
        self.assertIn("timeout=", m.group(0))

        bm = re.search(
            r"(        if want_json:\n.*?)(?=\n        rc = subprocess\.call)",
            txt,
            flags=re.S,
        )
        self.assertIsNotNone(bm, "if want_json block not found in agy-safe")
        snippet = textwrap.dedent(bm.group(1))
        fake_stderr = io.StringIO()

        def raise_timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout", 30))

        ns = {
            "want_json": True,
            "agy_bin": "agy",
            "final_usage_args": ["usage", "--json"],
            "sub_env": {},
            "subprocess": mock.Mock(
                TimeoutExpired=subprocess.TimeoutExpired,
                run=raise_timeout,
            ),
            "sys": mock.Mock(stderr=fake_stderr, stdout=io.StringIO(), exit=sys.exit),
            "json": __import__("json"),
            "build_api_usage_report": lambda: (None, 1),
        }
        with self.assertRaises(SystemExit) as ctx:
            exec(compile(snippet, str(DEBIAN_DIR / "agy-safe"), "exec"), ns)
        self.assertEqual(ctx.exception.code, 124)
        self.assertIn("timed out", fake_stderr.getvalue().lower())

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
        self.assertIn('cmd_file="$(mktemp)" || return 1', body)
        self.assertNotIn("RETURN EXIT", body)

        with tempfile.TemporaryDirectory(prefix="w2d-bashrc-") as td:
            root = pathlib.Path(td)
            fake_home = root / "home"
            fake_bin = fake_home / ".local/bin"
            fake_bin.mkdir(parents=True)
            path_bin = root / "bin"
            path_bin.mkdir()
            record = root / "recorded_cmd_file"

            fzf_stub = path_bin / "fzf"
            fzf_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fzf_stub, 0o755)

            hub_stub = fake_bin / "pure-hub"
            hub_stub.write_text(
                f'#!/bin/sh\nfor a in "$@"; do case "$a" in --cmd-file=*) printf "%s" "${{a#--cmd-file=}}" > "{record}" ;; esac; done\nexit 0\n',
                encoding="utf-8",
            )
            os.chmod(hub_stub, 0o755)

            script = body + "\ntrap 'echo OUTER' EXIT\n__tmux_session_picker\n"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["PATH"] = f"{path_bin}:{env.get('PATH', '')}"
            r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertIn("OUTER", r.stdout.splitlines(), f"outer EXIT trap lost: stdout={r.stdout!r}")
            self.assertTrue(record.is_file(), "pure-hub stub did not receive --cmd-file")
            cmd_file = pathlib.Path(record.read_text(encoding="utf-8").strip())
            self.assertFalse(cmd_file.exists(), f"mktemp file leaked: {cmd_file}")

    def test_chief_core_and_watchdog_use_mktemp(self) -> None:
        core = (DEBIAN_DIR / "chief-core").read_text(encoding="utf-8")
        wd = (DEBIAN_DIR / "chief-watchdog").read_text(encoding="utf-8")
        self.assertNotIn(".tmp.$$", core)
        self.assertIn("mktemp", core)
        self.assertNotIn(".tmp.$$", wd)
        self.assertIn("mktemp", wd)

        m = re.search(r"mark_auto_arm_ts\(\)\s*\{.*?\n\}", core, flags=re.S)
        self.assertIsNotNone(m, "mark_auto_arm_ts not found in chief-core")
        fn_body = m.group(0)

        with tempfile.TemporaryDirectory(prefix="w2d-core-") as td:
            cd_file = pathlib.Path(td) / "last-auto-arm.ts"
            cd_file.write_text("12345\n", encoding="utf-8")
            fail_script = (
                fn_body
                + f'\nARM_COOLDOWN_FILE="{cd_file}"\n'
                + "printf() { return 1; }\n"
                + "mark_auto_arm_ts\n"
            )
            r = subprocess.run(["bash", "-c", fail_script], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(cd_file.read_text(encoding="utf-8"), "12345\n", "write failure overwrote cooldown file")
            self.assertEqual(list(pathlib.Path(td).glob("*.tmp.*")), [], "temp file leaked on write failure")

            ok_script = fn_body + f'\nARM_COOLDOWN_FILE="{cd_file}"\nmark_auto_arm_ts\n'
            r_ok = subprocess.run(["bash", "-c", ok_script], capture_output=True, text=True, timeout=10)
            self.assertEqual(r_ok.returncode, 0, f"stderr={r_ok.stderr!r}")
            val = cd_file.read_text(encoding="utf-8").strip()
            self.assertTrue(val.isdigit() and val != "12345", f"expected updated timestamp, got {val!r}")
            self.assertEqual(stat.S_IMODE(cd_file.stat().st_mode), 0o600)


class TestChiefGuardModelPinning(unittest.TestCase):
    def _make_harness(self, root: pathlib.Path, *, bin_name: str = "agy-safe") -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
        state_dir = root / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        bin_dir = root / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        fake_agy = bin_dir / bin_name
        args_log = root / "args.log"
        model_file = root / "chief-model"
        stop_file = state_dir / "chief-guard.stop"
        fake_agy.write_text(
            "#!/usr/bin/env bash\n"
            "set -eu\n"
            'printf \'%s\\n\' "$*" >> "$FAKE_ARGS_LOG"\n'
            'count="$(wc -l < "$FAKE_ARGS_LOG" | tr -d \'[:space:]\')"\n'
            'if [[ -n "${NEXT_MODEL_ON_RUN1:-}" && "$count" -eq 1 ]]; then\n'
            '  printf \'# reloaded\\n%s\\n\' "$NEXT_MODEL_ON_RUN1" > "$CHIEF_GUARD_MODEL_FILE"\n'
            "  exit 0\n"
            "fi\n"
            ': > "$FAKE_STOP_FILE"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(fake_agy, 0o755)
        return state_dir, fake_agy, args_log, model_file, stop_file

    def _run_guard(
        self,
        root: pathlib.Path,
        state_dir: pathlib.Path,
        fake_agy: pathlib.Path,
        args_log: pathlib.Path,
        model_file: pathlib.Path,
        stop_file: pathlib.Path,
        cli_args: list[str],
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if args_log.exists():
            args_log.unlink()
        if stop_file.exists():
            stop_file.unlink()
        env = os.environ.copy()
        for k in ("CHIEF_GUARD_MODEL", "CHIEF_MODEL", "NEXT_MODEL_ON_RUN1"):
            env.pop(k, None)
        env.update(
            {
                "HOME": str(root),
                "CHIEF_GUARD_DIR": str(root),
                "CHIEF_GUARD_STATE_DIR": str(state_dir),
                "CHIEF_GUARD_CONV_FILE": str(state_dir / "conv-id"),
                "CHIEF_GUARD_ERROR_LOG": str(state_dir / "errors.log"),
                "CHIEF_GUARD_MODEL_FILE": str(model_file),
                "CHIEF_GUARD_AGY_CMD": str(fake_agy),
                "CHIEF_GUARD_NO_SHELL": "1",
                "CHIEF_GUARD_BACKOFF_SCHEDULE": "0",
                "CHIEF_GUARD_RAPID_THRESHOLD": "0",
                "FAKE_ARGS_LOG": str(args_log),
                "FAKE_STOP_FILE": str(stop_file),
            }
        )
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(DEBIAN_DIR / "chief-guard"), *cli_args],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_default_env_precedence_and_raw_agy_pinning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w8-guard-bash-") as td:
            root = pathlib.Path(td)
            state_dir, fake_agy_safe, args_log, model_file, stop_file = self._make_harness(root, bin_name="agy-safe")

            # Default falls back to gemini-4-neon-xhigh
            r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, ["--continue"])
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-4-neon-xhigh --continue",
            )

            # Precedence: CLI > CHIEF_GUARD_MODEL > CHIEF_MODEL > config
            model_file.write_text("# comment\n  gemini-from-file  \r\n", encoding="utf-8")
            r = self._run_guard(
                root,
                state_dir,
                fake_agy_safe,
                args_log,
                model_file,
                stop_file,
                ["--continue"],
                extra_env={"CHIEF_MODEL": "gemini-from-chief-env"},
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-from-chief-env --continue",
            )

            r = self._run_guard(
                root,
                state_dir,
                fake_agy_safe,
                args_log,
                model_file,
                stop_file,
                ["--continue"],
                extra_env={
                    "CHIEF_GUARD_MODEL": "gemini-from-guard-env",
                    "CHIEF_MODEL": "gemini-from-chief-env",
                },
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-from-guard-env --continue",
            )

            r = self._run_guard(
                root,
                state_dir,
                fake_agy_safe,
                args_log,
                model_file,
                stop_file,
                ["--continue", "--model=gemini-from-cli"],
                extra_env={"CHIEF_GUARD_MODEL": "gemini-from-guard-env"},
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-from-cli --continue",
            )

            # Config file read when env unset, including raw agy boot path
            _, fake_raw_agy, _, _, _ = self._make_harness(root, bin_name="agy")
            r = self._run_guard(
                root,
                state_dir,
                fake_raw_agy,
                args_log,
                model_file,
                stop_file,
                ["--prompt", "hello"],
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--dangerously-skip-permissions --model gemini-from-file -i hello",
            )

            # Pinned conversation resume also pins --model
            pinned_id = "fd9b16a7-d71c-42ac-b419-2d18bb4309f3"
            (state_dir / "conv-id").write_text(pinned_id + "\n", encoding="utf-8")
            r = self._run_guard(
                root,
                state_dir,
                fake_agy_safe,
                args_log,
                model_file,
                stop_file,
                ["--continue"],
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                f"--managed --model gemini-from-file --conversation {pinned_id}",
            )
            (state_dir / "conv-id").unlink()

    def test_symlink_dir_oversize_and_invalid_model_fallback_and_hot_reload(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w8-guard-sec-") as td:
            root = pathlib.Path(td)
            state_dir, fake_agy_safe, args_log, model_file, stop_file = self._make_harness(root)

            # Symlink model config refused -> falls back to default
            real_cfg = root / "real-model"
            real_cfg.write_text("gemini-symlinked\n", encoding="utf-8")
            model_file.symlink_to(real_cfg)
            r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, ["--continue"])
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-4-neon-xhigh --continue",
            )
            model_file.unlink()

            # Directory refused -> falls back to default
            model_file.mkdir()
            r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, ["--continue"])
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-4-neon-xhigh --continue",
            )
            model_file.rmdir()

            # FIFO refused without blocking -> falls back to default
            os.mkfifo(model_file)
            r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, ["--continue"])
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-4-neon-xhigh --continue",
            )
            model_file.unlink()

            # Oversize (>256B) refused -> falls back to default
            big_txt = "gemini-big-file\n# " + ("x" * 245)
            self.assertGreater(len(big_txt.encode("utf-8")), 256)
            model_file.write_text(big_txt, encoding="utf-8")
            r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, ["--continue"])
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-4-neon-xhigh --continue",
            )

            # Exact 256-byte file accepted
            prefix = "# pad\ngemini-exact-256\n# "
            exact_txt = prefix + ("p" * (256 - len(prefix)))
            self.assertEqual(len(exact_txt.encode("utf-8")), 256)
            model_file.write_text(exact_txt, encoding="utf-8")
            r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, ["--continue"])
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-exact-256 --continue",
            )

            # Invalid env (option injection) falls through cleanly to default
            model_file.unlink()
            r = self._run_guard(
                root,
                state_dir,
                fake_agy_safe,
                args_log,
                model_file,
                stop_file,
                ["--continue"],
                extra_env={"CHIEF_GUARD_MODEL": "--evil", "CHIEF_MODEL": "../etc"},
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").strip(),
                "--managed --model gemini-4-neon-xhigh --continue",
            )

            # Invalid CLI --model exits 2
            for bad_args in (["--model"], ["--model", "--flag"], ["--model=../etc"], ["--model="]):
                r = self._run_guard(root, state_dir, fake_agy_safe, args_log, model_file, stop_file, bad_args)
                self.assertEqual(r.returncode, 2, f"bad_args={bad_args!r} expected rc=2, got {r.returncode}")

            # Hot-reload config between loop iterations
            model_file.write_text("gemini-4-first\n", encoding="utf-8")
            r = self._run_guard(
                root,
                state_dir,
                fake_agy_safe,
                args_log,
                model_file,
                stop_file,
                ["--continue"],
                extra_env={"NEXT_MODEL_ON_RUN1": "gemini-4-second"},
            )
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr!r}")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").splitlines(),
                [
                    "--managed --model gemini-4-first --continue",
                    "--managed --model gemini-4-second --continue",
                ],
            )


VALID_RULE_TRIGGERS = frozenset({"always_on", "model_decision", "glob", "manual"})


def _parse_rule_frontmatter(text: str) -> dict[str, str]:
    """Parse and validate YAML frontmatter for non-AGENTS.md Antigravity plugin rules."""
    if text.startswith("\ufeff"):
        raise ValueError("UTF-8 BOM not permitted before YAML frontmatter")
    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        raise ValueError("bare carriage return not permitted in rule frontmatter")
    m = re.match(r"\A---\n(.*?)\n---(?:\n|\Z)", normalized, flags=re.S)
    if not m:
        raise ValueError("missing or unclosed YAML frontmatter at start of file")
    fields: dict[str, str] = {}
    for raw_line in m.group(1).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"invalid frontmatter line: {raw_line!r}")
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            raise ValueError(f"empty frontmatter key: {raw_line!r}")
        if key in fields:
            raise ValueError(f"duplicate frontmatter key: {key!r}")
        fields[key] = val
    trigger = fields.get("trigger")
    if trigger not in VALID_RULE_TRIGGERS:
        raise ValueError(
            f"invalid or missing trigger {trigger!r}; expected one of {sorted(VALID_RULE_TRIGGERS)}"
        )
    return fields


class TestPluginRuleFrontmatter(unittest.TestCase):
    RULES_DIR = REPO / "coo/gemini/plugins/syuan-core/rules"
    VOICE_EXAMPLE = RULES_DIR / "VOICE.local.md.example"

    def test_all_non_agents_plugin_rules_declare_valid_frontmatter(self) -> None:
        self.assertTrue(self.RULES_DIR.is_dir(), f"missing rules dir: {self.RULES_DIR}")
        non_agents = sorted(
            p for p in self.RULES_DIR.iterdir() if p.is_file() and p.name != "AGENTS.md"
        )
        self.assertIn(self.VOICE_EXAMPLE, non_agents, f"missing template: {self.VOICE_EXAMPLE}")
        for rule_path in non_agents:
            with self.subTest(rule=rule_path.name):
                txt = rule_path.read_text(encoding="utf-8")
                fm = _parse_rule_frontmatter(txt)
                self.assertIn(fm["trigger"], VALID_RULE_TRIGGERS)
                self.assertTrue(
                    fm.get("description", "").strip(),
                    f"{rule_path.name}: frontmatter description must be non-empty",
                )

    def test_voice_local_example_declares_always_on_frontmatter(self) -> None:
        self.assertTrue(self.VOICE_EXAMPLE.is_file(), f"missing template: {self.VOICE_EXAMPLE}")
        txt = self.VOICE_EXAMPLE.read_text(encoding="utf-8")
        fm = _parse_rule_frontmatter(txt)
        self.assertEqual(fm["trigger"], "always_on")
        self.assertTrue(fm.get("description", "").strip(), "frontmatter description must be non-empty")

    def test_frontmatter_parser_accepts_all_valid_triggers(self) -> None:
        for trig in sorted(VALID_RULE_TRIGGERS):
            fm = _parse_rule_frontmatter(f"---\ntrigger: {trig}\ndescription: sample\n---\n# Rule\n")
            self.assertEqual(fm["trigger"], trig)

    def test_frontmatter_parser_rejects_missing_malformed_and_invalid_triggers(self) -> None:
        bad_cases = [
            "# No frontmatter\ntrigger: always_on\n",
            "leading text\n---\ntrigger: always_on\n---\n# Rule\n",
            "\n---\ntrigger: always_on\n---\n# Leading blank line\n",
            " ---\ntrigger: always_on\n---\n# Leading space\n",
            "\ufeff---\ntrigger: always_on\n---\n# Leading BOM\n",
            "---\ntrigger: always_on\n# Unclosed frontmatter\n",
            "---\ndescription: missing trigger key\n---\n# Rule\n",
            "---\ntrigger:\n---\n# Empty trigger\n",
            "---\ntrigger: always\n---\n# Typo trigger\n",
            "---\ntrigger: auto\n---\n# Unsupported trigger\n",
            "---\ntrigger: always_on extra\n---\n# Trailing garbage\n",
            "---\ntrigger: always_on\ntrigger: manual\n---\n# Duplicate trigger\n",
            "---\ntrigger: always_on\ndescription: a\ndescription: b\n---\n# Duplicate key\n",
        ]
        for raw in bad_cases:
            with self.subTest(raw=raw.splitlines()[0]):
                with self.assertRaises(ValueError):
                    _parse_rule_frontmatter(raw)


if __name__ == "__main__":
    unittest.main()
