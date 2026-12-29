#!/usr/bin/env python3
"""Unit & regression tests for pre-tool-guard.py fail-closed edges."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PTG_PATH = REPO_ROOT / "coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py"


def load_ptg():
    spec = importlib.util.spec_from_file_location("pre_tool_guard_test_mod", PTG_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_mock_reply_lint(directory: pathlib.Path, script_body: str) -> pathlib.Path:
    path = directory / "reply-lint"
    path.write_text("#!/bin/sh\n" + script_body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class TestPreToolGuardFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ptg = load_ptg()
        cls.no_prot = pathlib.Path("/nonexistent-protected-paths-unit-test.json")

    def eval_cmd(
        self,
        cmd: str,
        *,
        reply_lint_bin: pathlib.Path | None = None,
        protected_paths_file: pathlib.Path | None = None,
    ) -> tuple[str, str]:
        return self.ptg.evaluate_payload(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
            reply_lint_bin=reply_lint_bin,
            protected_paths_file=self.no_prot if protected_paths_file is None else protected_paths_file,
        )

    def test_reply_lint_rc2_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rl-") as td:
            rl = make_mock_reply_lint(pathlib.Path(td), "echo 'banned-terms parse error' >&2\nexit 2\n")
            dec, rsn = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=rl)
            self.assertEqual(dec, "deny", f"expected deny on rc=2, got {dec} {rsn}")
            self.assertIn("rc=2", rsn)
            self.assertIn("fix=", rsn)
            self.assertIn("banned-terms parse error", rsn)

    def test_reply_lint_rc1_empty_stdout_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rl-") as td:
            rl = make_mock_reply_lint(pathlib.Path(td), "exit 1\n")
            dec, rsn = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=rl)
            self.assertEqual(dec, "deny", f"expected deny on rc=1 empty stdout, got {dec} {rsn}")
            self.assertIn("fix=", rsn)

    def test_reply_lint_unexpected_rc_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rl-") as td:
            rl = make_mock_reply_lint(pathlib.Path(td), "echo 'boom' >&2\nexit 3\n")
            dec, rsn = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=rl)
            self.assertEqual(dec, "deny", f"expected deny on rc=3, got {dec} {rsn}")
            self.assertIn("rc=3", rsn)
            self.assertIn("fix=", rsn)

    def test_reply_lint_timeout_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rl-") as td:
            rl = make_mock_reply_lint(pathlib.Path(td), "sleep 5\nexit 0\n")
            dec, rsn = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=rl)
            self.assertEqual(dec, "deny", f"expected deny on timeout, got {dec} {rsn}")
            self.assertIn("fix=", rsn)

    def test_reply_lint_rc0_allows_and_rc1_with_stdout_denies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rl-") as td:
            rl_ok = make_mock_reply_lint(pathlib.Path(td), "exit 0\n")
            dec_ok, rsn_ok = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=rl_ok)
            self.assertEqual((dec_ok, rsn_ok), ("allow", ""))

            rl_bad = make_mock_reply_lint(
                pathlib.Path(td),
                "echo '-:1:unproven_absolute:100% | fix=quote measured count'\nexit 1\n",
            )
            dec_bad, rsn_bad = self.eval_cmd("pure-discord send '100% done'", reply_lint_bin=rl_bad)
            self.assertEqual(dec_bad, "deny")
            self.assertIn("fix=", rsn_bad)
            self.assertIn("unproven_absolute", rsn_bad)

    def test_reply_lint_unusable_and_oserror_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rl-edge-") as td:
            td_p = pathlib.Path(td)
            # Broken symlink fails closed.
            broken = td_p / "broken-reply-lint"
            broken.symlink_to(td_p / "missing-target")
            dec_b, rsn_b = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=broken)
            self.assertEqual(dec_b, "deny", f"broken symlink failed open: {dec_b} {rsn_b}")
            self.assertIn("fix=", rsn_b)

            # Non-executable file fails closed.
            noexec = td_p / "noexec-reply-lint"
            noexec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            noexec.chmod(0o644)
            dec_nx, rsn_nx = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=noexec)
            self.assertEqual(dec_nx, "deny", f"non-executable reply-lint failed open: {dec_nx} {rsn_nx}")
            self.assertIn("fix=", rsn_nx)

            # Bad shebang triggers OSError -> fails closed.
            bad_sh = td_p / "bad-shebang-reply-lint"
            bad_sh.write_text("#!/nonexistent/interpreter-xyz\n", encoding="utf-8")
            bad_sh.chmod(0o755)
            dec_bs, rsn_bs = self.eval_cmd("pure-discord send 'Verified via tests.'", reply_lint_bin=bad_sh)
            self.assertEqual(dec_bs, "deny", f"bad shebang OSError failed open: {dec_bs} {rsn_bs}")
            self.assertIn("FileNotFoundError", rsn_bs)
            self.assertIn("fix=", rsn_bs)

    def test_protected_paths_parse_errors_fail_closed_all_tools(self) -> None:
        bad_payloads = [
            ("invalid_json", "{not valid json"),
            ("root_string", '"hello"'),
            ("root_int", "42"),
            ("rules_not_list", json.dumps({"version": 1, "rules": "nope"})),
            ("rule_not_dict", json.dumps({"version": 1, "rules": ["nope"]})),
            ("paths_not_list", json.dumps({"version": 1, "rules": [{"paths": "/etc/passwd"}]})),
            ("paths_int", json.dumps({"version": 1, "rules": [{"paths": 123}]})),
            ("paths_bool", json.dumps({"version": 1, "rules": [{"paths": True}]})),
            ("units_int", json.dumps({"version": 1, "rules": [{"units": 42}]})),
            ("path_item_not_str", json.dumps({"version": 1, "rules": [{"paths": [123]}]})),
            ("block_reads_not_bool", json.dumps({"version": 1, "rules": [{"block_reads": "yes"}]})),
            ("regex_field_not_list", json.dumps({"version": 1, "rules": [{"blocked_bash_regexes": "foo"}]})),
        ]
        tool_probes = [
            ("run_command", {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}}}),
            ("write_file", {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/a.txt", "Content": "ok"}}}),
            ("edit_file", {"toolCall": {"name": "edit_file", "args": {"Path": "/tmp/a.txt", "Replacement": "ok"}}}),
            ("read_file", {"toolCall": {"name": "read_file", "args": {"Path": "/tmp/a.txt"}}}),
            (
                "apply_patch",
                {
                    "tool_name": "apply_patch",
                    "tool_input": "*** Begin Patch\n*** Update File: /tmp/a.txt\n@@\n-a\n+b\n*** End Patch\n",
                },
            ),
        ]
        with tempfile.TemporaryDirectory(prefix="ptg-pp-") as td:
            cfg = pathlib.Path(td) / "protected-paths.json"
            for label, raw in bad_payloads:
                cfg.write_text(raw, encoding="utf-8")
                for tname, probe in tool_probes:
                    dec, rsn = self.ptg.evaluate_payload(probe, protected_paths_file=cfg)
                    self.assertEqual(dec, "deny", f"{label}/{tname} failed open: {dec} {rsn}")
                    self.assertIn("protected-paths", rsn)
                    self.assertIn("fix=", rsn)

            # Mutation check: valid empty rules flips deny -> allow; corrupting flips allow -> deny.
            cfg.write_text('{"version": 1, "rules": []}', encoding="utf-8")
            self.assertEqual(self.eval_cmd("echo hi", protected_paths_file=cfg)[0], "allow")
            cfg.write_text("{broken", encoding="utf-8")
            self.assertEqual(self.eval_cmd("echo hi", protected_paths_file=cfg)[0], "deny")

            # Broken symlink fails closed.
            sym = pathlib.Path(td) / "broken-link.json"
            sym.symlink_to(pathlib.Path(td) / "does-not-exist.json")
            dec_sym, rsn_sym = self.eval_cmd("echo hi", protected_paths_file=sym)
            self.assertEqual(dec_sym, "deny", f"broken symlink failed open: {dec_sym} {rsn_sym}")
            self.assertIn("fix=", rsn_sym)

            # Valid symlink to regular config file works (positive check).
            real_cfg = pathlib.Path(td) / "real.json"
            real_cfg.write_text('{"version": 1, "rules": []}', encoding="utf-8")
            good_sym = pathlib.Path(td) / "good-link.json"
            good_sym.symlink_to(real_cfg)
            self.assertEqual(self.eval_cmd("echo hi", protected_paths_file=good_sym), ("allow", ""))

            # Directory fails closed.
            dpath = pathlib.Path(td) / "dir.json"
            dpath.mkdir()
            dec_dir, rsn_dir = self.eval_cmd("echo hi", protected_paths_file=dpath)
            self.assertEqual(dec_dir, "deny", f"directory config failed open: {dec_dir} {rsn_dir}")
            self.assertIn("fix=", rsn_dir)

            # Unreadable file and unreadable parent dir fail closed (skip if running as root).
            if os.geteuid() != 0:
                unr = pathlib.Path(td) / "unreadable.json"
                unr.write_text('{"rules": []}', encoding="utf-8")
                unr.chmod(0o000)
                try:
                    dec_u, rsn_u = self.eval_cmd("echo hi", protected_paths_file=unr)
                    self.assertEqual(dec_u, "deny", f"unreadable config failed open: {dec_u} {rsn_u}")
                    self.assertIn("fix=", rsn_u)
                finally:
                    unr.chmod(0o600)

                locked_dir = pathlib.Path(td) / "locked-parent"
                locked_dir.mkdir()
                locked_cfg = locked_dir / "protected-paths.json"
                locked_cfg.write_text('{"rules": []}', encoding="utf-8")
                locked_dir.chmod(0o000)
                try:
                    dec_ld, rsn_ld = self.eval_cmd("echo hi", protected_paths_file=locked_cfg)
                    self.assertEqual(dec_ld, "deny", f"unreadable parent dir failed open: {dec_ld} {rsn_ld}")
                    self.assertIn("fix=", rsn_ld)
                finally:
                    locked_dir.chmod(0o700)

    def test_main_subprocess_non_iterable_rule_does_not_fail_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-main-") as td:
            home = pathlib.Path(td)
            cfg_dir = home / ".config/pure"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "protected-paths.json").write_text(
                json.dumps({"version": 1, "rules": [{"paths": 123}]}),
                encoding="utf-8",
            )
            payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}}})
            res = subprocess.run(
                [sys.executable, str(PTG_PATH)],
                input=payload,
                text=True,
                capture_output=True,
                env={**os.environ, "HOME": str(home)},
                timeout=5,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out = json.loads(res.stdout)
            self.assertEqual(out.get("decision"), "deny", f"main() failed open: {out}")
            self.assertIn("fix=", out.get("reason", ""))

    def test_malformed_regex_fails_closed_on_run_command(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-rx-") as td:
            cfg = pathlib.Path(td) / "protected-paths.json"
            prot_target = str(pathlib.Path(td) / "locked.txt")
            cfg.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "rules": [
                            {"paths": [prot_target], "reason": "path lock"},
                            {"blocked_bash_regexes": ["[unclosed"], "reason": "bad rx rule"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # run_command denies on malformed regex (agy + Claude schemas)
            dec, rsn = self.eval_cmd("echo safe", protected_paths_file=cfg)
            self.assertEqual(dec, "deny", f"malformed regex failed open: {dec} {rsn}")
            self.assertIn("bad rx rule", rsn)
            self.assertIn("fix=", rsn)

            dec_cc, rsn_cc = self.ptg.evaluate_payload(
                {"tool_name": "Bash", "tool_input": {"command": "echo safe"}},
                protected_paths_file=cfg,
            )
            self.assertEqual(dec_cc, "deny", f"claude malformed regex failed open: {dec_cc} {rsn_cc}")

            # Non-bash path rules remain enforced accurately alongside a malformed bash regex.
            dec_wf, rsn_wf = self.ptg.evaluate_payload(
                {"toolCall": {"name": "write_file", "args": {"Path": prot_target, "Content": "x"}}},
                protected_paths_file=cfg,
            )
            self.assertEqual(dec_wf, "deny")
            self.assertIn("path lock", rsn_wf)
            dec_rf, _ = self.ptg.evaluate_payload(
                {"toolCall": {"name": "read_file", "args": {"Path": "/tmp/unrelated.txt"}}},
                protected_paths_file=cfg,
            )
            self.assertEqual(dec_rf, "allow")

            # Non-string entry in blocked_bash_regexes also fails closed on run_command.
            cfg.write_text(
                json.dumps({"version": 1, "rules": [{"blocked_bash_regexes": [123], "reason": "non-str rx"}]}),
                encoding="utf-8",
            )
            dec_ns, rsn_ns = self.eval_cmd("echo safe", protected_paths_file=cfg)
            self.assertEqual(dec_ns, "deny")
            self.assertIn("fix=", rsn_ns)

            # OverflowError from extreme quantifier also fails closed on run_command.
            cfg.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "rules": [
                            {"blocked_bash_regexes": ["a{99999999999999999999999999}"], "reason": "overflow rx"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            dec_ov, rsn_ov = self.eval_cmd("echo safe", protected_paths_file=cfg)
            self.assertEqual(dec_ov, "deny", f"overflow regex failed open: {dec_ov} {rsn_ov}")
            self.assertIn("overflow rx", rsn_ov)
            self.assertIn("fix=", rsn_ov)

            # Mutation: fixing regex flips run_command deny -> allow.
            cfg.write_text(
                json.dumps({"version": 1, "rules": [{"blocked_bash_regexes": [r"\bnever_hit\b"], "reason": "ok"}]}),
                encoding="utf-8",
            )
            self.assertEqual(self.eval_cmd("echo safe", protected_paths_file=cfg)[0], "allow")

    def test_chief_discord_py_send_is_linted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ptg-cd-") as td:
            rl = make_mock_reply_lint(
                pathlib.Path(td),
                "if grep -q '100%'; then echo '-:1:unproven_absolute:100% | fix=quote count'; exit 1; fi\nexit 0\n",
            )
            deny_cmds = [
                "chief-discord.py send '100% done'",
                "chief-discord send --button 'OK' '100% done'",
                "python3 coo/debian/chief-discord.py send '100% done'",
                "python3 -u /opt/pure/coo/debian/chief-discord.py send --stdin <<'EOF'\n100% done\nEOF\n",
                "python3 -uW ignore coo/debian/chief-discord.py send '100% done'",
                "python3 -uX utf8 coo/debian/chief-discord.py send '100% done'",
                "python3 -Wignore coo/debian/chief-discord.py send '100% done'",
                "python3 -O -u coo/debian/chief-discord.py send '100% done'",
                "python3 --check-hash-based-pycs default coo/debian/chief-discord.py send '100% done'",
                "python3 --check-hash-based-pycs=default coo/debian/chief-discord.py send '100% done'",
                "echo '100% done' | python3 chief-discord.py send --stdin",
                "printf '100%% done\\n' | python3 chief-discord.py send --stdin",
                "python3 chief-discord.py send --stdin <<< '100% done'",
                "env FOO=1 python3 chief-discord.py send '100% done'",
                "cat <<'EOF' | python3 coo/debian/chief-discord.py send --reply-to 123 --stdin\n100% done\nEOF\n",
                "chief-discord.py send --select-json '{}' --modal-json '{}' '100% done'",
                "chief-discord.py send --button='OK' '100% done'",
                "sudo python3.14 /opt/chief-discord.py send '100% done'",
            ]
            for cmd in deny_cmds:
                dec, rsn = self.eval_cmd(cmd, reply_lint_bin=rl)
                self.assertEqual(dec, "deny", f"chief-discord send bypassed guard: {cmd!r} -> {dec} {rsn}")
                self.assertIn("fix=", rsn)

            allow_cmds = [
                "chief-discord.py send 'Verified via unit tests.'",
                "python3 coo/debian/chief-discord.py send --stdin <<'EOF'\nVerified via unit tests.\nEOF\n",
                "chief-discord.py send --button '100% label' 'Verified via tests.'",
                "chief-discord.py status working",
                "python3 - chief-discord.py send '100% done' <<'PY'\npass\nPY\n",
                "python3 - <<'PY'\ns = \"chief-discord.py send '100% done'\"\nPY\n",
            ]
            for cmd in allow_cmds:
                dec, rsn = self.eval_cmd(cmd, reply_lint_bin=rl)
                self.assertEqual(dec, "allow", f"chief-discord benign denied: {cmd!r} -> {dec} {rsn}")

            # rc=2 must also deny chief-discord.py send.
            rl_err = make_mock_reply_lint(pathlib.Path(td), "echo 'config error' >&2\nexit 2\n")
            dec_err, rsn_err = self.eval_cmd("python3 coo/debian/chief-discord.py send 'Clean text.'", reply_lint_bin=rl_err)
            self.assertEqual(dec_err, "deny")
            self.assertIn("rc=2", rsn_err)
            self.assertIn("fix=", rsn_err)

    def test_absent_protected_paths_allows(self) -> None:
        self.assertEqual(self.eval_cmd("echo hi", protected_paths_file=self.no_prot), ("allow", ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
