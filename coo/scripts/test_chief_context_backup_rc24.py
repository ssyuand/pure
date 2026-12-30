#!/usr/bin/env python3
"""Regression tests for rsync rc=24 handling and undelivered exclude in Python chief-context-backup."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO / "coo" / "bin" / "chief-context-backup"
EXPECTED_EXCLUDE = "/.system_generated/messages/undelivered/"


def _synth_sk() -> str:
    return "".join(("sk", "-", "testSecretToken1234567890abcd"))


def _synth_sk_short() -> str:
    return "".join(("sk", "-", "crossing239SecretValue987654"))


def _synth_aiza() -> str:
    return "".join(("AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6q"))


def _synth_gh_pat() -> str:
    return "".join(("github", "_pat_", "11ABCDEFG0123456789_abcdefghij"))


def _synth_bearer_b64() -> str:
    return "".join(("abc+def/", "ghi=jkl+mno/", "pqr=="))


def _synth_generic(tag: str) -> str:
    return f"val_{tag}_9876543210"


def _synth_b64_cred() -> str:
    return "".join(("dXNlcj", "pwYXNz", "d29yZA=="))


def _create_source_tree(home_dir: pathlib.Path, conv_id: str) -> None:
    ag_dir = home_dir / ".gemini" / "antigravity-cli"
    brain = ag_dir / "brain" / conv_id
    asst_dir = home_dir / ".local" / "state" / "assistant"
    (ag_dir / "conversations").mkdir(parents=True)
    (brain / ".system_generated" / "logs").mkdir(parents=True)
    (brain / ".system_generated" / "messages" / "delivered").mkdir(parents=True)
    (brain / ".system_generated" / "messages" / "undelivered").mkdir(parents=True)
    (brain / "artifacts" / ".system_generated" / "messages" / "undelivered").mkdir(parents=True)
    asst_dir.mkdir(parents=True)

    (brain / ".system_generated" / "logs" / "transcript.jsonl").write_text('{"turn":1}\n', encoding="utf-8")
    (brain / ".system_generated" / "messages" / "history.jsonl").write_text('{"msg":"keep"}\n', encoding="utf-8")
    (brain / ".system_generated" / "messages" / "delivered" / "done.json").write_text('{"ok":true}\n', encoding="utf-8")
    (brain / ".system_generated" / "messages" / "undelivered" / "ephemeral.json").write_text(
        '{"ephemeral":true}\n', encoding="utf-8"
    )
    (brain / "artifacts" / ".system_generated" / "messages" / "undelivered" / "keep.json").write_text(
        '{"keep":true}\n', encoding="utf-8"
    )
    (asst_dir / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")

    conn = sqlite3.connect(str(ag_dir / "conversations" / f"{conv_id}.db"))
    try:
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, body TEXT);")
        conn.execute("INSERT INTO msgs (body) VALUES ('hello');")
        conn.commit()
    finally:
        conn.close()

    sconn = sqlite3.connect(str(ag_dir / "conversation_summaries.db"))
    try:
        sconn.execute("CREATE TABLE summaries (k TEXT, v TEXT);")
        sconn.execute("INSERT INTO summaries VALUES ('a', 'b');")
        sconn.commit()
    finally:
        sconn.close()


def _write_fake_rsync_shim(shim_dir: pathlib.Path) -> pathlib.Path:
    shim_dir.mkdir(parents=True, exist_ok=True)
    shim = shim_dir / "rsync"
    shim.write_text(
        """#!/bin/sh
set -eu
if [ -n "${FAKE_RSYNC_LOG:-}" ]; then
  printf '%s\\n' '---CALL---' >> "$FAKE_RSYNC_LOG"
  for a in "$@"; do
    printf '%s\\n' "$a" >> "$FAKE_RSYNC_LOG"
  done
fi

args_joined="$*"
target_match=1
if [ -n "${FAKE_RSYNC_MATCH:-}" ]; then
  case "$args_joined" in
    *"$FAKE_RSYNC_MATCH"*) target_match=1 ;;
    *) target_match=0 ;;
  esac
fi

rc=0
if [ "$target_match" -eq 1 ] && [ -n "${FAKE_RSYNC_RC:-}" ]; then
  rc="$FAKE_RSYNC_RC"
fi

src=""
dst=""
for a in "$@"; do
  src="$dst"
  dst="$a"
done

if [ "$rc" -eq 0 ] || [ "$rc" -eq 24 ]; then
  if [ -d "$src" ] && [ -d "$dst" ]; then
    cp -Rp "$src". "$dst" 2>/dev/null || true
  fi
fi

if [ "$rc" -ne 0 ] && [ -n "${FAKE_RSYNC_STDERR:-}" ]; then
  printf '%s\\n' "$FAKE_RSYNC_STDERR" >&2
fi
exit "$rc"
""",
        encoding="utf-8",
    )
    shim.chmod(0o755)
    return shim


def _parse_shim_calls(log_path: pathlib.Path) -> list[list[str]]:
    calls: list[list[str]] = []
    cur: list[str] | None = None
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if line == "---CALL---":
            if cur is not None:
                calls.append(cur)
            cur = []
        elif cur is not None:
            cur.append(line)
    if cur is not None:
        calls.append(cur)
    return calls


def _has_exact_undelivered_exclude(args: list[str]) -> bool:
    for i in range(len(args) - 1):
        if args[i] == "--exclude" and args[i + 1] == EXPECTED_EXCLUDE:
            return True
    return any(a == f"--exclude={EXPECTED_EXCLUDE}" for a in args)


def _base_env(home_dir: pathlib.Path, shim_dir: pathlib.Path | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k != "CHIEF_CONV_ID" and not k.startswith("CHIEF_BACKUP_")
    }
    env["HOME"] = str(home_dir)
    if shim_dir is not None:
        env["PATH"] = f"{shim_dir}:{env.get('PATH', '')}"
    return env


def _run_rc24(conv_id: str, fake_err: str) -> tuple[str, str, dict, dict]:
    with tempfile.TemporaryDirectory(prefix="ccb-rc24-case-") as td:
        root = pathlib.Path(td)
        home = root / "home"
        dest = root / "dest"
        shim_dir = root / "bin"
        _create_source_tree(home, conv_id)
        _write_fake_rsync_shim(shim_dir)

        env = _base_env(home, shim_dir)
        env["FAKE_RSYNC_MATCH"] = f"/brain/{conv_id}"
        env["FAKE_RSYNC_RC"] = "24"
        env["FAKE_RSYNC_STDERR"] = fake_err
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--conv-id", conv_id, "--dest", str(dest), "--no-remote"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        manifest = json.loads((dest / "latest" / "manifest.json").read_text(encoding="utf-8"))
        status = json.loads((dest / "last_status.json").read_text(encoding="utf-8"))
        return proc.stdout, proc.stderr, manifest, status


class TestChiefContextBackupRsyncRc24(unittest.TestCase):
    def test_backup_passes_exact_undelivered_exclude_and_clean_rc0_has_no_warnings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ccb-rc24-ok-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            dest = root / "dest"
            shim_dir = root / "bin"
            log_path = root / "rsync.log"
            conv_id = "py-rc24-conv-0001"
            _create_source_tree(home, conv_id)
            _write_fake_rsync_shim(shim_dir)

            env = _base_env(home, shim_dir)
            env["FAKE_RSYNC_LOG"] = str(log_path)
            env["FAKE_RSYNC_RC"] = "0"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--conv-id", conv_id, "--dest", str(dest), "--no-remote"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")

            calls = _parse_shim_calls(log_path)
            brain_call = next(
                (c for c in calls if any(f"/brain/{conv_id}" in a for a in c)),
                None,
            )
            self.assertIsNotNone(brain_call, f"missing brain rsync call in {calls}")
            assert brain_call is not None
            self.assertTrue(
                _has_exact_undelivered_exclude(brain_call),
                f"brain rsync must pass exact --exclude {EXPECTED_EXCLUDE}, got {brain_call}",
            )

            manifest = json.loads((dest / "latest" / "manifest.json").read_text(encoding="utf-8"))
            status = json.loads((dest / "last_status.json").read_text(encoding="utf-8"))
            self.assertIs(manifest.get("vanished_files"), False)
            self.assertEqual(manifest.get("warnings"), [])
            self.assertIs(status.get("vanished_files"), False)
            self.assertEqual(status.get("warnings"), [])

    def test_backup_rc24_succeeds_logs_redacted_warning_and_records_status(self) -> None:
        secret = _synth_sk()
        fake_err = f'file has vanished: ".system_generated/messages/undelivered/tmp-1" token={secret}'
        stdout, stderr, manifest, status = _run_rc24("py-rc24-warn-0002", fake_err)
        self.assertIn("WARN", stdout)
        self.assertIn("24", stdout)
        self.assertIn("vanished", stdout.lower())
        self.assertNotIn(secret, stdout)
        self.assertNotIn(secret, stderr)
        self.assertIn("[REDACTED]", stdout)

        for label, payload in (("manifest.json", manifest), ("last_status.json", status)):
            self.assertIs(payload.get("vanished_files"), True, f"{label}={payload}")
            warnings = payload.get("warnings")
            self.assertIsInstance(warnings, list, f"{label}={payload}")
            assert isinstance(warnings, list)
            self.assertTrue(any("24" in w for w in warnings), f"{label}={payload}")
            self.assertNotIn(secret, json.dumps(payload))

    def test_backup_rc24_redacts_embedded_kv_bearer_headers_pat_and_private_ips(self) -> None:
        sk = _synth_sk()
        aiza = _synth_aiza()
        pat = _synth_gh_pat()
        bearer = _synth_bearer_b64()
        kv_url = _synth_generic("urlkey")
        kv_path = _synth_generic("pathkey")
        kv_spaced = _synth_generic("spaced")
        kv_secret = _synth_generic("sec")
        kv_auth = _synth_generic("authval")
        kv_cookie = _synth_generic("ckval")
        kv_setcookie = _synth_generic("sckval")
        kv_apikey = _synth_generic("akval")
        kv_xapikey = _synth_generic("xakval")

        cases = [
            (
                "path-paren-url-embedded",
                f'path="/tmp/{sk}" ({aiza}) https://example.invalid/x?api_key={kv_url}&ok=1 dir/token={kv_path}',
                [sk, aiza, kv_url, kv_path],
                ["ok=1"],
            ),
            (
                "spaced-kv-and-bearer",
                f'token: {kv_spaced} secret: {kv_secret} "Bearer {bearer}"',
                [kv_spaced, kv_secret, bearer, "abc+def/"],
                [],
            ),
            (
                "headers-and-pat",
                f"authorization: {kv_auth} cookie: {kv_cookie} set-cookie: {kv_setcookie} api-key={kv_apikey} x-api-key: {kv_xapikey} {pat}",
                [kv_auth, kv_cookie, kv_setcookie, kv_apikey, kv_xapikey, pat],
                [],
            ),
            (
                "auth-two-token-schemes",
                (
                    f"authorization: Basic {_synth_b64_cred()} "
                    f"authorization: Bot {_synth_generic('bottok')} "
                    f"authorization: Token {_synth_generic('tokval')} "
                    f"authorization: Bearer {''.join(('s','h','o','r','t'))} ok=1"
                ),
                [
                    _synth_b64_cred(),
                    _synth_generic("bottok"),
                    _synth_generic("tokval"),
                    "".join(("s", "h", "o", "r", "t")),
                ],
                ["Basic [REDACTED]", "ok=1"],
            ),
            (
                "auth-multiparam-schemes",
                (
                    f'authorization: Digest username="{_synth_generic("diguser")}", '
                    f'response="{_synth_generic("digresp")}" '
                    f"authorization: AWS4-HMAC-SHA256 Credential={_synth_generic('awscred')}, "
                    f"Signature={_synth_generic('awssig')} ok=1"
                ),
                [
                    _synth_generic("diguser"),
                    _synth_generic("digresp"),
                    _synth_generic("awscred"),
                    _synth_generic("awssig"),
                ],
                ["Digest [REDACTED]", "AWS4-HMAC-SHA256 [REDACTED]", "ok=1"],
            ),
            (
                "cookie-chain-vs-set-cookie",
                (
                    f"cookie: a={_synth_generic('ck1')}; session={_synth_generic('ck2')}; "
                    f"theme={_synth_generic('ck3')} "
                    f"set-cookie: sid={_synth_generic('sck')}; Path=/ ok=1"
                ),
                [
                    _synth_generic("ck1"),
                    _synth_generic("ck2"),
                    _synth_generic("ck3"),
                    _synth_generic("sck"),
                ],
                ["Path=/", "ok=1"],
            ),
            (
                "prefixed-kv-keys",
                (
                    f"access_token={_synth_generic('acc')} "
                    f"client_secret={_synth_generic('cli')} "
                    f"db_password={_synth_generic('dbp')} "
                    f"auth_token={_synth_generic('autht')} "
                    f"refresh_token={_synth_generic('reft')} ok=1"
                ),
                [
                    _synth_generic("acc"),
                    _synth_generic("cli"),
                    _synth_generic("dbp"),
                    _synth_generic("autht"),
                    _synth_generic("reft"),
                ],
                ["ok=1"],
            ),
            (
                "private-cgnat-ipv4-and-negatives",
                (
                    f"priv={'.'.join(('10','1','2','3'))},{'.'.join(('172','16','0','5'))},"
                    f"{'.'.join(('172','31','255','254'))},{'.'.join(('192','168','1','50'))},"
                    f"{'.'.join(('100','64','0','1'))},{'.'.join(('100','127','255','254'))} "
                    f"pub=8.8.8.8,172.32.0.1,172.15.0.1,100.63.0.1,100.128.0.1 "
                    f"bad={'.'.join(('10','999','1','1'))},{'.'.join(('10','5','6','7','8'))} "
                    "word=disk-1234567890123456789"
                ),
                [
                    ".".join(("10", "1", "2", "3")),
                    ".".join(("172", "16", "0", "5")),
                    ".".join(("172", "31", "255", "254")),
                    ".".join(("192", "168", "1", "50")),
                    ".".join(("100", "64", "0", "1")),
                    ".".join(("100", "127", "255", "254")),
                ],
                [
                    "8.8.8.8",
                    "172.32.0.1",
                    "172.15.0.1",
                    "100.63.0.1",
                    "100.128.0.1",
                    ".".join(("10", "999", "1", "1")),
                    ".".join(("10", "5", "6", "7", "8")),
                    "disk-1234567890123456789",
                ],
            ),
        ]

        for idx, (tag, fake_err, must_hide, must_keep) in enumerate(cases):
            with self.subTest(case=tag):
                stdout, stderr, manifest, status = _run_rc24(f"py-rc24-red-{idx}", fake_err)
                warn_m = manifest["warnings"][0]
                warn_s = status["warnings"][0]
                for needle in must_hide:
                    self.assertNotIn(needle, stdout, f"{tag}: {stdout}")
                    self.assertNotIn(needle, stderr, f"{tag}: {stderr}")
                    self.assertNotIn(needle, warn_m, f"{tag}: {warn_m}")
                    self.assertNotIn(needle, warn_s, f"{tag}: {warn_s}")
                self.assertIn("[REDACTED]", warn_m)
                for keep in must_keep:
                    self.assertIn(keep, warn_m, f"{tag}: {warn_m}")

    def test_backup_rc24_redacts_before_utf8_240_char_truncation(self) -> None:
        secret = _synth_sk_short()
        _, _, manifest_u, _ = _run_rc24("py-rc24-utf8", "語" * 260)
        warn_u = manifest_u["warnings"][0]
        body_u = warn_u.split(": ", 1)[1]
        self.assertLessEqual(len(body_u), 240)
        self.assertTrue(body_u.endswith("..."), body_u)

        cross_err = f"{'a' * 229} {secret}"
        partial_prefix = secret[:8]
        stdout_c, _, manifest_c, status_c = _run_rc24("py-rc24-cross", cross_err)
        for text in (stdout_c, manifest_c["warnings"][0], status_c["warnings"][0]):
            self.assertNotIn(secret, text)
            self.assertNotIn(partial_prefix, text)
            self.assertIn("[REDACTED]", text)

    def test_backup_non_24_rsync_errors_still_fail_hard(self) -> None:
        for rc in ("23", "1", "12"):
            with self.subTest(rc=rc), tempfile.TemporaryDirectory(prefix=f"ccb-rc{rc}-") as td:
                root = pathlib.Path(td)
                home = root / "home"
                dest = root / "dest"
                shim_dir = root / "bin"
                conv_id = "py-rc24-fail-0003"
                _create_source_tree(home, conv_id)
                _write_fake_rsync_shim(shim_dir)

                env = _base_env(home, shim_dir)
                env["FAKE_RSYNC_MATCH"] = f"/brain/{conv_id}"
                env["FAKE_RSYNC_RC"] = rc
                env["FAKE_RSYNC_STDERR"] = f"rsync error: simulated failure (code {rc})"
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT_PATH), "--conv-id", conv_id, "--dest", str(dest), "--no-remote"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(proc.returncode, 0, f"rc={rc} must fail hard")
                self.assertIn(f"rsync failed ({rc})", proc.stderr)
                self.assertFalse((dest / "latest").exists())
                leftover = [
                    p.name for p in (dest / "snapshots").iterdir() if p.name.startswith(".staging-")
                ]
                self.assertEqual(leftover, [])

    def test_restore_still_fails_hard_on_rsync_rc24(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ccb-restore-rc24-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            dest = root / "dest"
            target_root = root / "restore-target"
            shim_dir = root / "bin"
            conv_id = "py-rc24-restore-0004"
            _create_source_tree(home, conv_id)
            _write_fake_rsync_shim(shim_dir)

            env_bak = _base_env(home, shim_dir)
            env_bak["FAKE_RSYNC_RC"] = "0"
            bak = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--conv-id", conv_id, "--dest", str(dest), "--no-remote"],
                env=env_bak,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(bak.returncode, 0, bak.stderr)

            env_rst = _base_env(home, shim_dir)
            env_rst["FAKE_RSYNC_MATCH"] = str(target_root)
            env_rst["FAKE_RSYNC_RC"] = "24"
            env_rst["FAKE_RSYNC_STDERR"] = "vanished file in snapshot"
            rst = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--dest",
                    str(dest),
                    "--restore",
                    "latest",
                    "--target-root",
                    str(target_root),
                ],
                env=env_rst,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(rst.returncode, 0, "restore must fail hard on rsync rc=24")

    def test_real_rsync_excludes_only_root_undelivered_dir(self) -> None:
        if shutil.which("rsync") is None:
            self.skipTest("rsync not installed")
        with tempfile.TemporaryDirectory(prefix="ccb-rc24-real-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            dest = root / "dest"
            conv_id = "py-rc24-real-0005"
            _create_source_tree(home, conv_id)

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--conv-id", conv_id, "--dest", str(dest), "--no-remote"],
                env=_base_env(home),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            snap_brain = dest / "latest" / "brain" / conv_id
            self.assertFalse((snap_brain / ".system_generated" / "messages" / "undelivered").exists())
            self.assertTrue((snap_brain / ".system_generated" / "messages" / "history.jsonl").is_file())
            self.assertTrue((snap_brain / ".system_generated" / "messages" / "delivered" / "done.json").is_file())
            self.assertTrue((snap_brain / ".system_generated" / "logs" / "transcript.jsonl").is_file())
            self.assertTrue(
                (snap_brain / "artifacts" / ".system_generated" / "messages" / "undelivered" / "keep.json").is_file()
            )
            self.assertTrue((dest / "latest" / "db" / f"{conv_id}.db").is_file())
            self.assertTrue((dest / "latest" / "assistant" / "MEMORY.md").is_file())


if __name__ == "__main__":
    unittest.main()
