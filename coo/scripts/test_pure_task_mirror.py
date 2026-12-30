#!/usr/bin/env python3
"""Test suite for `pure-tasks.py mirror` (PR 4).

Zero external dependencies (Python 3 stdlib only). Never mutates the live
ledger; all write tests operate inside isolated temporary directories.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PURE_TASKS = REPO_ROOT / "coo/scripts/pure-tasks.py"


def _load_pure_tasks_module():
    spec = importlib.util.spec_from_file_location("pure_tasks_mirror_test_mod", PURE_TASKS)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {PURE_TASKS}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PURE_TASKS), *args],
        text=True,
        capture_output=True,
        timeout=30,
        env=env,
    )


def _write_jsonl(path: pathlib.Path, rows: list[dict], trailing_newline: bool = True) -> None:
    body = "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows)
    if trailing_newline and rows:
        body += "\n"
    path.write_bytes(body.encode("utf-8"))


def _init_git_repo(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    for cmd in (
        ["git", "-C", str(path), "init"],
        ["git", "-C", str(path), "config", "user.name", "Test Bot"],
        ["git", "-C", str(path), "config", "user.email", "test@example.invalid"],
    ):
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            raise AssertionError(f"git setup failed ({cmd}): {proc.stderr}")


def _git_commit_count(repo: pathlib.Path) -> int:
    proc = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "--count", "HEAD"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return 0
    return int(proc.stdout.strip())


def _git_last_subject(repo: pathlib.Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "log", "-1", "--format=%s"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git log failed: {proc.stderr}")
    return proc.stdout.strip()


class TestPureTaskMirror(unittest.TestCase):
    def test_mirror_redacts_secrets_headers_cookies_pem_ips_and_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tm-red-") as td:
            root = pathlib.Path(td)
            fake_home = root / "fakehome"
            fake_home.mkdir()
            ledger = root / "tasks.jsonl"
            dst = root / "mirror.jsonl"
            dst_no_home = root / "mirror-keep-home.jsonl"

            pem_begin = "-----BEGIN " + "PRIVATE KEY-----"
            pem_end = "-----END " + "PRIVATE KEY-----"
            pem_body = "MIIEvgIBADANBgkqhkiG9w0B"
            pem_pkcs8 = f"{pem_begin}\n{pem_body}\n{pem_end}"

            tok_gh = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWx"
            tok_ai = "AIza" + "SyDummyKey0123456789ABCDEF"
            auth_basic = "Authorization: Basic " + "dXNlcjpzdXBlcnNlY3JldA=="
            auth_digest = 'Authorization: Digest username="u", response="deadbeef123456"'
            auth_bearer = "Authorization: Bearer " + "eyJhbGciOiJIUzI1NiJ9.abcdef"
            auth_bot = "Authorization: Bot " + "BotSecretToken123456"
            auth_tok = "Authorization: Token " + "OpaqueTokenValue123456"
            cookie_hdr = "Cookie: sid=abc123; csrf=xyz789; pref=dark"
            set_cookie_hdr = "Set-Cookie: sess=secret999; Path=/; HttpOnly"
            api_kv = "api-key=" + "mySecretApiKey123"
            ptb_hook = "https://ptb.discord.com/api/" + "webhooks/111/PtbSecret_1"
            canary_hook = "https://canary.discord.com/api/" + "webhooks/222/CanarySecret_2"

            private_ips = [
                ".".join(("10", "0", "0", "1")),
                ".".join(("172", "16", "0", "1")),
                ".".join(("172", "31", "255", "254")),
                ".".join(("192", "168", "1", "42")),
                ".".join(("100", "64", "0", "1")),
                ".".join(("100", "127", "255", "255")),
            ]
            public_ips = ["8.8.8.8", "172.32.0.1", "100.63.255.255", "100.128.0.1"]

            why = "\n".join(
                [
                    auth_basic,
                    auth_digest,
                    auth_bearer,
                    auth_bot,
                    auth_tok,
                    cookie_hdr,
                    set_cookie_hdr,
                    api_kv,
                ]
            )
            note = " ".join(
                [
                    tok_gh,
                    tok_ai,
                    ptb_hook,
                    canary_hook,
                    "priv=" + ",".join(private_ips),
                    "pub=" + ",".join(public_ips),
                    f"path={fake_home}/.local/share/demo/tasks.jsonl",
                    f"sibling={fake_home}2/keep.txt",
                ]
            )
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-sec",
                        "title": pem_pkcs8,
                        "status": "backlog",
                        "repo": "r1",
                        "priority": "p1",
                        "depends_on": [],
                        "why": why,
                        "note": note,
                        "meta": {"nested": [f"host={private_ips[0]}", f"home={fake_home}/work"]},
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )

            env = os.environ.copy()
            env["HOME"] = str(fake_home)

            proc = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(dst),
                    "--redact-home",
                ],
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_bytes = dst.read_bytes()
            sha12 = hashlib.sha256(out_bytes).hexdigest()[:12]
            self.assertEqual(
                proc.stdout.strip(),
                f"MIRROR_OK changed=true lines=1 sha256={sha12} committed=false",
            )
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)

            text = out_bytes.decode("utf-8")
            self.assertTrue(text.endswith("\n"))
            for leak in (
                pem_body,
                "AbCdEfGhIjKlMnOpQrStUvWx",
                "SyDummyKey0123456789ABCDEF",
                "dXNlcjpzdXBlcnNlY3JldA==",
                "deadbeef123456",
                "eyJhbGciOiJIUzI1NiJ9.abcdef",
                "BotSecretToken123456",
                "OpaqueTokenValue123456",
                "abc123",
                "xyz789",
                "pref=dark",
                "secret999",
                "mySecretApiKey123",
                "PtbSecret_1",
                "CanarySecret_2",
                *private_ips,
            ):
                self.assertNotIn(leak, text, f"mirror leaked: {leak}")
            self.assertIn("[REDACTED:PRIVATE_KEY]", text)
            self.assertIn("[REDACTED_IP]", text)
            self.assertIn("[REDACTED]", text)
            for pub in public_ips:
                self.assertIn(pub, text, f"public/boundary IP should be preserved: {pub}")
            self.assertIn("path=~/.local/share/demo/tasks.jsonl", text)
            self.assertIn("home=~/work", text)
            self.assertIn(f"sibling={fake_home}2/keep.txt", text)
            self.assertNotIn(f"path={fake_home}", text)

            # Verify JSON line parses cleanly and without --redact-home HOME stays intact.
            parsed = json.loads(text.strip())
            self.assertEqual(parsed["id"], "t-sec")
            self.assertEqual(parsed["meta"]["nested"], ["host=[REDACTED_IP]", "home=~/work"])

            # Verify idempotence of redact() on Set-Cookie header.
            mod = _load_pure_tasks_module()
            r1 = mod.redact(set_cookie_hdr)
            self.assertEqual(mod.redact(r1), r1)

            proc_keep = _run_cli(
                ["mirror", "--ledger", str(ledger), "--dst", str(dst_no_home), "--json"],
                env=env,
            )
            self.assertEqual(proc_keep.returncode, 0, proc_keep.stderr)
            payload = json.loads(proc_keep.stdout)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["changed"])
            self.assertFalse(payload["committed"])
            self.assertEqual(payload["lines"], 1)
            self.assertEqual(len(payload["sha256"]), 64)
            keep_text = dst_no_home.read_text(encoding="utf-8")
            self.assertIn(f"path={fake_home}/.local/share/demo/tasks.jsonl", keep_text)

    def test_mirror_idempotent_sha256_skip_and_check_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-mirror-idem-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            dst = root / "nested" / "mirror.jsonl"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "Clean task",
                        "status": "backlog",
                        "repo": "r1",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )

            # --check-only on missing dst -> rc=1, no dir/file created.
            r_chk0 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--check-only"])
            self.assertEqual(r_chk0.returncode, 1, r_chk0.stdout + r_chk0.stderr)
            self.assertIn("changed=true", r_chk0.stdout)
            self.assertFalse(dst.exists())
            self.assertFalse(dst.parent.exists())

            # First mirror writes file.
            r_first = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst)])
            self.assertEqual(r_first.returncode, 0, r_first.stderr)
            self.assertIn("changed=true", r_first.stdout)
            st1 = dst.stat()

            # Second mirror skips rewrite completely.
            r_second = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst)])
            self.assertEqual(r_second.returncode, 0, r_second.stderr)
            self.assertIn("changed=false", r_second.stdout)
            st2 = dst.stat()
            self.assertEqual(st1.st_ino, st2.st_ino)
            self.assertEqual(st1.st_mtime_ns, st2.st_mtime_ns)

            # --check-only when synced -> rc=0, changed=false.
            r_chk1 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--check-only", "--json"])
            self.assertEqual(r_chk1.returncode, 0, r_chk1.stderr)
            p1 = json.loads(r_chk1.stdout)
            self.assertTrue(p1["ok"])
            self.assertFalse(p1["changed"])

            # Mutate dst to induce drift; --check-only returns rc=1 without overwriting.
            drifted_bytes = b'{"stale":true}\n'
            dst.write_bytes(drifted_bytes)
            r_chk2 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--check-only", "--json"])
            self.assertEqual(r_chk2.returncode, 1, r_chk2.stderr)
            p2 = json.loads(r_chk2.stdout)
            self.assertFalse(p2["ok"])
            self.assertTrue(p2["changed"])
            self.assertEqual(dst.read_bytes(), drifted_bytes)

    def _assert_fail_closed(self, proc: subprocess.CompletedProcess[str], msg: str = "") -> None:
        self.assertEqual(proc.returncode, 2, msg or (proc.stdout + proc.stderr))
        self.assertNotIn("invalid choice", proc.stderr, msg or proc.stderr)
        self.assertIn("error:", proc.stderr, msg or proc.stderr)

    def test_mirror_fail_closed_missing_corrupt_and_truncated_ledger(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-mirror-bad-") as td:
            root = pathlib.Path(td)
            dst = root / "mirror.jsonl"
            sentinel = b'{"sentinel":"keep"}\n'

            # Missing ledger -> rc=2.
            r_missing = _run_cli(["mirror", "--ledger", str(root / "missing.jsonl"), "--dst", str(dst)])
            self._assert_fail_closed(r_missing)
            self.assertFalse(dst.exists())

            dst.write_bytes(sentinel)
            cases = {
                "truncated_no_newline": json.dumps(
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "No nl",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ).encode("utf-8"),
                "invalid_json": b'{"op":"add","id":"t-1"\n',
                "dup_key": b'{"op":"add","op":"add","id":"t-1","title":"x","status":"backlog"}\n',
                "non_object": b'["not","an","object"]\n',
                "bad_utf8": b'{"op":"add","id":"t-1","title":"\xff"}\n',
                "unknown_op": b'{"op":"bogus","id":"t-1","title":"x","status":"backlog"}\n',
            }
            for name, payload in cases.items():
                with self.subTest(case=name):
                    led = root / f"{name}.jsonl"
                    led.write_bytes(payload)
                    proc = _run_cli(["mirror", "--ledger", str(led), "--dst", str(dst)])
                    self._assert_fail_closed(proc, f"{name}: {proc.stdout} {proc.stderr}")
                    self.assertEqual(dst.read_bytes(), sentinel, f"{name}: dst was modified")

    def test_mirror_fail_closed_symlink_and_fifo_ledger_and_dst(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-mirror-io-") as td:
            root = pathlib.Path(td)
            good_ledger = root / "good.jsonl"
            _write_jsonl(
                good_ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "ok",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            dst = root / "mirror.jsonl"

            # Symlink ledger -> rc=2.
            sym_ledger = root / "sym-ledger.jsonl"
            sym_ledger.symlink_to(good_ledger)
            r_sym_led = _run_cli(["mirror", "--ledger", str(sym_ledger), "--dst", str(dst)])
            self._assert_fail_closed(r_sym_led)
            self.assertFalse(dst.exists())

            # FIFO ledger -> rc=2 (must not block).
            fifo_ledger = root / "fifo-ledger.jsonl"
            os.mkfifo(fifo_ledger)
            r_fifo_led = _run_cli(["mirror", "--ledger", str(fifo_ledger), "--dst", str(dst)])
            self._assert_fail_closed(r_fifo_led)
            self.assertFalse(dst.exists())

            # Symlink dst -> rc=2, target untouched.
            target = root / "target.jsonl"
            target.write_bytes(b"original\n")
            sym_dst = root / "sym-dst.jsonl"
            sym_dst.symlink_to(target)
            r_sym_dst = _run_cli(["mirror", "--ledger", str(good_ledger), "--dst", str(sym_dst)])
            self._assert_fail_closed(r_sym_dst)
            self.assertEqual(target.read_bytes(), b"original\n")

            # FIFO dst -> rc=2.
            fifo_dst = root / "fifo-dst.jsonl"
            os.mkfifo(fifo_dst)
            r_fifo_dst = _run_cli(["mirror", "--ledger", str(good_ledger), "--dst", str(fifo_dst)])
            self._assert_fail_closed(r_fifo_dst)

            # Directory dst -> rc=2.
            dir_dst = root / "dir-dst"
            dir_dst.mkdir()
            r_dir_dst = _run_cli(["mirror", "--ledger", str(good_ledger), "--dst", str(dir_dst)])
            self._assert_fail_closed(r_dir_dst)

            # Symlink parent dir of dst -> rc=2.
            real_parent = root / "real-parent"
            real_parent.mkdir()
            sym_parent = root / "sym-parent"
            sym_parent.symlink_to(real_parent)
            r_sym_parent = _run_cli(
                ["mirror", "--ledger", str(good_ledger), "--dst", str(sym_parent / "mirror.jsonl")]
            )
            self._assert_fail_closed(r_sym_parent)
            self.assertFalse((real_parent / "mirror.jsonl").exists())

    def test_mirror_fail_closed_post_scan_leak_abort(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-mirror-leak-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            dst = root / "mirror.jsonl"
            sentinel = b'{"keep":1}\n'
            dst.write_bytes(sentinel)
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "Normal title",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )

            # 1) Monkeypatched post-scan leak abort.
            mod = _load_pure_tasks_module()
            args = mod.build_parser().parse_args(["mirror", "--ledger", str(ledger), "--dst", str(dst)])
            with mock.patch.object(mod, "_find_mirror_leak", return_value="synthetic_leak"):
                rc = mod.cmd_mirror(args)
            self.assertEqual(rc, 2)
            self.assertEqual(dst.read_bytes(), sentinel)
            leftovers = [p.name for p in root.iterdir() if ".tmp." in p.name]
            self.assertEqual(leftovers, [])

            # 2) Truncated PEM header (no END footer) fails closed via post-scan.
            pem_begin = "-----BEGIN " + "PRIVATE KEY-----"
            bad_ledger = root / "trunc-pem.jsonl"
            _write_jsonl(
                bad_ledger,
                [
                    {
                        "op": "add",
                        "id": "t-pem",
                        "title": f"dangling {pem_begin} MIIEvg",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            r_pem = _run_cli(["mirror", "--ledger", str(bad_ledger), "--dst", str(dst)])
            self._assert_fail_closed(r_pem, r_pem.stdout + r_pem.stderr)
            self.assertEqual(dst.read_bytes(), sentinel)

    def test_mirror_commit_and_escape_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-task-mirror-git-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            repo = root / "repo"
            _init_git_repo(repo)
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "Mirror v1",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )

            # Mutually exclusive --check-only + --commit -> rc=2.
            r_combo = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(repo / "tasks.jsonl"),
                    "--check-only",
                    "--commit",
                ]
            )
            self._assert_fail_closed(r_combo)
            self.assertFalse((repo / "tasks.jsonl").exists())

            # First --commit creates exactly 1 commit.
            dst = repo / "snapshots" / "tasks.jsonl"
            r1 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--commit"])
            self.assertEqual(r1.returncode, 0, r1.stderr)
            sha12 = hashlib.sha256(dst.read_bytes()).hexdigest()[:12]
            self.assertEqual(
                r1.stdout.strip(),
                f"MIRROR_OK changed=true lines=1 sha256={sha12} committed=true",
            )
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
            self.assertEqual(_git_commit_count(repo), 1)
            self.assertEqual(_git_last_subject(repo), f"chore(tasks): mirror snapshot {sha12}")

            # Repeat with no change -> 0 new commits.
            r2 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--commit"])
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(
                r2.stdout.strip(),
                f"MIRROR_OK changed=false lines=1 sha256={sha12} committed=false",
            )
            self.assertEqual(_git_commit_count(repo), 1)

            # Explicit --repo-dir with escaping --dst (via ..) -> rc=2, no write, no commit.
            outside = root / "outside.jsonl"
            escape_dst = repo / ".." / "outside.jsonl"
            r_esc = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(escape_dst),
                    "--repo-dir",
                    str(repo),
                    "--commit",
                ]
            )
            self._assert_fail_closed(r_esc, r_esc.stdout + r_esc.stderr)
            self.assertFalse(outside.exists())
            self.assertEqual(_git_commit_count(repo), 1)

            # Symlink dir inside repo escaping outside -> rc=2, no write, no commit.
            ext_dir = root / "ext"
            ext_dir.mkdir()
            (repo / "linkdir").symlink_to(ext_dir)
            r_sym_esc = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(repo / "linkdir" / "tasks.jsonl"),
                    "--repo-dir",
                    str(repo),
                    "--commit",
                ]
            )
            self._assert_fail_closed(r_sym_esc, r_sym_esc.stdout + r_sym_esc.stderr)
            self.assertFalse((ext_dir / "tasks.jsonl").exists())
            self.assertEqual(_git_commit_count(repo), 1)

            # --commit outside any git repo -> rc=2, no write.
            no_git = root / "no-git"
            no_git.mkdir()
            r_nogit = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(no_git / "tasks.jsonl"),
                    "--commit",
                ]
            )
            self._assert_fail_closed(r_nogit)
            self.assertFalse((no_git / "tasks.jsonl").exists())

    def test_mirror_smoke_real_live_ledger_read_only(self) -> None:
        live = pathlib.Path.home() / ".local/share/chief/tasks.jsonl"
        if not live.is_file():
            self.skipTest("live ledger not present")
        st_before = live.stat()
        with tempfile.TemporaryDirectory(prefix="pure-task-mirror-smoke-") as td:
            dst = pathlib.Path(td) / "tasks.mirror.jsonl"
            r_chk0 = _run_cli(
                ["mirror", "--ledger", str(live), "--dst", str(dst), "--redact-home", "--check-only"]
            )
            self.assertEqual(r_chk0.returncode, 1, r_chk0.stdout + r_chk0.stderr)
            self.assertFalse(dst.exists())

            r_write = _run_cli(
                ["mirror", "--ledger", str(live), "--dst", str(dst), "--redact-home", "--json"]
            )
            self.assertEqual(r_write.returncode, 0, r_write.stderr)
            payload = json.loads(r_write.stdout)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["changed"])
            self.assertGreater(payload["lines"], 0)
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)

            r_chk1 = _run_cli(
                ["mirror", "--ledger", str(live), "--dst", str(dst), "--redact-home", "--check-only"]
            )
            self.assertEqual(r_chk1.returncode, 0, r_chk1.stdout + r_chk1.stderr)
            self.assertIn("changed=false", r_chk1.stdout)

        st_after = live.stat()
        self.assertEqual(st_before.st_size, st_after.st_size)
        self.assertEqual(st_before.st_mtime_ns, st_after.st_mtime_ns)

    def test_mirror_review_symlink_dotdot_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tm-r2-esc-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "Escape probe",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            repo = root / "repo"
            _init_git_repo(repo)
            outside = root / "outside"
            deep = outside / "deep"
            deep.mkdir(parents=True)
            (repo / "sub").symlink_to(deep)

            escape_dst = repo / "sub" / ".." / "escaped.jsonl"
            r_esc = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(escape_dst),
                    "--repo-dir",
                    str(repo),
                    "--commit",
                ]
            )
            self._assert_fail_closed(r_esc, r_esc.stdout + r_esc.stderr)
            self.assertFalse((outside / "escaped.jsonl").exists())
            self.assertFalse((repo / "escaped.jsonl").exists())
            self.assertEqual(_git_commit_count(repo), 0)

    def test_mirror_review_multiline_values_ok_and_dict_key_leak_aborts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tm-r2-ml-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            dst = root / "mirror.jsonl"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-ml",
                        "title": "Multiline values",
                        "status": "backlog",
                        "why": "https://example.com/a?key=abc\ndef",
                        "note": "token=abcdef123\ndef\nSet-Cookie: \nnextline",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            r_ok = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst)])
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            parsed = json.loads(dst.read_text(encoding="utf-8").strip())
            self.assertEqual(parsed["why"], "https://example.com/a?key=[REDACTED]\ndef")
            self.assertIn("token=[REDACTED]\ndef", parsed["note"])
            self.assertIn("Set-Cookie: \n[REDACTED]", parsed["note"])

            # Verify direct leak in a JSON dict key fails closed without overwriting dst.
            sentinel = dst.read_bytes()
            leak_key = ".".join(("10", "20", "30", "40"))
            key_ledger = root / "key-leak.jsonl"
            _write_jsonl(
                key_ledger,
                [
                    {
                        "op": "add",
                        "id": "t-key",
                        "title": "Key leak",
                        "status": "backlog",
                        "meta": {leak_key: "val"},
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            r_key = _run_cli(["mirror", "--ledger", str(key_ledger), "--dst", str(dst)])
            self._assert_fail_closed(r_key, r_key.stdout + r_key.stderr)
            self.assertEqual(dst.read_bytes(), sentinel)

            # Verify redact() idempotence on ?key=[REDACTED] followed by non-whitespace.
            mod = _load_pure_tasks_module()
            sample_q = "https://example.com?key=[REDACTED]\\ndef"
            self.assertEqual(mod.redact(sample_q), sample_q)

    def test_mirror_review_commit_restoring_drifted_file_to_head(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tm-r2-restore-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            repo = root / "repo"
            _init_git_repo(repo)
            dst = repo / "tasks.jsonl"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "Snapshot v1",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            r1 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--commit"])
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            self.assertIn("committed=true", r1.stdout)
            self.assertEqual(_git_commit_count(repo), 1)
            expected = dst.read_bytes()

            # Drift working tree only; mirror restores HEAD content without failing or adding commit.
            dst.write_bytes(b'{"drifted":true}\n')
            r2 = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst), "--commit"])
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            self.assertIn("changed=true", r2.stdout)
            self.assertIn("committed=false", r2.stdout)
            self.assertEqual(dst.read_bytes(), expected)
            self.assertEqual(_git_commit_count(repo), 1)

    def test_mirror_review_git_dir_target_sym_repo_and_sym_ancestor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tm-r2-anc-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-1",
                        "title": "Ancestor probe",
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            repo = root / "repo"
            _init_git_repo(repo)

            # 1) <repo>/.git/tasks.jsonl rejected rc=2.
            r_gitdir = _run_cli(
                ["mirror", "--ledger", str(ledger), "--dst", str(repo / ".git" / "tasks.jsonl"), "--commit"]
            )
            self._assert_fail_closed(r_gitdir, r_gitdir.stdout + r_gitdir.stderr)
            self.assertFalse((repo / ".git" / "tasks.jsonl").exists())

            # 2) Auto-discovered symlink repo rejected rc=2 (even when subdir doesn't exist yet).
            sym_repo = root / "sym-repo"
            sym_repo.symlink_to(repo)
            r_symrepo = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(sym_repo / "new_sub" / "tasks.jsonl"),
                    "--commit",
                ]
            )
            self._assert_fail_closed(r_symrepo, r_symrepo.stdout + r_symrepo.stderr)
            self.assertFalse((repo / "new_sub").exists())

            # 3) sym_parent/new_subdir/tasks.jsonl rejected rc=2 without creating dir.
            real_parent = root / "real-parent"
            real_parent.mkdir()
            sym_parent = root / "sym-parent"
            sym_parent.symlink_to(real_parent)
            r_symanc = _run_cli(
                [
                    "mirror",
                    "--ledger",
                    str(ledger),
                    "--dst",
                    str(sym_parent / "new_subdir" / "tasks.jsonl"),
                ]
            )
            self._assert_fail_closed(r_symanc, r_symanc.stdout + r_symanc.stderr)
            self.assertFalse((real_parent / "new_subdir").exists())

    def test_mirror_preserves_unicode_line_separators(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pure-tm-r3-sep-") as td:
            root = pathlib.Path(td)
            ledger = root / "tasks.jsonl"
            dst = root / "mirror.jsonl"
            sample = "a\u2028b\u2029c\u0085d"
            _write_jsonl(
                ledger,
                [
                    {
                        "op": "add",
                        "id": "t-sep",
                        "title": sample,
                        "status": "backlog",
                        "ts": "2026-12-30T00:00:00Z",
                    }
                ],
            )
            proc = _run_cli(["mirror", "--ledger", str(ledger), "--dst", str(dst)])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("lines=1", proc.stdout)
            parsed = json.loads(dst.read_text(encoding="utf-8").strip())
            self.assertEqual(parsed["title"], sample)


if __name__ == "__main__":
    unittest.main()
