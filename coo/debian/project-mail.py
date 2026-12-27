#!/usr/bin/env python3
"""Minimal cross-project plain-text JSONL mailbox CLI.

Stores per-project mailboxes under ~/.local/share/chief/mail/<project>/inbox.jsonl
with strict permissions (0700 dirs, 0600 files), symlink rejection, exclusive
fcntl.flock locking, and atomic temp-file replacement. Stdlib only.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REQUIRED_FIELDS = ("id", "ts", "from", "to", "body", "status")
VALID_STATUSES = frozenset({"unread", "read"})
DEFAULT_BASE_DIR = Path.home() / ".local" / "share" / "chief" / "mail"
DEFAULT_SENDER = "unknown"
ENV_BASE_DIR = "PROJECT_MAIL_DIR"


class MailError(Exception):
    """Expected CLI error reported cleanly to stderr with exit code 1."""


def get_base_dir() -> Path:
    override = os.environ.get(ENV_BASE_DIR)
    if override:
        return Path(override).expanduser()
    return DEFAULT_BASE_DIR


def validate_slug(value: str, label: str = "project") -> str:
    if not value or value in {".", ".."} or not SLUG_RE.fullmatch(value):
        raise MailError(
            f"invalid {label} slug {value!r}: must match [A-Za-z0-9._-]+ and not be '.' or '..'"
        )
    return value


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_msg_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(4)}"


def _reject_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise MailError(f"refusing symlink for {label}: {path}")


def _ensure_private_dir(path: Path, *, chmod_parent_chief: bool = False) -> None:
    _reject_symlink(path, "directory")
    if chmod_parent_chief:
        chief_dir = path.parent
        _reject_symlink(chief_dir, "chief directory")
        chief_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(chief_dir, 0o700)
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if not path.is_dir():
        raise MailError(f"not a directory: {path}")
    os.chmod(path, 0o700)


def _project_paths(base_dir: Path, project: str) -> tuple[Path, Path, Path]:
    slug = validate_slug(project, "project")
    _reject_symlink(base_dir, "base directory")
    proj_dir = base_dir / slug
    _reject_symlink(proj_dir, "project directory")
    # Defense in depth: ensure direct child once base_dir exists.
    if base_dir.exists():
        resolved_base = base_dir.resolve(strict=False)
        resolved_proj = proj_dir.resolve(strict=False)
        if resolved_proj.parent != resolved_base:
            raise MailError(f"path escapes base directory: {slug!r}")
    inbox_path = proj_dir / "inbox.jsonl"
    lock_path = proj_dir / ".lock"
    _reject_symlink(inbox_path, "inbox file")
    _reject_symlink(lock_path, "lock file")
    return proj_dir, inbox_path, lock_path


@contextlib.contextmanager
def _project_lock(lock_path: Path) -> Iterator[None]:
    _reject_symlink(lock_path, "lock file")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _validate_record(obj: Any, inbox_path: Path, line_no: int) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise MailError(f"corrupted mailbox {inbox_path}:{line_no}: expected JSON object")
    missing = [k for k in REQUIRED_FIELDS if k not in obj]
    if missing:
        raise MailError(
            f"corrupted mailbox {inbox_path}:{line_no}: missing fields {','.join(missing)}"
        )
    for k in ("id", "ts", "from", "to", "body", "status"):
        if not isinstance(obj[k], str):
            raise MailError(
                f"corrupted mailbox {inbox_path}:{line_no}: field {k!r} must be string"
            )
    if not obj["id"]:
        raise MailError(f"corrupted mailbox {inbox_path}:{line_no}: empty 'id'")
    if obj["status"] not in VALID_STATUSES:
        raise MailError(
            f"corrupted mailbox {inbox_path}:{line_no}: invalid status {obj['status']!r}"
        )
    return obj


def read_messages(inbox_path: Path) -> list[dict[str, Any]]:
    _reject_symlink(inbox_path, "inbox file")
    if not inbox_path.exists():
        return []
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(inbox_path), flags)
    except OSError as exc:
        raise MailError(f"cannot open mailbox {inbox_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise MailError(f"not a regular file: {inbox_path}")
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as fh:
            raw = fh.read()
    finally:
        os.close(fd)

    lines = raw.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            raise MailError(f"corrupted mailbox {inbox_path}:{line_no}: unexpected blank line")
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise MailError(f"corrupted mailbox {inbox_path}:{line_no}: {exc.msg}") from exc
        records.append(_validate_record(obj, inbox_path, line_no))
    return records


def _atomic_write_jsonl(proj_dir: Path, inbox_path: Path, records: list[dict[str, Any]]) -> None:
    _reject_symlink(inbox_path, "inbox file")
    payload = "".join(
        json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        for rec in records
    ).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(prefix=".inbox.", suffix=".tmp", dir=str(proj_dir))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(inbox_path))
        os.chmod(inbox_path, 0o600)
        dir_fd = os.open(str(proj_dir), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def cmd_send(
    base_dir: Path,
    to: str,
    body: str,
    sender: str = DEFAULT_SENDER,
) -> dict[str, Any]:
    to_slug = validate_slug(to, "project")
    from_slug = validate_slug(sender, "sender")
    if not body or not body.strip():
        raise MailError("message body must not be empty")
    clean_body = body.rstrip("\r\n")

    is_default_base = base_dir == DEFAULT_BASE_DIR
    _ensure_private_dir(base_dir, chmod_parent_chief=is_default_base)
    proj_dir, inbox_path, lock_path = _project_paths(base_dir, to_slug)
    _ensure_private_dir(proj_dir)

    record = {
        "id": make_msg_id(),
        "ts": utc_now_iso(),
        "from": from_slug,
        "to": to_slug,
        "body": clean_body,
        "status": "unread",
    }
    with _project_lock(lock_path):
        records = read_messages(inbox_path)
        records.append(record)
        _atomic_write_jsonl(proj_dir, inbox_path, records)
    return record


def cmd_inbox(base_dir: Path, project: str, *, show_all: bool = False) -> list[dict[str, Any]]:
    _proj_dir, inbox_path, _lock_path = _project_paths(base_dir, project)
    records = read_messages(inbox_path)
    if show_all:
        return records
    return [rec for rec in records if rec["status"] == "unread"]


def cmd_ack(base_dir: Path, project: str, msg_id: str) -> tuple[dict[str, Any], bool]:
    slug = validate_slug(project, "project")
    if not msg_id or not msg_id.strip():
        raise MailError("msg_id must not be empty")
    proj_dir, inbox_path, lock_path = _project_paths(base_dir, slug)
    if not proj_dir.exists() or not inbox_path.exists():
        raise MailError(f"message {msg_id!r} not found in project {slug!r}")

    with _project_lock(lock_path):
        records = read_messages(inbox_path)
        target: dict[str, Any] | None = None
        for rec in records:
            if rec["id"] == msg_id:
                target = rec
                break
        if target is None:
            raise MailError(f"message {msg_id!r} not found in project {slug!r}")
        if target["status"] == "read":
            return target, False
        target["status"] = "read"
        target["read_at"] = utc_now_iso()
        _atomic_write_jsonl(proj_dir, inbox_path, records)
        return target, True


def cmd_list(base_dir: Path) -> list[dict[str, Any]]:
    _reject_symlink(base_dir, "base directory")
    if not base_dir.exists():
        return []
    if not base_dir.is_dir():
        raise MailError(f"not a directory: {base_dir}")

    summary: list[dict[str, Any]] = []
    for entry in sorted(base_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        _reject_symlink(entry, "project directory")
        if not entry.is_dir():
            continue
        if not SLUG_RE.fullmatch(entry.name) or entry.name in {".", ".."}:
            raise MailError(f"invalid project directory name in mailbox root: {entry.name!r}")
        inbox_path = entry / "inbox.jsonl"
        if not inbox_path.exists() and not inbox_path.is_symlink():
            continue
        records = read_messages(inbox_path)
        unread = sum(1 for r in records if r["status"] == "unread")
        summary.append(
            {
                "project": entry.name,
                "unread": unread,
                "total": len(records),
            }
        )
    return summary


def _format_message(rec: dict[str, Any]) -> str:
    extra = f" read_at={rec['read_at']}" if rec.get("read_at") else ""
    header = f"[{rec['status']}] {rec['id']}  {rec['ts']}  from={rec['from']}{extra}"
    body_lines = "\n".join(f"  {line}" for line in rec["body"].split("\n"))
    return f"{header}\n{body_lines}"


def _run_selftest() -> int:
    passed = 0
    failed = 0
    script_path = Path(__file__).resolve()

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if condition:
            passed += 1
        else:
            failed += 1
            msg = f"[FAIL] {name}"
            if detail:
                msg += f": {detail}"
            print(msg, file=sys.stderr)

    def run_cli(base: Path, *args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env[ENV_BASE_DIR] = str(base)
        return subprocess.run(
            [sys.executable, str(script_path), *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    with tempfile.TemporaryDirectory(prefix="project-mail-selftest-") as tmp:
        base = Path(tmp) / "mail"

        # 1. Positive: empty list/inbox before any send
        r_empty_list = run_cli(base, "list")
        check("empty_list_rc", r_empty_list.returncode == 0, r_empty_list.stderr)
        check("empty_list_out", r_empty_list.stdout == "", repr(r_empty_list.stdout))

        r_empty_inbox = run_cli(base, "inbox", "pure")
        check("empty_inbox_rc", r_empty_inbox.returncode == 0, r_empty_inbox.stderr)
        check("empty_inbox_out", r_empty_inbox.stdout == "", repr(r_empty_inbox.stdout))

        # 2. Positive: send -> inbox -> ack -> inbox empty -> --all shows acked -> list exact counts
        r_send1 = run_cli(base, "send", "pure", "check watchdog diff", "--from", "hermes")
        check("send1_rc", r_send1.returncode == 0, r_send1.stderr)
        rec1_id = r_send1.stdout.strip().split()[1] if r_send1.stdout.strip().startswith("sent ") else ""
        check("send1_id", bool(rec1_id), repr(r_send1.stdout))

        # Permissions check (0700 dirs, 0600 files)
        check("perm_base_0700", stat.S_IMODE(base.stat().st_mode) == 0o700, oct(stat.S_IMODE(base.stat().st_mode)))
        proj_pure = base / "pure"
        inbox_pure = proj_pure / "inbox.jsonl"
        lock_pure = proj_pure / ".lock"
        check("perm_proj_0700", stat.S_IMODE(proj_pure.stat().st_mode) == 0o700, oct(stat.S_IMODE(proj_pure.stat().st_mode)))
        check("perm_inbox_0600", stat.S_IMODE(inbox_pure.stat().st_mode) == 0o600, oct(stat.S_IMODE(inbox_pure.stat().st_mode)))
        check("perm_lock_0600", stat.S_IMODE(lock_pure.stat().st_mode) == 0o600, oct(stat.S_IMODE(lock_pure.stat().st_mode)))

        # Send second message via --stdin multiline
        r_send2 = run_cli(
            base, "send", "pure", "--from", "interview-prep", "--stdin",
            stdin_text="line one\nline two\u2028tail\n",
        )
        check("send2_stdin_rc", r_send2.returncode == 0, r_send2.stderr)

        # Send message to another project
        r_send3 = run_cli(base, "send", "hermes", "deploy ready", "--from", "pure")
        check("send3_rc", r_send3.returncode == 0, r_send3.stderr)

        # Inbox shows 2 unread for pure
        r_inbox_json = run_cli(base, "inbox", "pure", "--json")
        check("inbox_json_rc", r_inbox_json.returncode == 0, r_inbox_json.stderr)
        msgs = json.loads(r_inbox_json.stdout)
        check("inbox_unread_count", len(msgs) == 2, f"got {len(msgs)}")
        check("inbox_msg1_from", msgs[0]["from"] == "hermes", repr(msgs[0]))
        check("inbox_msg2_body", msgs[1]["body"] == "line one\nline two\u2028tail", repr(msgs[1]))

        # List shows exact counts before ack
        r_list1 = run_cli(base, "list", "--json")
        check("list1_rc", r_list1.returncode == 0, r_list1.stderr)
        l1 = json.loads(r_list1.stdout)
        check(
            "list1_counts",
            l1 == [
                {"project": "hermes", "unread": 1, "total": 1},
                {"project": "pure", "unread": 2, "total": 2},
            ],
            repr(l1),
        )

        # Ack first message
        r_ack1 = run_cli(base, "ack", "pure", rec1_id)
        check("ack1_rc", r_ack1.returncode == 0, r_ack1.stderr)
        check("ack1_out", r_ack1.stdout.startswith(f"acked {rec1_id} "), repr(r_ack1.stdout))
        check("perm_inbox_0600_after_ack", stat.S_IMODE(inbox_pure.stat().st_mode) == 0o600, oct(stat.S_IMODE(inbox_pure.stat().st_mode)))

        # Re-ack is idempotent and preserves read_at
        r_all_before = json.loads(run_cli(base, "inbox", "pure", "--all", "--json").stdout)
        read_at_1 = r_all_before[0]["read_at"]
        r_ack1_again = run_cli(base, "ack", "pure", rec1_id)
        check("ack1_idempotent_rc", r_ack1_again.returncode == 0, r_ack1_again.stderr)
        check("ack1_idempotent_out", "already_read" in r_ack1_again.stdout, repr(r_ack1_again.stdout))
        r_all_after = json.loads(run_cli(base, "inbox", "pure", "--all", "--json").stdout)
        check("ack1_read_at_stable", r_all_after[0]["read_at"] == read_at_1, repr(r_all_after[0]))

        # Ack second message -> unread inbox is empty, --all still shows 2
        rec2_id = msgs[1]["id"]
        r_ack2 = run_cli(base, "ack", "pure", rec2_id)
        check("ack2_rc", r_ack2.returncode == 0, r_ack2.stderr)

        r_inbox_empty = run_cli(base, "inbox", "pure")
        check("inbox_after_ack_empty", r_inbox_empty.returncode == 0 and r_inbox_empty.stdout == "", repr(r_inbox_empty.stdout))
        r_inbox_all = json.loads(run_cli(base, "inbox", "pure", "--all", "--json").stdout)
        check("inbox_all_shows_acked", len(r_inbox_all) == 2 and all(m["status"] == "read" for m in r_inbox_all), repr(r_inbox_all))

        r_list2 = json.loads(run_cli(base, "list", "--json").stdout)
        check(
            "list2_counts",
            r_list2 == [
                {"project": "hermes", "unread": 1, "total": 1},
                {"project": "pure", "unread": 0, "total": 2},
            ],
            repr(r_list2),
        )

        # 3. Negative: path traversal & invalid slugs
        for bad_slug in ("../evil", "a/b", ".", "..", "foo\\bar", "bad slug", ""):
            r_bad_send = run_cli(base, "send", bad_slug, "hi")
            check(f"reject_send_slug_{bad_slug!r}", r_bad_send.returncode != 0, r_bad_send.stdout)
            r_bad_inbox = run_cli(base, "inbox", bad_slug)
            check(f"reject_inbox_slug_{bad_slug!r}", r_bad_inbox.returncode != 0, r_bad_inbox.stdout)
            r_bad_ack = run_cli(base, "ack", bad_slug, "some-id")
            check(f"reject_ack_slug_{bad_slug!r}", r_bad_ack.returncode != 0, r_bad_ack.stdout)

        r_bad_from = run_cli(base, "send", "pure", "hi", "--from", "../evil")
        check("reject_bad_from", r_bad_from.returncode != 0, r_bad_from.stdout)

        # 4. Negative: empty body, missing body, conflicting body+--stdin
        for label, args, stdin_txt in [
            ("empty_pos", ("send", "pure", ""), None),
            ("ws_pos", ("send", "pure", "   \n\t "), None),
            ("empty_stdin", ("send", "pure", "--stdin"), "   \n"),
            ("missing_body", ("send", "pure"), None),
            ("both_body_and_stdin", ("send", "pure", "text", "--stdin"), "stdin text"),
        ]:
            res = run_cli(base, *args, stdin_text=stdin_txt)
            check(f"reject_{label}", res.returncode != 0, res.stdout)

        # 5. Negative: unknown ack msg_id and missing project
        r_unknown_id = run_cli(base, "ack", "pure", "does-not-exist")
        check("reject_unknown_ack_id", r_unknown_id.returncode != 0, r_unknown_id.stdout)
        r_unknown_proj = run_cli(base, "ack", "nope", "does-not-exist")
        check("reject_unknown_ack_proj", r_unknown_proj.returncode != 0, r_unknown_proj.stdout)

        # 6. Mutation: corrupted JSON line breaks inbox, list, ack, send (without mutating file)
        corrupt_dir = base / "corrupt"
        corrupt_dir.mkdir(mode=0o700)
        corrupt_file = corrupt_dir / "inbox.jsonl"
        corrupt_payload = '{"id":"1","ts":"t","from":"a","to":"corrupt","body":"ok","status":"unread"}\n{not-json\n'
        corrupt_file.write_text(corrupt_payload, encoding="utf-8")
        os.chmod(corrupt_file, 0o600)

        check("corrupt_inbox_fails", run_cli(base, "inbox", "corrupt").returncode != 0)
        check("corrupt_list_fails", run_cli(base, "list").returncode != 0)
        check("corrupt_ack_fails", run_cli(base, "ack", "corrupt", "1").returncode != 0)
        check("corrupt_send_fails", run_cli(base, "send", "corrupt", "new msg").returncode != 0)
        check("corrupt_file_preserved", corrupt_file.read_text(encoding="utf-8") == corrupt_payload)

        # 7. Mutation: tampered status value rejected
        bad_status_dir = base / "badstatus"
        bad_status_dir.mkdir(mode=0o700)
        bad_status_file = bad_status_dir / "inbox.jsonl"
        bad_status_file.write_text(
            '{"id":"1","ts":"t","from":"a","to":"badstatus","body":"ok","status":"tampered"}\n',
            encoding="utf-8",
        )
        os.chmod(bad_status_file, 0o600)
        check("tampered_status_fails", run_cli(base, "inbox", "badstatus").returncode != 0)

        # 8. Mutation: symlinked inbox.jsonl rejected
        sym_dir = base / "symproj"
        sym_dir.mkdir(mode=0o700)
        (sym_dir / "inbox.jsonl").symlink_to(inbox_pure)
        check("symlink_inbox_fails", run_cli(base, "inbox", "symproj").returncode != 0)
        check("symlink_send_fails", run_cli(base, "send", "symproj", "hi").returncode != 0)

    if failed:
        print(f"SELFTEST_FAIL passed={passed} failed={failed}", file=sys.stderr)
        return 1
    print(f"SELFTEST_OK passed={passed} failed=0")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="project-mail",
        description="Minimal cross-project JSONL mailbox.",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run isolated temp-dir self-tests and exit.",
    )
    sub = parser.add_subparsers(dest="command")

    p_send = sub.add_parser("send", help="Send a message to a project mailbox.")
    p_send.add_argument("to", help="Recipient project slug ([A-Za-z0-9._-]+).")
    p_send.add_argument("body", nargs="?", help="Message body (omit when using --stdin).")
    p_send.add_argument("--from", dest="sender", default=DEFAULT_SENDER, help="Sender project slug.")
    p_send.add_argument("--stdin", action="store_true", help="Read message body from stdin.")

    p_inbox = sub.add_parser("inbox", help="Show messages in a project mailbox.")
    p_inbox.add_argument("project", help="Project slug.")
    p_inbox.add_argument("--all", action="store_true", help="Include already acked messages.")
    p_inbox.add_argument("--json", action="store_true", help="Emit JSON array.")

    p_ack = sub.add_parser("ack", help="Mark a message as read.")
    p_ack.add_argument("project", help="Project slug.")
    p_ack.add_argument("msg_id", help="Message ID to acknowledge.")

    p_list = sub.add_parser("list", help="List projects with unread/total counts.")
    p_list.add_argument("--json", action="store_true", help="Emit JSON array.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.selftest:
        return _run_selftest()

    if not args.command:
        parser.print_usage(sys.stderr)
        return 2

    base_dir = get_base_dir()
    try:
        if args.command == "send":
            if args.stdin:
                if args.body is not None:
                    raise MailError("pass either positional body or --stdin, not both")
                body = sys.stdin.read()
            else:
                if args.body is None:
                    raise MailError("message body required (pass positional arg or --stdin)")
                body = args.body
            rec = cmd_send(base_dir, args.to, body, sender=args.sender)
            print(f"sent {rec['id']} to={rec['to']} from={rec['from']}")
            return 0

        if args.command == "inbox":
            records = cmd_inbox(base_dir, args.project, show_all=args.all)
            if args.json:
                print(json.dumps(records, ensure_ascii=False, indent=2))
            else:
                for rec in records:
                    print(_format_message(rec))
            return 0

        if args.command == "ack":
            rec, changed = cmd_ack(base_dir, args.project, args.msg_id)
            verb = "acked" if changed else "already_read"
            print(f"{verb} {rec['id']} project={args.project}")
            return 0

        if args.command == "list":
            rows = cmd_list(base_dir)
            if args.json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            else:
                for row in rows:
                    print(f"{row['project']}\tunread={row['unread']}\ttotal={row['total']}")
            return 0

        raise MailError(f"unknown command: {args.command}")
    except MailError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
