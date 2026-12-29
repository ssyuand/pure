#!/usr/bin/env python3
"""Append-only task commitment ledger (`~/.local/share/chief/tasks.jsonl`).

Zero external dependencies (Python 3 stdlib only). Prevents earlier requests and
pending decisions from falling out of view across context compactions or busy turns.

Hard gate: transitioning any task to `done` or `dropped` without non-empty
`--evidence` fails non-zero. Also enforces a `WIP=1` lock per normalized repo
(empty/omitted `--repo` defaults to `_default`) when opening tasks.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import json
import os
import pathlib
import re
import sys

DEFAULT_LEDGER = pathlib.Path.home() / ".local/share/chief/tasks.jsonl"
DEFAULT_REPO = "_default"
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
ADD_STATUSES = ("open", "backlog", "blocked_owner")
ALL_STATUSES = ("open", "backlog", "blocked_owner", "done", "dropped")
TERMINAL_EVIDENCE_STATUSES = ("done", "dropped")

SECRET_RES = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"AQ\.[A-Za-z0-9._-]{20,}"),
    re.compile(r"[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{24,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
]


def redact(text: str) -> str:
    out = text
    for rx in SECRET_RES:
        out = rx.sub("[REDACTED]", out)
    return out


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(ts: dt.datetime | None = None) -> str:
    return (ts or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str) -> dt.datetime | None:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def resolve_ledger(cli_ledger: str | None) -> pathlib.Path:
    if cli_ledger and cli_ledger.strip():
        return pathlib.Path(cli_ledger).expanduser()
    env_val = os.environ.get("PURE_TASKS_LEDGER", "").strip()
    if env_val:
        return pathlib.Path(env_val).expanduser()
    return DEFAULT_LEDGER


def replay_ledger(ledger: pathlib.Path) -> dict[str, dict]:
    tasks: dict[str, dict] = {}
    if not ledger.is_symlink() and not ledger.is_file():
        return tasks
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(ledger), os.O_RDONLY | nofollow)
    with os.fdopen(fd, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            tid = str(ev.get("id") or "").strip()
            if not tid:
                continue
            op = ev.get("op")
            ts = str(ev.get("ts") or "")
            if op == "add":
                tasks[tid] = {
                    "id": tid,
                    "title": str(ev.get("title") or ""),
                    "status": str(ev.get("status") or "open"),
                    "src_msg": str(ev.get("src_msg") or ""),
                    "repo": str(ev.get("repo") or ""),
                    "evidence": str(ev.get("evidence") or ""),
                    "note": str(ev.get("note") or ""),
                    "created_ts": ts,
                    "updated_ts": ts,
                }
            elif op == "set" and tid in tasks:
                rec = tasks[tid]
                new_status = str(ev["status"]) if ev.get("status") else rec["status"]
                rec["status"] = new_status
                if "evidence" in ev and ev.get("evidence"):
                    rec["evidence"] = str(ev["evidence"])
                elif new_status in ADD_STATUSES:
                    rec["evidence"] = ""
                if ev.get("note"):
                    rec["note"] = str(ev["note"])
                if ts:
                    rec["updated_ts"] = ts
    return tasks


def normalize_repo(repo: str | None) -> str:
    clean = (repo or "").strip()
    return clean.lower() if clean else DEFAULT_REPO


def find_open_conflict(tasks: dict[str, dict], repo: str, exclude_id: str) -> str | None:
    norm = normalize_repo(repo)
    for other_id in sorted(tasks):
        if other_id == exclude_id:
            continue
        rec = tasks[other_id]
        if rec.get("status") == "open" and normalize_repo(rec.get("repo")) == norm:
            return other_id
    return None


@contextlib.contextmanager
def _ledger_lock(ledger: pathlib.Path):
    ledger.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(ledger.parent, 0o700)
    except OSError:
        pass
    lock_path = ledger.with_suffix(ledger.suffix + ".lock")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd_lock = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | nofollow, 0o600)
    try:
        fcntl.flock(fd_lock, fcntl.LOCK_EX)
        os.fchmod(fd_lock, 0o600)
        yield
    finally:
        fcntl.flock(fd_lock, fcntl.LOCK_UN)
        os.close(fd_lock)


def _append_event_unlocked(ledger: pathlib.Path, event: dict) -> None:
    line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(ledger), os.O_CREAT | os.O_APPEND | os.O_WRONLY | nofollow, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = memoryview(line.encode("utf-8"))
        total = 0
        while total < len(data):
            written = os.write(fd, data[total:])
            if written <= 0:
                raise OSError("short write to tasks ledger returned 0 bytes")
            total += written
        os.fsync(fd)
    finally:
        os.close(fd)


def append_event(ledger: pathlib.Path, event: dict) -> None:
    with _ledger_lock(ledger):
        _append_event_unlocked(ledger, event)


def validate_id(tid: str) -> str:
    clean = (tid or "").strip()
    if not ID_RE.match(clean):
        raise ValueError(f"invalid task id '{tid}' (expected [A-Za-z0-9._-]{{1,80}})")
    return clean


def age_hours(ts_raw: str, now: dt.datetime) -> float | None:
    parsed = parse_iso_utc(ts_raw)
    if parsed is None:
        return None
    return max(0.0, (now - parsed).total_seconds() / 3600.0)


def fmt_age(hours: float | None) -> str:
    if hours is None:
        return "?"
    if hours < 1.0:
        return f"{int(round(hours * 60))}m"
    if hours < 48.0:
        return f"{hours:.1f}h"
    return f"{hours / 24.0:.1f}d"


def cmd_add(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    title = redact((args.title or "").strip())
    if not title:
        print("error: --title must be non-empty", file=sys.stderr)
        return 2
    repo = (args.repo or "").strip()
    with _ledger_lock(ledger):
        tasks = replay_ledger(ledger)
        if tid in tasks:
            cur_status = tasks[tid]["status"]
            print(
                f"error: task '{tid}' already exists (status={cur_status}) "
                "| fix=use 'set --id' to update or choose a new id",
                file=sys.stderr,
            )
            return 1
        if args.status == "open":
            norm_repo = normalize_repo(repo)
            conflict = find_open_conflict(tasks, norm_repo, tid)
            if conflict is not None:
                print(
                    f"error: WIP=1 lock: repo '{norm_repo}' already has open task '{conflict}' "
                    "| fix=use --status backlog or close the open task first",
                    file=sys.stderr,
                )
                return 2
        ev = {
            "op": "add",
            "id": tid,
            "title": title,
            "status": args.status,
            "src_msg": (args.src_msg or "").strip(),
            "repo": repo,
            "ts": iso_utc(),
        }
        _append_event_unlocked(ledger, ev)
    print(f"ADDED {tid} status={args.status}")
    return 0


def cmd_set(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status = args.status
    evidence = redact((args.evidence or "").strip())
    note = redact((args.note or "").strip())

    # Hard gate: terminal transitions MUST supply non-empty evidence.
    if status in TERMINAL_EVIDENCE_STATUSES and not evidence:
        print(
            f"error: status '{status}' requires non-empty --evidence "
            "| fix=pass --evidence '<sha|cmd|msg_id>'",
            file=sys.stderr,
        )
        return 2

    with _ledger_lock(ledger):
        tasks = replay_ledger(ledger)
        if tid not in tasks:
            print(f"error: task '{tid}' not found | fix=run 'add --id {tid} --title ...' first", file=sys.stderr)
            return 1
        if status == "open":
            norm_repo = normalize_repo(tasks[tid].get("repo"))
            conflict = find_open_conflict(tasks, norm_repo, tid)
            if conflict is not None:
                print(
                    f"error: WIP=1 lock: repo '{norm_repo}' already has open task '{conflict}' "
                    "| fix=use --status backlog or close the open task first",
                    file=sys.stderr,
                )
                return 2

        ev: dict = {"op": "set", "id": tid, "status": status, "ts": iso_utc()}
        if evidence:
            ev["evidence"] = evidence
        if note:
            ev["note"] = note
        _append_event_unlocked(ledger, ev)
    print(f"SET {tid} status={status}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    tasks = replay_ledger(ledger)
    now = utc_now()
    show_all = bool(args.all)
    rows = []
    for rec in tasks.values():
        if not show_all and rec["status"] not in ADD_STATUSES:
            continue
        item = dict(rec)
        ah = age_hours(rec.get("updated_ts") or rec.get("created_ts") or "", now)
        item["age_hours"] = round(ah, 2) if ah is not None else None
        rows.append(item)

    status_rank = {"open": 0, "backlog": 1, "blocked_owner": 2, "done": 3, "dropped": 4}
    rows.sort(key=lambda r: (status_rank.get(r["status"], 9), r["created_ts"], r["id"]))

    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("TASKS (none)")
        return 0
    for r in rows:
        age_s = fmt_age(r["age_hours"])
        repo_s = f" [{r['repo']}]" if r.get("repo") else ""
        src_s = f" src={r['src_msg']}" if r.get("src_msg") else ""
        ev_s = f" evidence={r['evidence']}" if r.get("evidence") else ""
        print(f"- {r['status']} ({age_s}) {r['id']}{repo_s}: {r['title']}{src_s}{ev_s}")
    print(f"TOTAL {len(rows)}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    tasks = replay_ledger(ledger)
    now = utc_now()
    stale_open: list[dict] = []
    backlog_count = 0
    blocked_count = 0
    open_count = 0
    open_by_repo: dict[str, list[str]] = {}
    missing_src: list[str] = []

    inbox_ids: set[str] = set()
    inbox_checked = False
    if args.inbox:
        ip = pathlib.Path(args.inbox).expanduser()
        if ip.is_file():
            with ip.open("r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    s = ln.strip()
                    if not s:
                        continue
                    try:
                        rec = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(rec, dict) and rec.get("id") is not None:
                        inbox_ids.add(str(rec["id"]).strip())
            inbox_checked = True

    missing_evidence: list[str] = []
    for rec in tasks.values():
        st = rec["status"]
        if st == "blocked_owner":
            blocked_count += 1
        elif st == "backlog":
            backlog_count += 1
        elif st == "open":
            open_count += 1
            open_by_repo.setdefault(normalize_repo(rec.get("repo")), []).append(rec["id"])
            ah = age_hours(rec.get("updated_ts") or rec.get("created_ts") or "", now)
            if ah is not None and ah >= args.stale_hours:
                stale_open.append({"id": rec["id"], "age_hours": round(ah, 2), "title": rec["title"]})
        elif st in TERMINAL_EVIDENCE_STATUSES:
            if not str(rec.get("evidence") or "").strip():
                missing_evidence.append(f"{rec['id']}:{st}")
        if st in ADD_STATUSES and inbox_checked and rec.get("src_msg"):
            if str(rec["src_msg"]).strip() not in inbox_ids:
                missing_src.append(f"{rec['id']}:{rec['src_msg']}")

    wip_violations = [
        {"repo": repo_name, "ids": sorted(ids)}
        for repo_name, ids in sorted(open_by_repo.items())
        if len(ids) > 1
    ]
    ok = (
        len(stale_open) == 0
        and len(missing_src) == 0
        and len(missing_evidence) == 0
        and len(wip_violations) == 0
    )
    summary = {
        "ok": ok,
        "open": open_count,
        "backlog": backlog_count,
        "blocked_owner": blocked_count,
        "stale_hours_threshold": args.stale_hours,
        "stale_open": stale_open,
        "inbox_checked": inbox_checked,
        "missing_src_msg": missing_src,
        "missing_evidence": missing_evidence,
        "wip_violations": wip_violations,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    else:
        tag = "PASS" if ok else "FAIL"
        print(
            f"TASKS_CHECK {tag} open={open_count} backlog={backlog_count} blocked_owner={blocked_count} "
            f"stale_open={len(stale_open)} missing_src={len(missing_src)} "
            f"missing_evidence={len(missing_evidence)} wip_violations={len(wip_violations)}"
        )
        for item in stale_open:
            print(f"  STALE {item['id']} ({item['age_hours']}h): {item['title']}")
        for m in missing_src:
            print(f"  MISSING_SRC {m}")
        for me in missing_evidence:
            print(f"  MISSING_EVIDENCE {me}")
        for v in wip_violations:
            print(f"  WIP_VIOLATION {v['repo']}: {','.join(v['ids'])}")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ledger", help="Override ledger JSONL path (default: ~/.local/share/chief/tasks.jsonl)")

    parser = argparse.ArgumentParser(
        description="Append-only task commitment ledger (zero-dep stdlib)",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", parents=[common], help="Append a new task commitment")
    p_add.add_argument("--id", required=True)
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--src-msg", default="")
    p_add.add_argument("--repo", default="")
    p_add.add_argument("--status", choices=ADD_STATUSES, default="open")
    p_add.set_defaults(func=cmd_add)

    p_set = sub.add_parser("set", parents=[common], help="Update task status (done/dropped require --evidence)")
    p_set.add_argument("--id", required=True)
    p_set.add_argument("--status", choices=ALL_STATUSES, required=True)
    p_set.add_argument("--evidence", default="")
    p_set.add_argument("--note", default="")
    p_set.set_defaults(func=cmd_set)

    p_list = sub.add_parser("list", parents=[common], help="List replayed task states")
    grp = p_list.add_mutually_exclusive_group()
    grp.add_argument("--open", action="store_true", help="Show open, backlog, and blocked_owner items (default)")
    grp.add_argument("--all", action="store_true", help="Show all items including done/dropped")
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=cmd_list)

    p_chk = sub.add_parser("check", parents=[common], help="Flag stale open items and optional missing src_msg refs")
    p_chk.add_argument("--stale-hours", type=float, default=2.0)
    p_chk.add_argument("--inbox", default="")
    p_chk.add_argument("--json", action="store_true")
    p_chk.set_defaults(func=cmd_check)

    return parser


def main() -> int:
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
