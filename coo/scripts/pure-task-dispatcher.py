#!/usr/bin/env python3
"""Event-driven task dispatcher for systemd .path activation.

Zero external dependencies (Python 3 stdlib only). Reuses replay/normalization/
redaction helpers from sibling ``pure-tasks.py``.

When invoked (typically via ``pure-task-dispatcher.path`` on ``PathChanged``
of ``~/.local/share/chief/tasks.jsonl``), scans each normalized repo in the
replayed ledger:
  - Skips repos with ``open > 0`` (enforces WIP=1) and clears dedup state.
  - Skips repos with ``backlog == 0`` (does NOT wake on ``blocked_owner``,
    ``done``, or ``dropped``) and clears dedup state.
  - Otherwise picks the oldest ``backlog`` task by ``(created_ts, id)`` and
    emits at most one deduped ``TASK_READY`` JSONL event to
    ``chief-events.jsonl`` under ``O_NOFOLLOW`` + ``0600`` + ``flock``.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import stat
import sys
import tempfile
import uuid

DEFAULT_EVENTS = pathlib.Path.home() / ".local/state/tmux-ai/chief-events.jsonl"
DEFAULT_STATE = pathlib.Path.home() / ".local/state/chief/task-dispatcher-state.json"
MAX_TITLE_LEN = 160
EVENT_SOURCE = "pure-task-dispatcher"
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
MAX_SORT_TS = dt.datetime.max.replace(tzinfo=dt.timezone.utc)
CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _load_pure_tasks():
    sibling = pathlib.Path(__file__).resolve().with_name("pure-tasks.py")
    if not sibling.is_file():
        raise RuntimeError(f"missing sibling module: {sibling}")
    loader = importlib.machinery.SourceFileLoader("pure_tasks_mod", str(sibling))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None:
        raise RuntimeError(f"failed to create module spec for {sibling}")
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


_TASKS = _load_pure_tasks()
DEFAULT_LEDGER = _TASKS.DEFAULT_LEDGER


def _sanitize_title(raw: str) -> str:
    redacted = _TASKS.redact(raw or "")
    cleaned = CTRL_CHARS_RE.sub("", redacted)
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    if len(collapsed) <= MAX_TITLE_LEN:
        return collapsed
    return collapsed[: MAX_TITLE_LEN - 3] + "..."


def _task_sort_key(rec: dict) -> tuple[dt.datetime, str, str]:
    raw_ts = str(rec.get("created_ts") or "")
    parsed = _TASKS.parse_iso_utc(raw_ts)
    return (parsed if parsed is not None else MAX_SORT_TS, raw_ts, str(rec.get("id") or ""))


def _ensure_not_symlink(path: pathlib.Path, label: str) -> None:
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink for {label}: {path}")


def _open_nofollow(path: pathlib.Path, flags: int, mode: int, label: str) -> int:
    _ensure_not_symlink(path, label)
    try:
        return os.open(str(path), flags | NOFOLLOW, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(errno.ELOOP, f"refusing symlink for {label}: {path}") from exc
        raise


@contextlib.contextmanager
def _flock_path(target: pathlib.Path, label: str):
    _ensure_not_symlink(target, label)
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.with_name(target.name + ".lock")
    fd_lock = _open_nofollow(lock_path, os.O_CREAT | os.O_RDWR, 0o600, f"{label} lock")
    try:
        os.fchmod(fd_lock, 0o600)
        fcntl.flock(fd_lock, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd_lock, fcntl.LOCK_UN)
        finally:
            os.close(fd_lock)


def _read_state(state_path: pathlib.Path) -> dict[str, dict]:
    _ensure_not_symlink(state_path, "state")
    try:
        fd = _open_nofollow(state_path, os.O_RDONLY, 0o600, "state")
    except FileNotFoundError:
        return {}
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            raw = f.read()
    except UnicodeDecodeError as exc:
        raise ValueError(f"corrupted state file (invalid UTF-8): {state_path}: {exc}") from exc

    if not raw.strip():
        raise ValueError(f"corrupted state file (empty): {state_path}")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"corrupted state file (invalid JSON): {state_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("last_emitted"), dict):
        raise ValueError(f"corrupted state file (missing object 'last_emitted'): {state_path}")

    out: dict[str, dict] = {}
    for repo, entry in data["last_emitted"].items():
        if not isinstance(repo, str) or not isinstance(entry, dict):
            raise ValueError(f"corrupted state file (invalid last_emitted entry): {state_path}")
        task_id = entry.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError(f"corrupted state file (invalid task_id for repo '{repo}'): {state_path}")
        out[repo] = dict(entry)
    return out


def _write_state_atomic(state_path: pathlib.Path, last_emitted: dict[str, dict]) -> None:
    _ensure_not_symlink(state_path, "state")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        json.dumps(
            {"version": 1, "last_emitted": last_emitted},
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    tmp_path = state_path.with_name(f".{state_path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    fd = _open_nofollow(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, "state temp")
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    try:
        os.replace(str(tmp_path), str(state_path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    # Best-effort directory fsync for crash durability.
    dir_fd = -1
    try:
        dir_fd = os.open(str(state_path.parent), os.O_RDONLY)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)


def _append_events(events_path: pathlib.Path, events: list[dict]) -> None:
    if not events:
        return
    with _flock_path(events_path, "events"):
        payload = "".join(
            json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n" for ev in events
        ).encode("utf-8")
        fd = _open_nofollow(events_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600, "events")
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)


def _plan_dispatch(
    tasks: dict[str, dict],
    prev_last_emitted: dict[str, dict],
    now: dt.datetime,
) -> tuple[list[dict], dict[str, dict]]:
    by_repo: dict[str, dict[str, list[dict]]] = {}
    for rec in tasks.values():
        repo = _TASKS.normalize_repo(rec.get("repo"))
        bucket = by_repo.setdefault(repo, {"open": [], "backlog": []})
        status = rec.get("status")
        if status == "open":
            bucket["open"].append(rec)
        elif status == "backlog":
            bucket["backlog"].append(rec)

    epoch = int(now.timestamp())
    ts_iso = _TASKS.iso_utc(now)
    emitted: list[dict] = []
    next_last: dict[str, dict] = {}

    for repo in sorted(by_repo):
        bucket = by_repo[repo]
        open_tasks = bucket["open"]
        backlog_tasks = bucket["backlog"]

        if open_tasks or not backlog_tasks:
            # Repo is busy (WIP=1) or has no backlog: clear dedup entry so future
            # backlog/reopened tasks re-arm cleanly.
            continue

        backlog_tasks_sorted = sorted(backlog_tasks, key=_task_sort_key)
        chosen = backlog_tasks_sorted[0]
        task_id = str(chosen["id"])
        backlog_count = len(backlog_tasks_sorted)

        prev = prev_last_emitted.get(repo)
        if prev is not None and prev.get("task_id") == task_id:
            next_last[repo] = dict(prev)
            continue

        event = {
            "event": "TASK_READY",
            "event_id": f"task-ready:{repo}:{task_id}:{backlog_count}:{epoch}",
            "epoch": epoch,
            "ts": ts_iso,
            "source": EVENT_SOURCE,
            "repo": repo,
            "task_id": task_id,
            "title": _sanitize_title(str(chosen.get("title") or "")),
            "backlog_count": backlog_count,
        }
        emitted.append(event)
        next_last[repo] = {
            "task_id": task_id,
            "backlog_count": backlog_count,
            "ts": ts_iso,
        }

    return emitted, next_last


def _replay_ledger_text(raw: str) -> dict[str, dict]:
    tasks: dict[str, dict] = {}
    for line in raw.split("\n"):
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
            elif new_status in _TASKS.ADD_STATUSES:
                rec["evidence"] = ""
            if ev.get("note"):
                rec["note"] = str(ev["note"])
            if ts:
                rec["updated_ts"] = ts
    return tasks


def _read_ledger_nofollow(ledger_path: pathlib.Path) -> tuple[bool, dict[str, dict]]:
    _ensure_not_symlink(ledger_path, "ledger")
    try:
        fd = _open_nofollow(ledger_path, os.O_RDONLY, 0o600, "ledger")
    except FileNotFoundError:
        return False, {}
    with os.fdopen(fd, "r", encoding="utf-8") as f:
        raw = f.read()
    return True, _replay_ledger_text(raw)


def dispatch(
    ledger_path: pathlib.Path,
    events_path: pathlib.Path,
    state_path: pathlib.Path,
    dry_run: bool = False,
) -> dict:
    # Fail closed on symlink targets before checking existence or creating locks.
    _ensure_not_symlink(ledger_path, "ledger")
    _ensure_not_symlink(events_path, "events")
    _ensure_not_symlink(state_path, "state")

    exists, initial_tasks = _read_ledger_nofollow(ledger_path)
    if not exists:
        return {
            "ok": True,
            "dry_run": dry_run,
            "ledger_exists": False,
            "emitted_count": 0,
            "candidates": [],
        }

    now = _TASKS.utc_now()
    if dry_run:
        prev_last = _read_state(state_path)
        candidates, _ = _plan_dispatch(initial_tasks, prev_last, now)
        return {
            "ok": True,
            "dry_run": True,
            "ledger_exists": True,
            "emitted_count": len(candidates),
            "candidates": candidates,
        }

    with _flock_path(state_path, "state"):
        prev_last = _read_state(state_path)
        exists_locked, tasks = _read_ledger_nofollow(ledger_path)
        if not exists_locked:
            return {
                "ok": True,
                "dry_run": False,
                "ledger_exists": False,
                "emitted_count": 0,
                "candidates": [],
            }
        emitted, next_last = _plan_dispatch(tasks, prev_last, now)
        if emitted:
            _append_events(events_path, emitted)
        if next_last != prev_last:
            _write_state_atomic(state_path, next_last)

    return {
        "ok": True,
        "dry_run": False,
        "ledger_exists": True,
        "emitted_count": len(emitted),
        "candidates": emitted,
    }


def run_selftest() -> int:
    def _w(p: pathlib.Path, rows: list[dict]) -> None:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows),
            encoding="utf-8",
        )

    def _r(p: pathlib.Path) -> list[dict]:
        if not p.is_file():
            return []
        return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]

    with tempfile.TemporaryDirectory(prefix="pure-task-dispatcher-selftest-") as td:
        root = pathlib.Path(td)
        ledger = root / "tasks.jsonl"
        events = root / "chief-events.jsonl"
        state = root / "state.json"

        # 1. Missing ledger -> 0 emitted, no side effects.
        res0 = dispatch(ledger, events, state)
        assert res0["emitted_count"] == 0 and not events.exists() and not state.exists()

        # 2. Dry-run emits nothing to disk.
        secret = "sk-" + ("Z" * 24)
        rows = [
            {"op": "add", "id": "t2", "title": "Later", "status": "backlog", "repo": "demo", "ts": "2026-12-29T11:00:00Z"},
            {"op": "add", "id": "t1", "title": f"First {secret}", "status": "backlog", "repo": "Demo", "ts": "2026-12-29T10:00:00Z"},
            {"op": "add", "id": "b1", "title": "Blocked", "status": "blocked_owner", "repo": "wait", "ts": "2026-12-29T09:00:00Z"},
            {"op": "add", "id": "o1", "title": "Open", "status": "open", "repo": "busy", "ts": "2026-12-29T08:00:00Z"},
            {"op": "add", "id": "q1", "title": "Queued", "status": "backlog", "repo": "busy", "ts": "2026-12-29T09:00:00Z"},
        ]
        _w(ledger, rows)
        dry = dispatch(ledger, events, state, dry_run=True)
        assert dry["emitted_count"] == 1 and not events.exists() and not state.exists()

        # 3. Live emit picks oldest, normalizes repo, redacts secret, respects WIP=1 and blocked_owner.
        r1 = dispatch(ledger, events, state)
        evs = _r(events)
        assert r1["emitted_count"] == 1 and len(evs) == 1
        assert evs[0]["repo"] == "demo" and evs[0]["task_id"] == "t1" and evs[0]["backlog_count"] == 2
        assert secret not in evs[0]["title"] and "[REDACTED]" in evs[0]["title"]

        # 4. Dedup suppresses second unchanged run.
        r2 = dispatch(ledger, events, state)
        assert r2["emitted_count"] == 0 and len(_r(events)) == 1

        # 5. Re-arm on open -> done emits t2.
        rows.append({"op": "set", "id": "t1", "status": "open", "ts": "2026-12-29T12:00:00Z"})
        _w(ledger, rows)
        assert dispatch(ledger, events, state)["emitted_count"] == 0
        rows.append({"op": "set", "id": "t1", "status": "done", "evidence": "ok", "ts": "2026-12-29T13:00:00Z"})
        _w(ledger, rows)
        assert dispatch(ledger, events, state)["emitted_count"] == 1
        assert [e["task_id"] for e in _r(events)] == ["t1", "t2"]

        # 6. Corrupted state fails closed.
        state.write_text("{bad", encoding="utf-8")
        failed = False
        try:
            dispatch(ledger, events, state)
        except ValueError:
            failed = True
        assert failed and len(_r(events)) == 2

    print("SELFTEST PASS pure-task-dispatcher")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Emit deduped TASK_READY events when repos have open==0 and backlog>0",
    )
    p.add_argument("--ledger", default=str(DEFAULT_LEDGER), help="Path to tasks.jsonl ledger")
    p.add_argument("--events", default=str(DEFAULT_EVENTS), help="Path to chief-events.jsonl")
    p.add_argument("--state", default=str(DEFAULT_STATE), help="Path to dispatcher dedup state JSON")
    p.add_argument("--dry-run", action="store_true", help="Compute candidates without mutating events or state")
    p.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    p.add_argument("--selftest", action="store_true", help="Run built-in self-test")
    return p


def main() -> int:
    args = build_parser().parse_args()
    if args.selftest:
        return run_selftest()

    ledger = pathlib.Path(args.ledger).expanduser()
    events = pathlib.Path(args.events).expanduser()
    state = pathlib.Path(args.state).expanduser()
    try:
        summary = dispatch(ledger, events, state, dry_run=bool(args.dry_run))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    elif summary["emitted_count"] > 0:
        tag = "DRY_RUN" if summary["dry_run"] else "EMITTED"
        for ev in summary["candidates"]:
            print(f"{tag} TASK_READY repo={ev['repo']} task_id={ev['task_id']} backlog={ev['backlog_count']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
