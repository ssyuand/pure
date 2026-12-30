#!/usr/bin/env python3
"""Event-driven task dispatcher for systemd .path activation.

Zero external dependencies (Python 3 stdlib only). Reuses the SSOT FSM replay,
dependency/priority/backoff scheduler, WIP=1 lock (`open` + `review`), and
redaction helpers from sibling ``pure-tasks.py``.

When invoked (typically via ``pure-task-dispatcher.path`` on ``PathChanged``
of ``~/.local/share/chief/tasks.jsonl``):
  - Fails closed on corrupt, truncated, symlink, or non-regular/FIFO ledgers
    (0 events emitted, state untouched).
  - Performs a bounded level-triggered stat-before/after re-scan (max 3 passes).
  - Emits deduped ``TASK_READY`` events for repos with no WIP (`open`/`review`)
    and at least one schedulable ``ready`` task ordered by ``(priority, ts, id)``.
  - Emits deduped ``TASK_LEASE_EXPIRED`` events when ``now >= lease_until`` on a
    leased ``open`` task (non-mutating on ``tasks.jsonl``).
  - Optionally (``--arm-wakeup``) arms a single one-shot transient systemd timer
    for ``min(future retry_after, future lease_until)`` clamped to ``[1, 86400]``s,
    and disarms any stale timer when idle.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from typing import Callable

DEFAULT_EVENTS = pathlib.Path.home() / ".local/state/tmux-ai/chief-events.jsonl"
DEFAULT_STATE = pathlib.Path.home() / ".local/state/chief/task-dispatcher-state.json"
MAX_TITLE_LEN = 160
MAX_RESCAN_PASSES = 3
DEFAULT_WAKEUP_UNIT = "pure-task-dispatcher"
CUSTOM_WAKEUP_PREFIX = "pure-task-wakeup"
WAKEUP_MIN_S = 1
WAKEUP_MAX_S = 86400
EVENT_SOURCE = "pure-task-dispatcher"
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_REDACT_MARKER_RE = re.compile(r"(\[REDACTED(?::[A-Z_]+|_IP)?\])")
_SAFE_UNIT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:@-]{0,119}\Z")


def _load_pure_tasks():
    sibling = pathlib.Path(__file__).resolve().with_name("pure-tasks.py")
    if not sibling.is_file():
        raise RuntimeError(f"missing sibling module: {sibling}")
    mod_name = "pure_tasks_mod"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, sibling)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to create module spec for {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_TASKS = _load_pure_tasks()
DEFAULT_LEDGER = _TASKS.DEFAULT_LEDGER


def _sanitize_text(raw: str) -> str:
    redacted = _TASKS.redact(raw or "")
    cleaned = CTRL_CHARS_RE.sub("", redacted)
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    if len(collapsed) <= MAX_TITLE_LEN:
        return collapsed
    return collapsed[: MAX_TITLE_LEN - 3] + "..."


def _sanitize_repo(raw: str) -> str:
    stripped = (raw or "").strip()
    if not stripped:
        return _TASKS.DEFAULT_REPO
    # Redact BEFORE lowercasing so case-sensitive token patterns still match.
    redacted = _TASKS.redact(stripped)
    cleaned = CTRL_CHARS_RE.sub("", redacted)
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    if not collapsed:
        return _TASKS.DEFAULT_REPO
    parts = _REDACT_MARKER_RE.split(collapsed)
    normalized = "".join(p if _REDACT_MARKER_RE.fullmatch(p) else p.lower() for p in parts)
    if len(normalized) <= MAX_TITLE_LEN:
        return normalized
    return normalized[: MAX_TITLE_LEN - 3] + "..."


def _abspath(path: pathlib.Path) -> pathlib.Path:
    """Absolute path without resolving symlinks (preserves lstat/O_NOFOLLOW checks)."""
    return pathlib.Path(os.path.abspath(str(path)))


def _is_default_paths(
    ledger_path: pathlib.Path,
    events_path: pathlib.Path,
    state_path: pathlib.Path,
) -> bool:
    return (
        _abspath(ledger_path) == _abspath(DEFAULT_LEDGER)
        and _abspath(events_path) == _abspath(DEFAULT_EVENTS)
        and _abspath(state_path) == _abspath(DEFAULT_STATE)
    )


def _ensure_not_symlink(path: pathlib.Path, label: str) -> None:
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink for {label}: {path}")


def _stat_ledger(path: pathlib.Path) -> tuple[int, int, int] | None:
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink for ledger: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"refusing non-regular ledger: {path}")
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _open_nofollow(path: pathlib.Path, flags: int, mode: int, label: str) -> int:
    _ensure_not_symlink(path, label)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags | NOFOLLOW | nonblock, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(errno.ELOOP, f"refusing symlink for {label}: {path}") from exc
        if exc.errno == errno.ENXIO:
            raise OSError(errno.EINVAL, f"refusing non-regular file for {label}: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular file for {label}: {path}")
    except BaseException:
        os.close(fd)
        raise
    return fd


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


def _read_state(state_path: pathlib.Path) -> tuple[dict[str, dict], dict[str, int], str | None]:
    _ensure_not_symlink(state_path, "state")
    try:
        fd = _open_nofollow(state_path, os.O_RDONLY, 0o600, "state")
    except FileNotFoundError:
        return {}, {}, None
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

    last_emitted: dict[str, dict] = {}
    for repo, entry in data["last_emitted"].items():
        if not isinstance(repo, str) or not isinstance(entry, dict):
            raise ValueError(f"corrupted state file (invalid last_emitted entry): {state_path}")
        task_id = entry.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError(f"corrupted state file (invalid task_id for repo '{repo}'): {state_path}")
        last_emitted[repo] = dict(entry)

    last_lease_expired: dict[str, int] = {}
    raw_leases = data.get("last_lease_expired")
    if raw_leases is not None:
        if not isinstance(raw_leases, dict):
            raise ValueError(f"corrupted state file (invalid last_lease_expired): {state_path}")
        for tid, lease_until in raw_leases.items():
            if (
                not isinstance(tid, str)
                or not tid.strip()
                or not isinstance(lease_until, int)
                or isinstance(lease_until, bool)
                or lease_until < 0
            ):
                raise ValueError(f"corrupted state file (invalid lease expiry entry): {state_path}")
            last_lease_expired[tid] = lease_until

    wakeup_unit: str | None = None
    raw_unit = data.get("wakeup_unit")
    if raw_unit is not None:
        if not isinstance(raw_unit, str) or not _SAFE_UNIT_RE.match(raw_unit):
            raise ValueError(f"corrupted state file (invalid wakeup_unit): {state_path}")
        wakeup_unit = raw_unit

    return last_emitted, last_lease_expired, wakeup_unit


def _write_state_atomic(
    state_path: pathlib.Path,
    last_emitted: dict[str, dict],
    last_lease_expired: dict[str, int],
    wakeup_unit: str | None = None,
) -> None:
    _ensure_not_symlink(state_path, "state")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    body: dict[str, object] = {"version": 1, "last_emitted": last_emitted}
    if last_lease_expired:
        body["last_lease_expired"] = last_lease_expired
    if wakeup_unit:
        body["wakeup_unit"] = wakeup_unit
    payload = (json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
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


def _read_ledger_fsm(ledger_path: pathlib.Path) -> tuple[bool, dict[str, dict]]:
    if _stat_ledger(ledger_path) is None:
        return False, {}
    tasks, diag = _TASKS.replay_ledger_detailed(ledger_path)
    if diag["corrupt_lines"]:
        first = diag["corrupt_lines"][0]
        raise ValueError(f"corrupt ledger ({len(diag['corrupt_lines'])} issue(s)): {first}")
    return True, tasks


def _compute_next_wakeup(tasks: dict[str, dict], now_epoch: int) -> int | None:
    future: list[int] = []
    for rec in tasks.values():
        status = rec.get("status")
        if status == "backlog" and not rec.get("retry_after_invalid"):
            ra = rec.get("retry_after")
            if isinstance(ra, int) and not isinstance(ra, bool) and ra > now_epoch:
                future.append(ra)
        elif status == "open" and not rec.get("lease_invalid"):
            lu = rec.get("lease_until")
            if isinstance(lu, int) and not isinstance(lu, bool) and lu > now_epoch:
                future.append(lu)
    return min(future) if future else None


def _build_wakeup_cmd(
    delay_s: int,
    ledger_path: pathlib.Path,
    events_path: pathlib.Path,
    state_path: pathlib.Path,
    unit_name: str | None = None,
) -> list[str]:
    clamped = max(WAKEUP_MIN_S, min(int(delay_s), WAKEUP_MAX_S))
    ledger_abs = _abspath(ledger_path)
    events_abs = _abspath(events_path)
    state_abs = _abspath(state_path)
    if _is_default_paths(ledger_abs, events_abs, state_abs):
        # Timer-only transient unit activates existing pure-task-dispatcher.service
        # without colliding with any transient .service unit.
        unit = unit_name or DEFAULT_WAKEUP_UNIT
        return [
            "systemd-run",
            "--user",
            "--collect",
            f"--unit={unit}",
            f"--on-active={clamped}s",
            "--timer-property=AccuracySec=1s",
        ]
    unit = unit_name or f"{CUSTOM_WAKEUP_PREFIX}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    return [
        "systemd-run",
        "--user",
        "--collect",
        "--expand-environment=no",
        f"--unit={unit}",
        f"--on-active={clamped}s",
        "--timer-property=AccuracySec=1s",
        sys.executable,
        str(pathlib.Path(__file__).resolve()),
        "--ledger",
        str(ledger_abs),
        "--events",
        str(events_abs),
        "--state",
        str(state_abs),
        "--arm-wakeup",
    ]


def _stop_timer_quiet(unit_timer: str) -> bool:
    stopped = False
    try:
        proc = subprocess.run(
            ["systemctl", "--user", "stop", unit_timer],
            check=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        stopped = proc.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"warning: failed to stop timer {unit_timer}: {_sanitize_text(str(exc))}", file=sys.stderr)
    try:
        subprocess.run(
            ["systemctl", "--user", "reset-failed", unit_timer],
            check=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    return stopped


def _default_wakeup_runner(cmd: list[str]) -> bool:
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=10.0)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"warning: wakeup command failed: {_sanitize_text(str(exc))}", file=sys.stderr)
        return False
    if proc.returncode != 0:
        detail = _sanitize_text((proc.stderr or proc.stdout or "").strip())
        suffix = f": {detail}" if detail else ""
        print(f"warning: wakeup command exited {proc.returncode}{suffix}", file=sys.stderr)
        return False
    return True


def _plan_dispatch(
    tasks: dict[str, dict],
    prev_last_emitted: dict[str, dict],
    prev_lease_expired: dict[str, int],
    now: dt.datetime,
) -> tuple[list[dict], dict[str, dict], dict[str, int], int | None]:
    epoch = int(now.timestamp())
    ts_iso = _TASKS.iso_utc(now)

    overall = _TASKS.pick_next_ready(tasks, epoch)
    derived = overall["derived"]

    by_repo: dict[str, list[dict]] = {}
    for rec in tasks.values():
        norm_repo = _TASKS.normalize_repo(rec.get("repo"))
        by_repo.setdefault(norm_repo, []).append(rec)

    emitted: list[dict] = []
    next_last: dict[str, dict] = {}

    for norm_repo in sorted(by_repo):
        repo_tasks = by_repo[norm_repo]
        backlog_tasks = [r for r in repo_tasks if r.get("status") == "backlog"]
        backlog_count = len(backlog_tasks)
        ready_count = sum(1 for r in backlog_tasks if derived.get(str(r["id"])) == "ready")

        dec = _TASKS.pick_next_ready(tasks, epoch, repo_filter=norm_repo)
        task_id = dec["next_ready"]
        if task_id is None:
            # Repo is WIP-locked (`open` or `review`), has no backlog, or all backlog
            # tasks are blocked by deps/cycles/retry_wait: clear dedup to re-arm cleanly.
            continue

        chosen = tasks[task_id]
        safe_repo = _sanitize_repo(str(chosen.get("repo") or ""))
        prev = prev_last_emitted.get(safe_repo)
        if prev is not None and prev.get("task_id") == task_id:
            next_last[safe_repo] = dict(prev)
            continue

        event: dict[str, object] = {
            "event": "TASK_READY",
            "event_id": f"task-ready:{safe_repo}:{task_id}:{backlog_count}:{epoch}",
            "epoch": epoch,
            "ts": ts_iso,
            "source": EVENT_SOURCE,
            "repo": safe_repo,
            "task_id": task_id,
            "title": _sanitize_text(str(chosen.get("title") or "")),
            "backlog_count": backlog_count,
            "priority": str(chosen.get("priority") or _TASKS.TASK_DEFAULT_PRIORITY),
            "attempts": int(chosen.get("attempts") or 0),
            "ready_count": ready_count,
        }
        why_clean = _sanitize_text(str(chosen.get("why") or ""))
        if why_clean:
            event["why"] = why_clean
        emitted.append(event)
        next_last[safe_repo] = {
            "task_id": task_id,
            "backlog_count": backlog_count,
            "ts": ts_iso,
        }

    next_lease_expired: dict[str, int] = {}
    for tid in sorted(tasks):
        rec = tasks[tid]
        if rec.get("status") != "open" or rec.get("lease_invalid"):
            continue
        raw_lease = rec.get("lease_until")
        if not isinstance(raw_lease, int) or isinstance(raw_lease, bool) or epoch < raw_lease:
            continue
        next_lease_expired[tid] = raw_lease
        if prev_lease_expired.get(tid) == raw_lease:
            continue
        safe_repo = _sanitize_repo(str(rec.get("repo") or ""))
        lease_ev: dict[str, object] = {
            "event": "TASK_LEASE_EXPIRED",
            "event_id": f"task-lease-expired:{safe_repo}:{tid}:{raw_lease}:{epoch}",
            "epoch": epoch,
            "ts": ts_iso,
            "source": EVENT_SOURCE,
            "repo": safe_repo,
            "task_id": tid,
            "title": _sanitize_text(str(rec.get("title") or "")),
            "lease_until": raw_lease,
            "attempts": int(rec.get("attempts") or 0),
        }
        owner_clean = _sanitize_text(str(rec.get("owner") or ""))
        if owner_clean:
            lease_ev["owner"] = owner_clean
        emitted.append(lease_ev)

    wakeup_at = _compute_next_wakeup(tasks, epoch)
    return emitted, next_last, next_lease_expired, wakeup_at


def _persist_wakeup_unit(state_path: pathlib.Path, unit: str | None) -> None:
    with _flock_path(state_path, "state"):
        last_emitted, last_leases, prev_unit = _read_state(state_path)
        if prev_unit != unit:
            _write_state_atomic(state_path, last_emitted, last_leases, wakeup_unit=unit)


def dispatch(
    ledger_path: pathlib.Path,
    events_path: pathlib.Path,
    state_path: pathlib.Path,
    dry_run: bool = False,
    now_epoch: int | None = None,
    arm_wakeup: bool = False,
    stat_fn: Callable[[pathlib.Path], tuple[int, int, int] | None] | None = None,
    wakeup_runner: Callable[[list[str]], bool] | None = None,
    wakeup_disarmer: Callable[[str], bool] | None = None,
) -> dict:
    _ensure_not_symlink(ledger_path, "ledger")
    _ensure_not_symlink(events_path, "events")
    _ensure_not_symlink(state_path, "state")

    now = (
        dt.datetime.fromtimestamp(now_epoch, tz=dt.timezone.utc)
        if now_epoch is not None
        else _TASKS.utc_now()
    )
    epoch = int(now.timestamp())
    stat_probe = stat_fn or _stat_ledger
    is_default = _is_default_paths(ledger_path, events_path, state_path)

    if dry_run:
        exists, initial_tasks = _read_ledger_fsm(ledger_path)
        if not exists:
            return {
                "ok": True,
                "dry_run": True,
                "ledger_exists": False,
                "emitted_count": 0,
                "candidates": [],
                "wakeup_at": None,
                "wakeup_delay_s": None,
                "wakeup_armed": False,
                "wakeup_disarmed": False,
                "passes": 1,
                "rescan_truncated": False,
            }
        prev_last, prev_leases, _ = _read_state(state_path)
        candidates, _, _, wakeup_at = _plan_dispatch(initial_tasks, prev_last, prev_leases, now)
        delay_s = (
            max(WAKEUP_MIN_S, min(wakeup_at - epoch, WAKEUP_MAX_S))
            if wakeup_at is not None and wakeup_at > epoch
            else None
        )
        return {
            "ok": True,
            "dry_run": True,
            "ledger_exists": True,
            "emitted_count": len(candidates),
            "candidates": candidates,
            "wakeup_at": wakeup_at,
            "wakeup_delay_s": delay_s,
            "wakeup_armed": False,
            "wakeup_disarmed": False,
            "passes": 1,
            "rescan_truncated": False,
        }

    # Fail closed on missing/corrupt/symlink/FIFO ledger before creating state lock.
    exists_pre, _ = _read_ledger_fsm(ledger_path)
    if not exists_pre:
        return {
            "ok": True,
            "dry_run": False,
            "ledger_exists": False,
            "emitted_count": 0,
            "candidates": [],
            "wakeup_at": None,
            "wakeup_delay_s": None,
            "wakeup_armed": False,
            "wakeup_disarmed": False,
            "passes": 1,
            "rescan_truncated": False,
        }

    all_emitted: list[dict] = []
    wakeup_at: int | None = None
    passes = 0
    rescan_truncated = False
    prev_wakeup_unit: str | None = None

    with _flock_path(state_path, "state"):
        prev_last, prev_leases, prev_wakeup_unit = _read_state(state_path)
        for pass_idx in range(1, MAX_RESCAN_PASSES + 1):
            passes = pass_idx
            st_before = stat_probe(ledger_path)
            if st_before is None:
                if pass_idx == 1:
                    return {
                        "ok": True,
                        "dry_run": False,
                        "ledger_exists": False,
                        "emitted_count": 0,
                        "candidates": [],
                        "wakeup_at": None,
                        "wakeup_delay_s": None,
                        "wakeup_armed": False,
                        "wakeup_disarmed": False,
                        "passes": passes,
                        "rescan_truncated": False,
                    }
                break
            exists_locked, tasks = _read_ledger_fsm(ledger_path)
            if not exists_locked:
                break
            emitted, next_last, next_leases, wakeup_at = _plan_dispatch(
                tasks, prev_last, prev_leases, now
            )
            if emitted:
                _append_events(events_path, emitted)
                all_emitted.extend(emitted)
            if next_last != prev_last or next_leases != prev_leases:
                _write_state_atomic(state_path, next_last, next_leases, wakeup_unit=prev_wakeup_unit)
                prev_last = next_last
                prev_leases = next_leases
            st_after = stat_probe(ledger_path)
            if st_after == st_before:
                rescan_truncated = False
                break
            if pass_idx == MAX_RESCAN_PASSES:
                rescan_truncated = True

    wakeup_delay_s = (
        max(WAKEUP_MIN_S, min(wakeup_at - epoch, WAKEUP_MAX_S))
        if wakeup_at is not None and wakeup_at > epoch
        else None
    )
    wakeup_armed = False
    wakeup_disarmed = False
    prev_stop_timer = (
        f"{DEFAULT_WAKEUP_UNIT}.timer"
        if is_default
        else (f"{prev_wakeup_unit}.timer" if prev_wakeup_unit else None)
    )

    if arm_wakeup and wakeup_delay_s is not None:
        unit_name = (
            DEFAULT_WAKEUP_UNIT
            if is_default
            else f"{CUSTOM_WAKEUP_PREFIX}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )
        cmd = _build_wakeup_cmd(
            wakeup_delay_s, ledger_path, events_path, state_path, unit_name=unit_name
        )
        if prev_stop_timer is not None:
            if wakeup_disarmer is not None:
                wakeup_disarmer(prev_stop_timer)
            elif wakeup_runner is None:
                _stop_timer_quiet(prev_stop_timer)
        runner = wakeup_runner or _default_wakeup_runner
        try:
            wakeup_armed = bool(runner(cmd))
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"warning: wakeup runner failed: {_sanitize_text(str(exc))}", file=sys.stderr)
            wakeup_armed = False
        if wakeup_armed and not is_default:
            _persist_wakeup_unit(state_path, unit_name)
    elif arm_wakeup and wakeup_delay_s is None:
        target_timer = prev_stop_timer or (f"{CUSTOM_WAKEUP_PREFIX}.timer" if not is_default else None)
        if target_timer is not None:
            if wakeup_disarmer is not None:
                wakeup_disarmed = bool(wakeup_disarmer(target_timer))
            elif wakeup_runner is None:
                wakeup_disarmed = _stop_timer_quiet(target_timer)
        if not is_default and prev_wakeup_unit is not None:
            _persist_wakeup_unit(state_path, None)

    return {
        "ok": True,
        "dry_run": False,
        "ledger_exists": True,
        "emitted_count": len(all_emitted),
        "candidates": all_emitted,
        "wakeup_at": wakeup_at,
        "wakeup_delay_s": wakeup_delay_s,
        "wakeup_armed": wakeup_armed,
        "wakeup_disarmed": wakeup_disarmed,
        "passes": passes,
        "rescan_truncated": rescan_truncated,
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
            {"op": "add", "id": "t1", "title": f"First {secret}", "status": "backlog", "repo": "Demo", "priority": "p1", "ts": "2026-12-29T10:00:00Z"},
            {"op": "add", "id": "b1", "title": "Blocked", "status": "blocked_owner", "repo": "wait", "ts": "2026-12-29T09:00:00Z"},
            {"op": "add", "id": "o1", "title": "Open", "status": "open", "repo": "busy", "ts": "2026-12-29T08:00:00Z"},
            {"op": "add", "id": "q1", "title": "Queued", "status": "backlog", "repo": "busy", "ts": "2026-12-29T09:00:00Z"},
        ]
        _w(ledger, rows)
        dry = dispatch(ledger, events, state, dry_run=True)
        assert dry["emitted_count"] == 1 and not events.exists() and not state.exists()

        # 3. Live emit picks oldest/highest priority, normalizes repo, redacts secret, respects WIP=1.
        r1 = dispatch(ledger, events, state)
        evs = _r(events)
        assert r1["emitted_count"] == 1 and len(evs) == 1
        assert evs[0]["repo"] == "demo" and evs[0]["task_id"] == "t1" and evs[0]["backlog_count"] == 2
        assert evs[0]["priority"] == "p1" and evs[0]["ready_count"] == 2
        assert secret not in evs[0]["title"] and "[REDACTED]" in evs[0]["title"]

        # 4. Dedup suppresses second unchanged run.
        r2 = dispatch(ledger, events, state)
        assert r2["emitted_count"] == 0 and len(_r(events)) == 1

        # 5. Re-arm on open -> review -> done emits t2.
        rows.append({"op": "set", "id": "t1", "status": "open", "ts": "2026-12-29T12:00:00Z"})
        rows.append({"op": "set", "id": "t1", "status": "review", "ts": "2026-12-29T12:30:00Z"})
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
        description="Emit deduped TASK_READY / TASK_LEASE_EXPIRED events using pure-tasks FSM",
    )
    p.add_argument("--ledger", default=str(DEFAULT_LEDGER), help="Path to tasks.jsonl ledger")
    p.add_argument("--events", default=str(DEFAULT_EVENTS), help="Path to chief-events.jsonl")
    p.add_argument("--state", default=str(DEFAULT_STATE), help="Path to dispatcher dedup state JSON")
    p.add_argument("--now", default=None, help="Override clock (epoch seconds or RFC3339 UTC)")
    p.add_argument("--arm-wakeup", action="store_true", help="Arm one-shot systemd-run wakeup timer for future retry/lease")
    p.add_argument("--no-wakeup", action="store_true", help="Disable wakeup timer even if --arm-wakeup is set")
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
        now_ep = _TASKS.parse_now_epoch(args.now) if args.now is not None else None
        summary = dispatch(
            ledger,
            events,
            state,
            dry_run=bool(args.dry_run),
            now_epoch=now_ep,
            arm_wakeup=bool(args.arm_wakeup) and not bool(args.no_wakeup),
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    elif summary["emitted_count"] > 0:
        tag = "DRY_RUN" if summary["dry_run"] else "EMITTED"
        for ev in summary["candidates"]:
            if ev["event"] == "TASK_READY":
                print(
                    f"{tag} TASK_READY repo={ev['repo']} task_id={ev['task_id']} "
                    f"priority={ev.get('priority', 'p2')} backlog={ev['backlog_count']}"
                )
            else:
                print(
                    f"{tag} {ev['event']} repo={ev['repo']} task_id={ev['task_id']}"
                )
    return 0


if __name__ == "__main__":
    sys.exit(main())
