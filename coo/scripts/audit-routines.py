#!/usr/bin/env python3
"""Read-only audit of user systemd routines, overlaps/drift, waivers, and state/memory health.

Stdlib only. Strictly read-only: never writes, deletes, disables units, or runs mutating commands.
Privacy-safe: skips Environment=/EnvironmentFile=, prints ExecStart basename only (plus safe short
subcommand), and outputs aggregate counts only for alert-waivers.json.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_SMALL_BYTES = 2 * 1024 * 1024
MAX_JSONL_BYTES = 16 * 1024 * 1024
MAX_DESCRIPTION_LEN = 160
TIGHT_CADENCE_SECONDS = 60

INTERPRETER_RE = re.compile(
    r"^(?:python(?:\d+(?:\.\d+)*)?|node|nodejs|sh|bash|dash|zsh|perl|ruby)$",
    re.IGNORECASE,
)
SAFE_SUBCMD_RE = re.compile(r"^[a-z][a-z-]{1,23}$")
SAFE_SCRIPT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
SAFE_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:@-]{0,127}$")
MAX_STATUS_KEYS = 16
ALLOWED_STATUS_TOKENS = frozenset(
    {
        "open",
        "closed",
        "backlog",
        "review",
        "blocked_owner",
        "done",
        "dropped",
        "applied",
        "deferred_cap",
        "pending",
        "approved",
        "rejected",
        "owner_correction",
        "repeat_failure",
        "rule_delta",
        "warn",
        "bad",
        "error",
        "ok",
        "info",
        "failed",
        "success",
        "timeout",
        "stale",
        "skipped",
        "active",
        "resolved",
        "suppressed",
        "recovered",
        "unlogged_owner_task",
        "repo_unclean",
        "worker_waiting",
        "worker_report",
        "stuck_paste",
        "errors_log",
        "discord_unhealthy",
        "service_down",
        "check",
        "patrol",
        "drift",
        "backup",
        "compact",
        "sync",
    }
)
ENV_FLAGS_WITH_ARG = {"-u", "-C", "-S"}
ENV_LONG_FLAGS_WITH_ARG = {"--unset", "--chdir", "--split-string"}
SECRET_PREFIXES = ("sk-", "ghp_", "gho_", "ghs_", "ghu_", "xox", "AKIA", "AIza", "eyJ")
SCRIPT_EXTS = (".py", ".sh", ".js", ".mjs", ".cjs", ".ts", ".pl", ".rb")
INTERPRETER_FLAGS_WITH_ARG = {"-W", "-X"}
INTERPRETER_STOP_FLAGS = {"-c", "-m", "-e"}
WEEKDAY_RE = re.compile(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)(?:(?:\.\.|,)(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun))*$",
    re.IGNORECASE,
)
DATE_PART_RE = re.compile(r"^[\d*.,/~-]+$")
ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
TIMESPAN_UNIT_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(usec|us|msec|ms|seconds?|secs?|s|minutes?|mins?|min|m|hours?|hrs?|hr|h|days?|d|weeks?|w)?",
    re.IGNORECASE,
)

CALENDAR_SHORTHANDS = {
    "minutely": 60,
    "hourly": 3600,
    "daily": 86400,
    "weekly": 604800,
    "monthly": 2592000,
    "quarterly": 7776000,
    "semiannually": 15552000,
    "yearly": 31536000,
    "annually": 31536000,
}

JSONL_TARGETS = (
    ("state", "pure/learn-signals.jsonl", "learn-signals.jsonl"),
    ("state", "pure/learn-proposals.jsonl", "learn-proposals.jsonl"),
    ("state", "pure/insights-archive.jsonl", "insights-archive.jsonl"),
    ("state", "pure/watchdog-events.jsonl", "watchdog-events.jsonl"),
    ("data", "chief/tasks.jsonl", "tasks.jsonl"),
)

STATE_FILE_TARGETS = (
    ("config", "pure/LEARNED-INDEX.local.md", "LEARNED-INDEX.local.md"),
    ("data", "chief/handoff-snapshot.md", "handoff-snapshot.md"),
    ("state", "pure/known-models.json", "known-models.json"),
    ("state", "pure/doc-learn-state.json", "doc-learn-state.json"),
    ("state", "pure/upstream-repos.json", "upstream-repos.json"),
    ("state", "pure/watchdog-state.json", "watchdog-state.json"),
    ("state", "pure/auto-compact-status.json", "auto-compact-status.json"),
    ("docs", "INSIGHTS.local.md", "INSIGHTS.local.md"),
    ("docs", "OPS-INDEX.local.md", "OPS-INDEX.local.md"),
)


def _positive_int(raw: str) -> int:
    val = int(raw)
    if val <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return val


def _non_negative_int(raw: str) -> int:
    val = int(raw)
    if val < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return val


def _parse_iso_dt(raw: str) -> dt.datetime:
    s = raw.strip()
    if not s:
        raise ValueError("empty timestamp")
    if ISO_DATE_RE.match(s):
        d = dt.date.fromisoformat(s)
        return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _parse_now(raw: str | None) -> dt.datetime:
    if raw is None:
        return dt.datetime.now(dt.timezone.utc)
    return _parse_iso_dt(raw)


def _iso_utc(ts: dt.datetime | float) -> str:
    if isinstance(ts, (int, float)):
        d = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    else:
        d = ts.astimezone(dt.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_text(s: str, max_len: int = MAX_DESCRIPTION_LEN) -> str:
    cleaned = "".join(ch if ch.isprintable() and ch not in "\r\n\t" else " " for ch in s)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _display_path(path: Path | str) -> str:
    text = str(path)
    home = str(Path.home())
    if home and home != "/" and text.startswith(home + "/"):
        return "~" + text[len(home) :]
    return text


def _read_regular_bytes(path: Path, max_bytes: int) -> tuple[bytes, os.stat_result]:
    """Hardened read using O_NOFOLLOW | O_NONBLOCK, S_ISREG, and bounded byte cap."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), os.O_RDONLY | nofollow | nonblock)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "refusing non-regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"exceeds max size ({max_bytes} bytes)")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"exceeds max size ({max_bytes} bytes)")
    return raw, st


def _read_regular_text(path: Path, max_bytes: int) -> tuple[str, os.stat_result]:
    raw, st = _read_regular_bytes(path, max_bytes)
    return raw.decode("utf-8"), st


def _describe_read_error(exc: Exception) -> str:
    if isinstance(exc, OSError):
        if exc.errno == errno.ELOOP:
            return "symlink refused"
        if exc.errno == errno.EINVAL:
            return "non-regular file refused"
        if exc.errno == errno.EACCES:
            return "permission denied"
        return f"os error ({errno.errorcode.get(exc.errno or 0, str(exc.errno))})"
    if isinstance(exc, UnicodeDecodeError):
        return "invalid utf-8"
    if isinstance(exc, ValueError):
        return str(exc)
    return exc.__class__.__name__


def _is_safe_unit_name(name: str) -> bool:
    if not name or not SAFE_UNIT_NAME_RE.match(name):
        return False
    if "/" in name or "\\" in name or ".." in name:
        return False
    return True


def _looks_secret_token(tok: str) -> bool:
    if any(tok.startswith(pfx) for pfx in SECRET_PREFIXES):
        return True
    if len(tok) >= 24:
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        if (has_upper and has_lower and has_digit) or (has_digit and len(tok) >= 32):
            return True
    return False


def _parse_exec_start(raw: str) -> tuple[str, str | None, str]:
    """Return (exec_bin_basename, safe_subcommand_or_None, target_key).

    Never returns raw arguments, paths, env vars, or potential secrets.
    """
    cmd = raw.strip()
    while cmd and cmd[0] in "-@+!:":
        if cmd.startswith("!!"):
            cmd = cmd[2:].lstrip()
        else:
            cmd = cmd[1:].lstrip()
    if not cmd:
        return "", None, ""
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        tokens = cmd.split()
    if not tokens:
        return "", None, ""

    idx = 0
    # Unwrap /usr/bin/env [-flags] [KEY=VAL ...] real_bin ...
    if os.path.basename(tokens[0]) == "env":
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                idx += 1
                break
            if tok in ENV_FLAGS_WITH_ARG or tok in ENV_LONG_FLAGS_WITH_ARG:
                idx += 2
                continue
            if tok.startswith(("-u", "-C", "-S")):
                idx += 1
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            if "=" in tok and not tok.startswith("/"):
                idx += 1
                continue
            break
        if idx >= len(tokens):
            return "env", None, ""

    exe_tok = tokens[idx]
    exec_bin = _clean_text(os.path.basename(exe_tok), 64)
    if not exec_bin:
        return "", None, ""
    rest = tokens[idx + 1 :]

    if INTERPRETER_RE.match(exec_bin):
        script_base = ""
        r_idx = 0
        while r_idx < len(rest):
            tok = rest[r_idx]
            if tok == "--":
                r_idx += 1
                continue
            if tok in INTERPRETER_STOP_FLAGS:
                break
            if tok in INTERPRETER_FLAGS_WITH_ARG:
                r_idx += 2
                continue
            if tok.startswith("-"):
                r_idx += 1
                continue
            if "/" in tok or tok.endswith(SCRIPT_EXTS):
                cand = os.path.basename(tok)
                if SAFE_SCRIPT_RE.match(cand) and not _looks_secret_token(cand):
                    script_base = cand
            break
        return exec_bin, None, script_base

    subcmd: str | None = None
    if rest:
        cand = rest[0]
        if SAFE_SUBCMD_RE.match(cand) and not _looks_secret_token(cand):
            subcmd = cand
    target_key = exec_bin if SAFE_SCRIPT_RE.match(exec_bin) else ""
    return exec_bin, subcmd, target_key


def _parse_unit_file(text: str) -> dict[str, list[str]]:
    """Parse systemd unit directives we care about, skipping Environment*= completely."""
    result: dict[str, list[str]] = {
        "description": [],
        "on_calendar": [],
        "on_boot_sec": [],
        "on_startup_sec": [],
        "on_unit_active_sec": [],
        "on_unit_inactive_sec": [],
        "unit": [],
        "exec_start": [],
    }
    raw_lines = text.splitlines()
    logical_lines: list[str] = []
    buf = ""
    for line in raw_lines:
        stripped = line.strip()
        if not buf and (not stripped or stripped.startswith("#") or stripped.startswith(";")):
            continue
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
        else:
            logical_lines.append(buf + line)
            buf = ""
    if buf:
        logical_lines.append(buf)

    section = ""
    for line in logical_lines:
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
            continue
        if "=" not in s:
            continue
        key, val = s.split("=", 1)
        key_l = key.strip().lower()
        val_s = val.strip()

        # Privacy guard: never store or inspect Environment / EnvironmentFile lines.
        if key_l in ("environment", "environmentfile"):
            continue

        if section == "unit" and key_l == "description":
            if val_s:
                result["description"].append(_clean_text(val_s))
        elif section == "timer":
            if key_l == "oncalendar":
                if val_s == "":
                    result["on_calendar"].clear()
                else:
                    result["on_calendar"].append(" ".join(val_s.split()))
            elif key_l == "onbootsec":
                if val_s == "":
                    result["on_boot_sec"].clear()
                else:
                    result["on_boot_sec"].append(val_s)
            elif key_l == "onstartupsec":
                if val_s == "":
                    result["on_startup_sec"].clear()
                else:
                    result["on_startup_sec"].append(val_s)
            elif key_l == "onunitactivesec":
                if val_s == "":
                    result["on_unit_active_sec"].clear()
                else:
                    result["on_unit_active_sec"].append(val_s)
            elif key_l == "onunitinactivesec":
                if val_s == "":
                    result["on_unit_inactive_sec"].clear()
                else:
                    result["on_unit_inactive_sec"].append(val_s)
            elif key_l == "unit":
                if val_s:
                    result["unit"] = [val_s]
        elif section == "service" and key_l == "execstart":
            if val_s == "":
                result["exec_start"].clear()
            else:
                result["exec_start"].append(val_s)
    return result


def _parse_timespan_seconds(spec: str) -> float | None:
    s = spec.strip()
    if not s:
        return None
    total = 0.0
    pos = 0
    matched = False
    for m in TIMESPAN_UNIT_RE.finditer(s):
        between = s[pos : m.start()].strip()
        if between:
            return None
        pos = m.end()
        num = float(m.group(1))
        unit = (m.group(2) or "s").lower()
        if unit in ("usec", "us"):
            mult = 1e-6
        elif unit in ("msec", "ms"):
            mult = 1e-3
        elif unit in ("s", "sec", "secs", "second", "seconds"):
            mult = 1.0
        elif unit in ("m", "min", "mins", "minute", "minutes"):
            mult = 60.0
        elif unit in ("h", "hr", "hrs", "hour", "hours"):
            mult = 3600.0
        elif unit in ("d", "day", "days"):
            mult = 86400.0
        elif unit in ("w", "week", "weeks"):
            mult = 604800.0
        else:
            return None
        total += num * mult
        matched = True
    if not matched or s[pos:].strip():
        return None
    return total


def _split_calendar(expr: str) -> tuple[str | None, str | None, str | None, str | None]:
    """Split OnCalendar expression into (weekday, date, time, tz)."""
    norm = " ".join(expr.split())
    low = norm.lower()
    if low in CALENDAR_SHORTHANDS:
        return None, None, low, None
    tokens = norm.split(" ")
    weekday: str | None = None
    date_part: str | None = None
    time_part: str | None = None
    tz: str | None = None
    if tokens and WEEKDAY_RE.match(tokens[0]):
        weekday = tokens.pop(0)
    if tokens and ":" not in tokens[-1] and not DATE_PART_RE.match(tokens[-1]):
        tz = tokens.pop(-1)
    if len(tokens) == 1:
        if ":" in tokens[0]:
            time_part = tokens[0]
        else:
            date_part = tokens[0]
    elif len(tokens) >= 2:
        date_part = tokens[0]
        time_part = tokens[1]
    return weekday, date_part, time_part, tz


def _has_utc_tz(expr: str) -> bool:
    _, _, _, tz = _split_calendar(expr)
    if not tz:
        return False
    return tz.upper() in ("UTC", "ETC/UTC", "GMT", "Z")


def _count_cron_field(field: str) -> int | None:
    if field in ("*", ""):
        return None
    if "/" in field:
        return None
    parts = [p for p in field.split(",") if p]
    if not parts:
        return None
    return len(parts)


def _step_value(field: str) -> int | None:
    if "/" not in field:
        return None
    _, step_s = field.split("/", 1)
    if step_s.isdigit():
        val = int(step_s)
        return val if val > 0 else None
    return None


def _estimate_calendar_seconds(expr: str) -> float | None:
    weekday, date_part, time_part, _ = _split_calendar(expr)
    if time_part in CALENDAR_SHORTHANDS:
        return float(CALENDAR_SHORTHANDS[time_part])
    if time_part is None:
        if date_part:
            return 86400.0
        return None
    fields = time_part.split(":")
    if len(fields) == 2:
        hour_f, min_f = fields
        sec_f = "00"
    elif len(fields) == 3:
        hour_f, min_f, sec_f = fields
    else:
        return None

    sec_step = _step_value(sec_f)
    if sec_step is not None:
        return float(sec_step)
    if sec_f == "*":
        return 1.0

    min_step = _step_value(min_f)
    if min_step is not None:
        return float(min_step * 60)
    if min_f == "*":
        return 60.0

    hour_step = _step_value(hour_f)
    if hour_step is not None:
        return float(hour_step * 3600)
    if hour_f == "*":
        m_cnt = _count_cron_field(min_f) or 1
        return 3600.0 / m_cnt

    h_cnt = _count_cron_field(hour_f) or 1
    m_cnt = _count_cron_field(min_f) or 1
    if date_part and "-" in date_part:
        dparts = date_part.split("-")
        if len(dparts) == 3 and dparts[2] not in ("*", ""):
            if dparts[1] not in ("*", ""):
                return 31536000.0 / max(1, h_cnt * m_cnt)
            return 2592000.0 / max(1, h_cnt * m_cnt)
    if weekday and ".." not in weekday:
        w_cnt = len([w for w in weekday.split(",") if w])
        if w_cnt > 0:
            return 604800.0 / max(1, w_cnt * h_cnt * m_cnt)
    return 86400.0 / max(1, h_cnt * m_cnt)


def _estimate_timer_cadence(timer: dict[str, Any]) -> float | None:
    candidates: list[float] = []
    for key in ("on_unit_active_sec", "on_unit_inactive_sec"):
        for spec in timer.get(key, []):
            sec = _parse_timespan_seconds(spec)
            if sec is not None and sec > 0:
                candidates.append(sec)
    cal_exprs: list[str] = timer.get("on_calendar", [])
    if cal_exprs:
        cal_secs = [_estimate_calendar_seconds(e) for e in cal_exprs]
        valid = [s for s in cal_secs if s is not None and s > 0]
        if valid:
            if len(valid) > 1 and all(s == 86400.0 for s in valid):
                candidates.append(86400.0 / len(valid))
            else:
                candidates.append(min(valid))
    if not candidates:
        return None
    val = min(candidates)
    return round(val, 2)


def _run_systemctl(args: list[str]) -> tuple[int, str, str]:
    env = os.environ.copy()
    env["TZ"] = "UTC"
    env["LC_ALL"] = "C"
    proc = subprocess.run(
        ["systemctl", "--user", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=5,
        env=env,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _parse_show_blocks(output: str) -> dict[str, dict[str, str]]:
    units: dict[str, dict[str, str]] = {}
    for block in output.strip().split("\n\n"):
        if not block.strip():
            continue
        props: dict[str, str] = {}
        for line in block.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        uid = props.get("Id")
        if uid:
            units[uid] = props
    return units


def _parse_systemd_ts(raw: str | None) -> dt.datetime | None:
    if not raw:
        return None
    s = raw.strip()
    if not s or s.lower() in ("n/a", "0", "infinity"):
        return None
    # Strip optional weekday prefix like "Wed 2026-12-30 15:50:00 UTC"
    parts = s.split()
    if len(parts) >= 3 and len(parts[0]) == 3 and parts[0].isalpha():
        core = " ".join(parts[1:])
    else:
        core = s
    for fmt in ("%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = dt.datetime.strptime(core, fmt)
            if parsed.year <= 1970 and parsed.month == 1 and parsed.day == 1:
                return None
            return parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    try:
        parsed = _parse_iso_dt(core)
        if parsed.timestamp() <= 0:
            return None
        return parsed
    except ValueError:
        return None


def _collect_live_systemctl(
    timer_names: list[str],
    service_names: list[str],
    warnings: list[str],
) -> tuple[bool, set[str], dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    enabled_set: set[str] = set()
    timer_props: dict[str, dict[str, str]] = {}
    svc_props: dict[str, dict[str, str]] = {}
    try:
        rc, out, _ = _run_systemctl(["list-unit-files", "--type=timer", "--no-legend", "--no-pager"])
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        warnings.append(f"systemctl unavailable: {exc.__class__.__name__}")
        return False, enabled_set, timer_props, svc_props
    if rc != 0:
        warnings.append(f"systemctl list-unit-files returned rc={rc}")
        return False, enabled_set, timer_props, svc_props

    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 2 and cols[1] in ("enabled", "enabled-runtime"):
            enabled_set.add(cols[0])

    safe_timers = sorted(set(t for t in timer_names if _is_safe_unit_name(t)))
    if safe_timers:
        try:
            rc_t, out_t, _ = _run_systemctl(
                ["show", "--property=Id,Unit,LastTriggerUSec,NextElapseUSecRealtime", "--", *safe_timers]
            )
            if rc_t == 0:
                timer_props = _parse_show_blocks(out_t)
            else:
                warnings.append(f"systemctl show timers returned rc={rc_t}")
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            warnings.append(f"systemctl show timers failed: {exc.__class__.__name__}")

    unique_svcs = sorted(set(s for s in service_names if _is_safe_unit_name(s)))
    if unique_svcs:
        try:
            rc_s, out_s, _ = _run_systemctl(
                ["show", "--property=Id,ActiveState,SubState,Result", "--", *unique_svcs]
            )
            if rc_s == 0:
                svc_props = _parse_show_blocks(out_s)
            else:
                warnings.append(f"systemctl show services returned rc={rc_s}")
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            warnings.append(f"systemctl show services failed: {exc.__class__.__name__}")

    return True, enabled_set, timer_props, svc_props


def _audit_timers(
    systemd_dir: Path,
    no_systemctl: bool,
    warnings: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    if not systemd_dir.is_dir():
        warnings.append(f"systemd dir missing: {_display_path(systemd_dir)}")
        return [], False

    wants_dir = systemd_dir / "timers.target.wants"
    wants_enabled: set[str] = set()
    if wants_dir.is_dir():
        try:
            for entry in os.scandir(wants_dir):
                if entry.name.endswith(".timer"):
                    wants_enabled.add(entry.name)
        except OSError as exc:
            warnings.append(f"cannot scan timers.target.wants: {_describe_read_error(exc)}")

    timer_files: list[Path] = []
    try:
        for entry in sorted(os.scandir(systemd_dir), key=lambda e: e.name):
            if entry.name.endswith(".timer"):
                timer_files.append(Path(entry.path))
    except OSError as exc:
        warnings.append(f"cannot scan systemd dir: {_describe_read_error(exc)}")
        return [], False

    parsed_timers: list[dict[str, Any]] = []
    for tpath in timer_files:
        if not _is_safe_unit_name(tpath.name):
            warnings.append("skip unsafe timer filename")
            continue
        try:
            text, _ = _read_regular_text(tpath, MAX_SMALL_BYTES)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            warnings.append(f"skip timer {tpath.name}: {_describe_read_error(exc)}")
            continue
        tdata = _parse_unit_file(text)
        raw_unit = tdata["unit"][0] if tdata["unit"] else f"{tpath.stem}.service"
        unit_name = raw_unit if _is_safe_unit_name(raw_unit) else ""
        if not unit_name:
            warnings.append(f"skip unsafe Unit= directive in {tpath.name}")
        svc_desc = ""
        exec_bin = ""
        exec_subcmd: str | None = None
        target_key = ""
        if unit_name:
            svc_path = systemd_dir / unit_name
            if os.path.lexists(svc_path):
                try:
                    stext, _ = _read_regular_text(svc_path, MAX_SMALL_BYTES)
                    sdata = _parse_unit_file(stext)
                    if sdata["description"]:
                        svc_desc = sdata["description"][0]
                    if sdata["exec_start"]:
                        exec_bin, exec_subcmd, target_key = _parse_exec_start(sdata["exec_start"][-1])
                except (OSError, ValueError, UnicodeDecodeError) as exc:
                    warnings.append(f"skip service {unit_name}: {_describe_read_error(exc)}")

        timer_obj: dict[str, Any] = {
            "timer": tpath.name,
            "unit": unit_name,
            "description": tdata["description"][0] if tdata["description"] else svc_desc,
            "on_calendar": tdata["on_calendar"],
            "on_boot_sec": tdata["on_boot_sec"],
            "on_startup_sec": tdata["on_startup_sec"],
            "on_unit_active_sec": tdata["on_unit_active_sec"],
            "on_unit_inactive_sec": tdata["on_unit_inactive_sec"],
            "exec_bin": exec_bin,
            "exec_subcommand": exec_subcmd,
            "target_key": target_key,
            "enabled": tpath.name in wants_enabled,
            "enabled_source": "wants_symlink" if tpath.name in wants_enabled else "none",
            "last_trigger": None,
            "next_elapse": None,
            "service_active_state": None,
            "service_sub_state": None,
            "service_result": None,
        }
        timer_obj["cadence_seconds"] = _estimate_timer_cadence(timer_obj)
        parsed_timers.append(timer_obj)

    systemctl_available = False
    if not no_systemctl:
        systemctl_available, sys_enabled, t_props, s_props = _collect_live_systemctl(
            [t["timer"] for t in parsed_timers],
            [t["unit"] for t in parsed_timers],
            warnings,
        )
        if systemctl_available:
            for t in parsed_timers:
                in_wants = t["timer"] in wants_enabled
                in_sys = t["timer"] in sys_enabled
                t["enabled"] = in_wants or in_sys
                if in_wants and in_sys:
                    t["enabled_source"] = "both"
                elif in_wants:
                    t["enabled_source"] = "wants_symlink"
                elif in_sys:
                    t["enabled_source"] = "systemctl"
                else:
                    t["enabled_source"] = "none"

                tp = t_props.get(t["timer"], {})
                lt = _parse_systemd_ts(tp.get("LastTriggerUSec"))
                ne = _parse_systemd_ts(tp.get("NextElapseUSecRealtime"))
                t["last_trigger"] = _iso_utc(lt) if lt else None
                t["next_elapse"] = _iso_utc(ne) if ne else None

                sp = s_props.get(t["unit"], {})
                if sp:
                    t["service_active_state"] = sp.get("ActiveState") or None
                    t["service_sub_state"] = sp.get("SubState") or None
                    t["service_result"] = sp.get("Result") or None

    return parsed_timers, systemctl_available


def _analyze_overlaps_and_drift(timers: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    by_target: dict[str, list[dict[str, Any]]] = {}
    for t in timers:
        key = t.get("target_key") or ""
        if key:
            by_target.setdefault(key, []).append(t)

    binary_overlaps: list[dict[str, Any]] = []
    for key in sorted(by_target):
        group = by_target[key]
        if len(group) >= 2:
            binary_overlaps.append(
                {
                    "target_key": key,
                    "timers": [g["timer"] for g in group],
                    "enabled_timers": [g["timer"] for g in group if g["enabled"]],
                    "severity": "review",
                }
            )

    by_calendar: dict[str, list[str]] = {}
    tight_timers: list[str] = []
    for t in timers:
        if not t["enabled"]:
            continue
        seen_exprs: set[str] = set()
        for expr in t.get("on_calendar", []):
            norm = " ".join(expr.split())
            if norm and norm not in seen_exprs:
                seen_exprs.add(norm)
                by_calendar.setdefault(norm, []).append(t["timer"])
        cadence = t.get("cadence_seconds")
        if cadence is not None and cadence <= TIGHT_CADENCE_SECONDS:
            tight_timers.append(t["timer"])

    schedule_overlaps: list[dict[str, Any]] = []
    for expr in sorted(by_calendar):
        names = sorted(by_calendar[expr])
        if len(names) >= 2:
            schedule_overlaps.append(
                {
                    "kind": "identical_on_calendar",
                    "expression": expr,
                    "timers": names,
                    "severity": "review",
                }
            )
    if len(tight_timers) >= 2:
        schedule_overlaps.append(
            {
                "kind": "tight_cadence_cluster",
                "threshold_seconds": TIGHT_CADENCE_SECONDS,
                "timers": sorted(tight_timers),
                "severity": "info",
            }
        )

    drift: list[dict[str, Any]] = []
    for t in timers:
        desc = t.get("description") or ""
        cadence = t.get("cadence_seconds")
        on_cal = t.get("on_calendar") or []
        tname = t["timer"]
        if re.search(r"\bhourly\b", desc, re.IGNORECASE) and cadence is not None and cadence < 3600:
            drift.append(
                {
                    "timer": tname,
                    "kind": "hourly_subhourly_drift",
                    "detail": f"description mentions hourly but cadence is ~{cadence:g}s",
                    "severity": "review",
                }
            )
        if re.search(r"\bUTC\b", desc) and on_cal:
            missing = [e for e in on_cal if not _has_utc_tz(e)]
            if missing:
                drift.append(
                    {
                        "timer": tname,
                        "kind": "utc_missing_tz_drift",
                        "detail": "description mentions UTC but OnCalendar lacks UTC timezone token",
                        "severity": "review",
                    }
                )
        if "daily" in tname.lower() and cadence is not None and cadence < 3600:
            drift.append(
                {
                    "timer": tname,
                    "kind": "daily_high_frequency_drift",
                    "detail": f"unit name contains daily but cadence is ~{cadence:g}s",
                    "severity": "review",
                }
            )

    return {
        "binary_overlaps": binary_overlaps,
        "schedule_overlaps": schedule_overlaps,
        "drift": drift,
    }


def _analyze_idle_or_failed(
    timers: list[dict[str, Any]],
    systemctl_available: bool,
    now: dt.datetime,
    stale_days: int,
) -> dict[str, list[dict[str, Any]]]:
    failed: list[dict[str, Any]] = []
    never_triggered: list[dict[str, Any]] = []
    stale_triggers: list[dict[str, Any]] = []
    disabled: list[dict[str, Any]] = []

    for t in timers:
        if not t["enabled"]:
            disabled.append(
                {
                    "timer": t["timer"],
                    "unit": t["unit"],
                    "target_key": t["target_key"],
                }
            )
            continue

        if not systemctl_available:
            continue

        res = (t.get("service_result") or "").lower()
        act = (t.get("service_active_state") or "").lower()
        if (res and res not in ("success", "n/a")) or act == "failed":
            failed.append(
                {
                    "timer": t["timer"],
                    "unit": t["unit"],
                    "active_state": t.get("service_active_state"),
                    "sub_state": t.get("service_sub_state"),
                    "result": t.get("service_result"),
                }
            )

        lt_raw = t.get("last_trigger")
        if lt_raw is None:
            never_triggered.append({"timer": t["timer"], "unit": t["unit"]})
        else:
            lt_dt = _parse_iso_dt(lt_raw)
            age_days = (now - lt_dt).total_seconds() / 86400.0
            if age_days > stale_days:
                stale_triggers.append(
                    {
                        "timer": t["timer"],
                        "unit": t["unit"],
                        "last_trigger": lt_raw,
                        "age_days": round(age_days, 1),
                    }
                )

    return {
        "failed": failed,
        "never_triggered": never_triggered,
        "stale_triggers": stale_triggers,
        "disabled": disabled,
    }


def _audit_alert_waivers(
    waivers_path: Path,
    now: dt.datetime,
    expiry_warn_days: int,
    warnings: list[str],
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "path": _display_path(waivers_path),
        "exists": False,
        "size_bytes": 0,
        "total": 0,
        "active": 0,
        "expired": 0,
        "expiring_soon": 0,
        "malformed_entries": 0,
        "soonest_expires_at": None,
        "error": None,
    }
    if not os.path.lexists(waivers_path):
        return out
    try:
        text, st = _read_regular_text(waivers_path, MAX_SMALL_BYTES)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        msg = _describe_read_error(exc)
        out["error"] = msg
        warnings.append(f"alert-waivers.json unreadable: {msg}")
        return out

    out["exists"] = True
    out["size_bytes"] = st.st_size
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        out["error"] = "invalid JSON"
        warnings.append("alert-waivers.json contains invalid JSON")
        return out
    if not isinstance(parsed, list):
        out["error"] = "expected JSON array"
        warnings.append("alert-waivers.json top-level value is not a JSON array")
        return out

    today = now.date()
    soonest: dt.date | None = None
    out["total"] = len(parsed)
    for item in parsed:
        if not isinstance(item, dict):
            out["malformed_entries"] += 1
            continue
        exp_raw = item.get("expires_at")
        if not isinstance(exp_raw, str) or not ISO_DATE_RE.match(exp_raw.strip()):
            out["malformed_entries"] += 1
            continue
        try:
            exp_date = dt.date.fromisoformat(exp_raw.strip())
        except ValueError:
            out["malformed_entries"] += 1
            continue
        delta = (exp_date - today).days
        if delta < 0:
            out["expired"] += 1
        else:
            out["active"] += 1
            if delta <= expiry_warn_days:
                out["expiring_soon"] += 1
            if soonest is None or exp_date < soonest:
                soonest = exp_date
    if soonest is not None:
        out["soonest_expires_at"] = soonest.isoformat()
    return out


def _extract_entry_ts(obj: dict[str, Any]) -> dt.datetime | None:
    for key in ("ts", "timestamp", "created_at", "updated_at", "at", "time", "date"):
        val = obj.get(key)
        if val is None:
            continue
        if isinstance(val, str):
            try:
                return _parse_iso_dt(val)
            except ValueError:
                continue
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            if 1_000_000_000 <= val < 100_000_000_000:
                return dt.datetime.fromtimestamp(float(val), tz=dt.timezone.utc)
            if 1_000_000_000_000 <= val < 100_000_000_000_000:
                return dt.datetime.fromtimestamp(float(val) / 1000.0, tz=dt.timezone.utc)
    return None


def _extract_safe_status(obj: dict[str, Any]) -> str | None:
    for key in ("status", "state", "outcome", "kind"):
        val = obj.get(key)
        if isinstance(val, str):
            raw = val.strip()
            if not raw:
                continue
            if _looks_secret_token(raw):
                return "other"
            s = raw.lower()
            if s in ALLOWED_STATUS_TOKENS:
                return s
            return "other"
    return None


def _audit_jsonl(
    label: str,
    path: Path,
    now: dt.datetime,
    stale_days: int,
    warnings: list[str],
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "label": label,
        "path": _display_path(path),
        "exists": False,
        "size_bytes": 0,
        "mtime": None,
        "age_days": None,
        "stale": False,
        "line_count": 0,
        "malformed_lines": 0,
        "status_counts": {},
        "oldest_ts": None,
        "newest_ts": None,
        "older_than_stale_days": 0,
        "error": None,
    }
    if not os.path.lexists(path):
        return out
    try:
        text, st = _read_regular_text(path, MAX_JSONL_BYTES)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        msg = _describe_read_error(exc)
        out["error"] = msg
        warnings.append(f"{label} unreadable: {msg}")
        return out

    age_days = max(0.0, (now.timestamp() - st.st_mtime) / 86400.0)
    out["exists"] = True
    out["size_bytes"] = st.st_size
    out["mtime"] = _iso_utc(st.st_mtime)
    out["age_days"] = round(age_days, 1)
    out["stale"] = age_days > stale_days

    cutoff = now - dt.timedelta(days=stale_days)
    oldest: dt.datetime | None = None
    newest: dt.datetime | None = None
    statuses: dict[str, int] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        out["line_count"] += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            out["malformed_lines"] += 1
            continue
        if not isinstance(obj, dict):
            out["malformed_lines"] += 1
            continue
        status = _extract_safe_status(obj)
        if status:
            statuses[status] = statuses.get(status, 0) + 1
        ts = _extract_entry_ts(obj)
        if ts is not None:
            if oldest is None or ts < oldest:
                oldest = ts
            if newest is None or ts > newest:
                newest = ts
            if ts < cutoff:
                out["older_than_stale_days"] += 1

    non_other = sorted(
        ((k, v) for k, v in statuses.items() if k != "other"),
        key=lambda kv: (-kv[1], kv[0]),
    )
    if len(non_other) > MAX_STATUS_KEYS:
        capped = dict(non_other[:MAX_STATUS_KEYS])
        overflow = sum(v for _, v in non_other[MAX_STATUS_KEYS:])
        other_total = statuses.get("other", 0) + overflow
        if other_total:
            capped["other"] = other_total
        statuses = capped

    out["status_counts"] = statuses
    out["oldest_ts"] = _iso_utc(oldest) if oldest else None
    out["newest_ts"] = _iso_utc(newest) if newest else None
    if out["malformed_lines"] > 0:
        warnings.append(f"{label} has {out['malformed_lines']} malformed JSONL line(s)")
    return out


def _audit_state_file(
    label: str,
    path: Path,
    now: dt.datetime,
    stale_days: int,
    warnings: list[str],
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "label": label,
        "path": _display_path(path),
        "exists": False,
        "size_bytes": 0,
        "mtime": None,
        "age_days": None,
        "stale": False,
        "error": None,
    }
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return out
    except OSError as exc:
        msg = _describe_read_error(exc)
        out["error"] = msg
        warnings.append(f"{label} stat failed: {msg}")
        return out

    if stat.S_ISLNK(st.st_mode):
        out["error"] = "symlink refused"
        warnings.append(f"{label} skipped: symlink refused")
        return out
    if not stat.S_ISREG(st.st_mode):
        out["error"] = "non-regular file refused"
        warnings.append(f"{label} skipped: non-regular file refused")
        return out

    age_days = max(0.0, (now.timestamp() - st.st_mtime) / 86400.0)
    out["exists"] = True
    out["size_bytes"] = st.st_size
    out["mtime"] = _iso_utc(st.st_mtime)
    out["age_days"] = round(age_days, 1)
    out["stale"] = age_days > stale_days
    return out


def _find_orphaned_locks(docs_dir: Path, now: dt.datetime, warnings: list[str]) -> list[dict[str, Any]]:
    orphans: list[dict[str, Any]] = []
    seen_dirs: set[Path] = set()
    scan_dirs: list[Path] = []
    for cand in (docs_dir, docs_dir.parent / "rules"):
        try:
            norm = cand.resolve()
        except OSError:
            norm = cand
        if norm in seen_dirs:
            continue
        seen_dirs.add(norm)
        scan_dirs.append(cand)
    for d in scan_dirs:
        if not d.is_dir():
            continue
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError as exc:
            warnings.append(f"cannot scan lock dir {_display_path(d)}: {_describe_read_error(exc)}")
            continue
        for entry in entries:
            if not entry.name.endswith(".lock"):
                continue
            base_path = entry.path[:-5]
            if os.path.lexists(base_path):
                continue
            try:
                st = os.lstat(entry.path)
                age_days = round(max(0.0, (now.timestamp() - st.st_mtime) / 86400.0), 1)
                size_bytes = st.st_size
                mtime = _iso_utc(st.st_mtime)
            except OSError:
                age_days = None
                size_bytes = 0
                mtime = None
            orphans.append(
                {
                    "path": _display_path(entry.path),
                    "base_path": _display_path(base_path),
                    "size_bytes": size_bytes,
                    "mtime": mtime,
                    "age_days": age_days,
                }
            )
    return orphans


def _build_actions(
    overlaps: dict[str, list[dict[str, Any]]],
    idle_or_failed: dict[str, list[dict[str, Any]]],
    memory_and_state: dict[str, Any],
) -> list[str]:
    actions: list[str] = []
    for item in idle_or_failed["failed"]:
        actions.append(f"Investigate failed service for enabled timer: {item['timer']} (result={item.get('result') or 'unknown'})")
    for item in idle_or_failed["never_triggered"]:
        actions.append(f"Check enabled timer with no recorded trigger: {item['timer']}")
    for item in idle_or_failed["stale_triggers"]:
        actions.append(f"Review idle timer (last trigger {item['age_days']}d ago): {item['timer']}")
    for item in idle_or_failed["disabled"]:
        actions.append(f"Review disabled timer for pruning: {item['timer']}")
    for item in overlaps["binary_overlaps"]:
        actions.append(
            f"Review overlapping timers targeting {item['target_key']}: {', '.join(item['timers'])}"
        )
    for item in overlaps["schedule_overlaps"]:
        if item["kind"] == "identical_on_calendar":
            actions.append(
                f"Review identical OnCalendar ({item['expression']}): {', '.join(item['timers'])}"
            )
    for item in overlaps["drift"]:
        actions.append(f"Review schedule/description drift in {item['timer']} ({item['kind']})")

    aw = memory_and_state["alert_waivers"]
    if aw["expired"] > 0 or aw["expiring_soon"] > 0:
        actions.append(
            f"Renew or remove alert waivers (expired={aw['expired']}, expiring_soon={aw['expiring_soon']})"
        )
    if aw["malformed_entries"] > 0:
        actions.append(f"Fix {aw['malformed_entries']} malformed alert-waivers.json entry(ies)")
    for jf in memory_and_state["jsonl_files"]:
        if jf["stale"]:
            actions.append(f"Review stale JSONL ({jf['age_days']}d): {jf['label']}")
    for sf in memory_and_state["state_files"]:
        if sf["stale"]:
            actions.append(f"Review stale state/doc ({sf['age_days']}d): {sf['label']}")
    for ol in memory_and_state["orphaned_locks"]:
        actions.append(f"Review orphaned lockfile: {_display_path(ol['path'])}")
    return actions


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    now = _parse_now(args.now)
    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    xdg_state = Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state"))
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))

    systemd_explicit = args.systemd_dir is not None
    systemd_dir = Path(args.systemd_dir) if systemd_explicit else (xdg_config / "systemd" / "user")
    no_systemctl = bool(args.no_systemctl or systemd_explicit)
    config_dir = Path(args.config_dir) if args.config_dir else xdg_config
    state_dir = Path(args.state_dir) if args.state_dir else xdg_state
    data_dir = Path(args.data_dir) if args.data_dir else xdg_data
    docs_dir = (
        Path(args.docs_dir)
        if args.docs_dir
        else (Path.home() / ".gemini" / "config" / "plugins" / "syuan-core" / "docs")
    )

    warnings: list[str] = []
    timers, systemctl_available = _audit_timers(systemd_dir, no_systemctl, warnings)
    overlaps = _analyze_overlaps_and_drift(timers)
    idle_or_failed = _analyze_idle_or_failed(timers, systemctl_available, now, args.stale_days)

    roots = {"config": config_dir, "state": state_dir, "data": data_dir, "docs": docs_dir}
    alert_waivers = _audit_alert_waivers(
        config_dir / "pure" / "alert-waivers.json",
        now,
        args.expiry_warn_days,
        warnings,
    )
    jsonl_files = [
        _audit_jsonl(label, roots[root_key] / rel, now, args.stale_days, warnings)
        for root_key, rel, label in JSONL_TARGETS
    ]
    state_files = [
        _audit_state_file(label, roots[root_key] / rel, now, args.stale_days, warnings)
        for root_key, rel, label in STATE_FILE_TARGETS
    ]
    orphaned_locks = _find_orphaned_locks(docs_dir, now, warnings)

    memory_and_state = {
        "alert_waivers": alert_waivers,
        "jsonl_files": jsonl_files,
        "state_files": state_files,
        "orphaned_locks": orphaned_locks,
    }
    actions = _build_actions(overlaps, idle_or_failed, memory_and_state)

    summary = {
        "timer_count": len(timers),
        "enabled_timer_count": sum(1 for t in timers if t["enabled"]),
        "disabled_timer_count": len(idle_or_failed["disabled"]),
        "binary_overlap_count": len(overlaps["binary_overlaps"]),
        "schedule_overlap_count": len(overlaps["schedule_overlaps"]),
        "drift_count": len(overlaps["drift"]),
        "failed_count": len(idle_or_failed["failed"]),
        "never_triggered_count": len(idle_or_failed["never_triggered"]),
        "stale_trigger_count": len(idle_or_failed["stale_triggers"]),
        "waiver_expired_count": alert_waivers["expired"],
        "waiver_expiring_soon_count": alert_waivers["expiring_soon"],
        "stale_jsonl_count": sum(1 for j in jsonl_files if j["stale"]),
        "stale_state_file_count": sum(1 for s in state_files if s["stale"]),
        "orphaned_lock_count": len(orphaned_locks),
        "warning_count": len(warnings),
    }

    return {
        "generated_at": _iso_utc(now),
        "read_only": True,
        "stale_days": args.stale_days,
        "expiry_warn_days": args.expiry_warn_days,
        "systemctl_queried": systemctl_available,
        "summary": summary,
        "timers": timers,
        "overlaps": overlaps,
        "idle_or_failed": idle_or_failed,
        "memory_and_state": memory_and_state,
        "actions": actions,
        "warnings": warnings,
    }


def _render_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append(
        f"# Routine & Memory Audit ({report['generated_at']}, read-only, "
        f"stale>{report['stale_days']}d, expiry_warn<={report['expiry_warn_days']}d)"
    )
    lines.append(
        f"systemctl_queried={report['systemctl_queried']} "
        f"timers={s['timer_count']} (enabled={s['enabled_timer_count']}, disabled={s['disabled_timer_count']}) "
        f"overlaps={s['binary_overlap_count']}/{s['schedule_overlap_count']} drift={s['drift_count']} "
        f"failed={s['failed_count']} stale_triggers={s['stale_trigger_count']} "
        f"orphaned_locks={s['orphaned_lock_count']}"
    )
    lines.append("")
    lines.append("## Timers")
    if not report["timers"]:
        lines.append("- (none)")
    for t in report["timers"]:
        state = "enabled" if t["enabled"] else "disabled"
        sched_parts = (
            list(t["on_calendar"])
            + t["on_unit_active_sec"]
            + t["on_unit_inactive_sec"]
            + t["on_boot_sec"]
            + t["on_startup_sec"]
        )
        sched = "; ".join(sched_parts) if sched_parts else "(no schedule)"
        bin_disp = t["exec_bin"] or "(unknown)"
        if t.get("exec_subcommand"):
            bin_disp = f"{bin_disp} {t['exec_subcommand']}"
        extra = ""
        if t.get("service_result"):
            extra += f" result={t['service_result']}"
        if t.get("last_trigger"):
            extra += f" last={t['last_trigger']}"
        lines.append(f"- {t['timer']} [{state}] exec={bin_disp} sched=[{sched}]{extra}")

    lines.append("")
    lines.append("## Overlaps & Drift")
    ov = report["overlaps"]
    if not ov["binary_overlaps"] and not ov["schedule_overlaps"] and not ov["drift"]:
        lines.append("- (none)")
    for item in ov["binary_overlaps"]:
        lines.append(f"- [review] binary overlap '{item['target_key']}': {', '.join(item['timers'])}")
    for item in ov["schedule_overlaps"]:
        if item["kind"] == "identical_on_calendar":
            lines.append(
                f"- [{item['severity']}] identical OnCalendar '{item['expression']}': {', '.join(item['timers'])}"
            )
        else:
            lines.append(
                f"- [{item['severity']}] tight cadence cluster (<={item['threshold_seconds']}s): {', '.join(item['timers'])}"
            )
    for item in ov["drift"]:
        lines.append(f"- [{item['severity']}] {item['timer']}: {item['kind']} ({item['detail']})")

    lines.append("")
    lines.append("## Idle or Failed")
    iof = report["idle_or_failed"]
    if not any(iof.values()):
        lines.append("- (none)")
    for item in iof["failed"]:
        lines.append(
            f"- [failed] {item['timer']} -> {item['unit']} (active={item.get('active_state')}, result={item.get('result')})"
        )
    for item in iof["never_triggered"]:
        lines.append(f"- [never_triggered] {item['timer']}")
    for item in iof["stale_triggers"]:
        lines.append(f"- [stale_trigger] {item['timer']} last={item['last_trigger']} ({item['age_days']}d)")
    for item in iof["disabled"]:
        lines.append(f"- [disabled] {item['timer']}")

    lines.append("")
    lines.append("## Memory & State")
    ms = report["memory_and_state"]
    aw = ms["alert_waivers"]
    if aw["exists"]:
        lines.append(
            f"- alert-waivers.json: total={aw['total']} active={aw['active']} "
            f"expired={aw['expired']} expiring_soon={aw['expiring_soon']} "
            f"malformed={aw['malformed_entries']} soonest={aw['soonest_expires_at'] or 'none'}"
        )
    elif aw["error"]:
        lines.append(f"- alert-waivers.json: error={aw['error']}")
    else:
        lines.append("- alert-waivers.json: (absent)")

    for jf in ms["jsonl_files"]:
        if not jf["exists"]:
            if jf["error"]:
                lines.append(f"- {jf['label']}: error={jf['error']}")
            continue
        st_flag = " [STALE]" if jf["stale"] else ""
        sc = ",".join(f"{k}={v}" for k, v in sorted(jf["status_counts"].items())) or "none"
        lines.append(
            f"- {jf['label']}: lines={jf['line_count']} old={jf['older_than_stale_days']} "
            f"size={jf['size_bytes']}B age={jf['age_days']}d statuses=({sc}){st_flag}"
        )

    for sf in ms["state_files"]:
        if not sf["exists"]:
            if sf["error"]:
                lines.append(f"- {sf['label']}: error={sf['error']}")
            continue
        st_flag = " [STALE]" if sf["stale"] else ""
        lines.append(f"- {sf['label']}: size={sf['size_bytes']}B age={sf['age_days']}d{st_flag}")

    if ms["orphaned_locks"]:
        for ol in ms["orphaned_locks"]:
            lines.append(f"- [orphaned_lock] {_display_path(ol['path'])} (age={ol['age_days']}d)")
    else:
        lines.append("- orphaned_locks: (none)")

    lines.append("")
    lines.append("## Suggested Actions (dry-run only)")
    if not report["actions"]:
        lines.append("- (none)")
    for act in report["actions"]:
        lines.append(f"- {act}")

    if report["warnings"]:
        lines.append("")
        lines.append("## Warnings")
        for w in report["warnings"]:
            lines.append(f"- {w}")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only audit of user systemd routines, overlaps/drift, waivers, and state health."
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    parser.add_argument(
        "--stale-days",
        type=_positive_int,
        default=30,
        help="Age threshold in days for stale state/memory/JSONL/triggers (default: 30).",
    )
    parser.add_argument(
        "--expiry-warn-days",
        type=_non_negative_int,
        default=14,
        help="Warn on alert waivers expiring within N days (default: 14).",
    )
    parser.add_argument("--systemd-dir", help="Override user systemd unit directory (auto-enables --no-systemctl).")
    parser.add_argument("--no-systemctl", action="store_true", help="Skip live systemctl --user queries.")
    parser.add_argument("--config-dir", help="Override XDG config directory.")
    parser.add_argument("--state-dir", help="Override XDG state directory.")
    parser.add_argument("--data-dir", help="Override XDG data directory.")
    parser.add_argument("--docs-dir", help="Override plugin docs directory.")
    parser.add_argument("--now", help="Reference ISO 8601 clock for deterministic runs (naive treated as UTC).")
    args = parser.parse_args(argv)

    try:
        report = build_report(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=False) + "\n")
    else:
        sys.stdout.write(_render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
