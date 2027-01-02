#!/usr/bin/env python3
"""Render a self-contained Catppuccin Mocha HTML live ops & decision page.

Stdlib only. Read-only against all state/config/ledger inputs; writes only when
--out PATH is explicitly provided (atomic mkstemp + fsync + chmod 0600 + replace,
refusing symlinks and non-regular target paths).

Privacy & security:
- Reuses audit-routines.py (build_report) and Rust pure-tasks (`list --all --json` / `check --json`)
  with a self-contained stdlib JSONL fallback and secret/private-IP redactor.
- Hardened ledger read: O_NOFOLLOW | O_NONBLOCK, S_ISREG, 16 MiB cap.
- Strict CSP, zero <script> tags, zero external URLs, html.escape(..., quote=True) on all values.
- Redacts emails, AWS/JWT/Google/Bearer/token/API-key patterns, private/CGNAT IPv4, and collapses $HOME to ~.
- Catppuccin Mocha neutral and cool accent palette only (no warm peach hue).
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import html
import importlib.util
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MAX_LEDGER_BYTES = 16 * 1024 * 1024
MAX_CARD_TITLE_LEN = 160
MAX_CARD_TEXT_LEN = 240
MAX_DETAIL_LEN = 180
DEFAULT_STALE_DAYS = 30
DEFAULT_EXPIRY_WARN_DAYS = 14
TPE_TZ = dt.timezone(dt.timedelta(hours=8))

PRIORITY_RANK = {"p0": 0, "p1": 1, "p2": 2, "p3": 3}

REPO_ROOT = Path(__file__).resolve().parents[2]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\b")
GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b")
BEARER_RE = re.compile(r"(?i)\bbearer\s+(?!\[REDACTED)[^\s,;\"')\]}>]+")
_PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
_HEADER_RES = (
    (
        re.compile(r"(?i)(?<![A-Za-z0-9_-])(authorization\s*:\s*digest\s+)(?!\s*\[REDACTED)[^\r\n]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_-])(authorization\s*:\s*(?:(?:basic|digest|bearer|bot|token)\s+)?)"
            r"(?!\s*\[REDACTED|\s*(?:basic|digest|bearer|bot|token)\s+\[REDACTED)[^\s,;\"'\)\]}]+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_-])(set-cookie\s*:\s*)(?!\s*\[REDACTED)([^=\s;\r\n]+=[^;\r\n]+|[^;\r\n]+)"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_-])(cookie\s*:\s*)(?!\s*\[REDACTED)([^ \t\r\n;]+(?:;\s*[^ \t\r\n;]+)*)"
        ),
        r"\1[REDACTED]",
    ),
)
_SECRET_RES = (
    (
        re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
        "[REDACTED]",
    ),
    (
        re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/v\d+/interactions/\d+/[A-Za-z0-9_-]+/callback"
        ),
        "[REDACTED]",
    ),
    (re.compile(r"(?i)\bbot\s+(?!\[REDACTED)[A-Za-z0-9._\-]{16,}"), "[REDACTED]"),
    (re.compile(r"sk-[A-Za-z0-9_-]{16,}"), "[REDACTED]"),
    (re.compile(r"AQ\.[A-Za-z0-9._-]{16,}"), "[REDACTED]"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{16,}"), "[REDACTED]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"), "[REDACTED]"),
    (re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9_-]{16,}"), "[REDACTED]"),
    (
        re.compile(
            r"(?<![A-Za-z0-9._-])[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{16,}"
            r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
        ),
        "[REDACTED]",
    ),
    (re.compile(r"([?&]key=)(?!\[REDACTED)[^&\s\"'<>]+"), r"\1[REDACTED]"),
)
_SENSITIVE_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"((?:[A-Za-z0-9_-]*[_-])?(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD))"
    r"(=|:\s*)([^ \t\r\n,;\"')\]}]{6,})",
    re.IGNORECASE,
)
_IPV4_CAND_RE = re.compile(r"(?<![A-Za-z0-9.])(\d+(?:\.\d+)+)(\.?)(?![A-Za-z0-9.])")


def _is_private_or_cgnat_ipv4(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 4:
        return False
    octets: list[int] = []
    for part in parts:
        if not part or len(part) > 3 or not part.isascii() or not part.isdigit():
            return False
        val = int(part)
        if val > 255:
            return False
        octets.append(val)
    a, b = octets[0], octets[1]
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 100 and 64 <= b <= 127)
    )


def _redact_kv_match(match: re.Match[str]) -> str:
    val = match.group(3)
    if val.startswith("[REDACTED"):
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}[REDACTED]"


def _redact_ip_match(match: re.Match[str]) -> str:
    tok = match.group(1)
    trail = match.group(2)
    return f"[REDACTED_IP]{trail}" if _is_private_or_cgnat_ipv4(tok) else match.group(0)


def _redact_secrets_and_ips(text: str) -> str:
    if not text:
        return text
    out = _PEM_KEY_RE.sub("[REDACTED:PRIVATE_KEY]", text)
    for rx, repl in _HEADER_RES:
        out = rx.sub(repl, out)
    for rx, repl in _SECRET_RES:
        out = rx.sub(repl, out)
    out = _SENSITIVE_KV_RE.sub(_redact_kv_match, out)
    out = _IPV4_CAND_RE.sub(_redact_ip_match, out)
    return out


def _find_pure_tasks_bin() -> Path | None:
    candidates: list[Path] = []
    env_bin = os.environ.get("PURE_TASKS_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser() / "pure-tasks")
    candidates.extend(
        [
            REPO_ROOT / "coo/rust/target/release/pure-tasks",
            REPO_ROOT / "coo/rust/target/debug/pure-tasks",
            Path.home() / ".local/bin/pure-tasks",
        ]
    )
    which_bin = shutil.which("pure-tasks")
    if which_bin:
        candidates.append(Path(which_bin))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


VALID_TASK_STATUSES = frozenset({"backlog", "open", "review", "blocked_owner", "done", "dropped"})


def _parse_json_object_strict(line: str) -> dict[str, Any]:
    """Strict JSON object parser rejecting duplicate keys and NaN/Infinity constants."""

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj

    def _no_constants(tok: str) -> Any:
        raise ValueError(f"invalid JSON constant: {tok}")

    val = json.loads(line, object_pairs_hook=_no_dups, parse_constant=_no_constants)
    if not isinstance(val, dict):
        raise ValueError("JSON line is not an object")
    return val


def _replay_ledger_bytes_fallback(raw: bytes) -> tuple[list[dict[str, Any]], int]:
    """Hardened stdlib JSONL reducer used strictly when the compiled Rust pure-tasks binary is absent."""
    if not raw:
        return [], 0
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [], 1

    corrupt_lines = 0
    if not text.endswith("\n"):
        corrupt_lines += 1
        body = text
    else:
        body = text[:-1]

    tasks: dict[str, dict[str, Any]] = {}
    for line in body.split("\n"):
        if not line.strip():
            continue
        try:
            ev = _parse_json_object_strict(line)
        except (json.JSONDecodeError, ValueError):
            corrupt_lines += 1
            continue
        tid = ev.get("id")
        op = ev.get("op")
        if not isinstance(tid, str) or not tid or op not in ("add", "set"):
            corrupt_lines += 1
            continue
        ts = str(ev.get("ts") or "")
        if op == "add":
            if tid in tasks:
                corrupt_lines += 1
                continue
            raw_status = ev.get("status")
            if raw_status is None:
                status = "backlog"
            elif isinstance(raw_status, str) and raw_status in VALID_TASK_STATUSES:
                status = raw_status
            else:
                corrupt_lines += 1
                continue
            tasks[tid] = {
                "id": tid,
                "title": ev.get("title") or "",
                "status": status,
                "priority": ev.get("priority") or "p2",
                "repo": ev.get("repo") or "",
                "why": ev.get("why") or "",
                "note": ev.get("note") or "",
                "created_ts": ts,
                "updated_ts": ts,
            }
        else:
            if tid not in tasks:
                corrupt_lines += 1
                continue
            raw_status = ev.get("status")
            if "status" in ev and raw_status is not None:
                if not isinstance(raw_status, str) or raw_status not in VALID_TASK_STATUSES:
                    corrupt_lines += 1
                    continue
            rec = tasks[tid]
            for key in ("title", "status", "priority", "repo", "why", "note"):
                if key in ev and ev[key] is not None:
                    rec[key] = ev[key]
            if ts:
                rec["updated_ts"] = ts
    return list(tasks.values()), corrupt_lines


def _load_records_via_rust(
    ledger_path: Path, now_iso: str
) -> tuple[str, list[dict[str, Any]], int, str | None]:
    """Load task records via compiled Rust `pure-tasks` when present.

    Returns `(outcome, records, corrupt_lines, error_msg)` where `outcome` is:
    - `"absent"`: binary not found (caller may use stdlib fallback)
    - `"ok"`: binary succeeded and returned valid JSON
    - `"error"`: binary was present but failed/timed out/returned invalid JSON (caller MUST fail closed)
    """
    bin_p = _find_pure_tasks_bin()
    if bin_p is None:
        return "absent", [], 0, None
    try:
        p_list = subprocess.run(
            [str(bin_p), "list", "--ledger", str(ledger_path), "--all", "--now", now_iso, "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        p_chk = subprocess.run(
            [str(bin_p), "check", "--ledger", str(ledger_path), "--now", now_iso, "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "error", [], 0, "pure-tasks timed out"
    except (OSError, subprocess.SubprocessError) as exc:
        return "error", [], 0, f"pure-tasks exec error ({_sanitize_text(exc.__class__.__name__, 60)})"
    if p_list.returncode != 0:
        return "error", [], 0, f"pure-tasks list failed (rc={p_list.returncode})"
    if p_chk.returncode not in (0, 1):
        return "error", [], 0, f"pure-tasks check failed (rc={p_chk.returncode})"
    if not p_list.stdout.strip() or not p_chk.stdout.strip():
        return "error", [], 0, "pure-tasks returned empty JSON output"
    try:
        records = json.loads(p_list.stdout)
        chk = json.loads(p_chk.stdout)
    except json.JSONDecodeError:
        return "error", [], 0, "pure-tasks returned invalid JSON"
    if not isinstance(records, list) or not isinstance(chk, dict):
        return "error", [], 0, "pure-tasks returned unexpected JSON schema"
    corrupt_raw = chk.get("corrupt_lines")
    corrupt_cnt = len(corrupt_raw) if isinstance(corrupt_raw, list) else 0
    return "ok", [r for r in records if isinstance(r, dict)], corrupt_cnt, None


def _load_sibling_module(mod_name: str, filename: str) -> Any:
    path = Path(__file__).resolve().with_name(filename)
    if not path.is_file():
        raise RuntimeError(f"missing sibling module: {path}")
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load sibling module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(mod_name, None)
        raise
    return mod


_AUDIT_MOD = _load_sibling_module("pure_audit_routines_mod", "audit-routines.py")


def _parse_now(raw: str | None) -> dt.datetime:
    if raw is None:
        return dt.datetime.now(dt.timezone.utc)
    return _AUDIT_MOD._parse_iso_dt(raw)


def _iso_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_tpe(ts: dt.datetime) -> str:
    return ts.astimezone(TPE_TZ).isoformat(timespec="seconds")


def _collapse_home(text: str) -> str:
    home = str(Path.home())
    if home and home != "/" and home in text:
        return text.replace(home, "~")
    return text


def _sanitize_text(raw: Any, max_len: int | None = None) -> str:
    if raw is None:
        return ""
    text = str(raw)
    text = "".join(ch if ch.isprintable() and ch not in "\r\n\t" else " " for ch in text)
    text = " ".join(text.split())
    text = _redact_secrets_and_ips(text)
    text = AWS_KEY_RE.sub("[REDACTED]", text)
    text = JWT_RE.sub("[REDACTED]", text)
    text = GOOGLE_KEY_RE.sub("[REDACTED]", text)
    text = BEARER_RE.sub("[REDACTED]", text)
    text = EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _collapse_home(text)
    if max_len is not None and len(text) > max_len:
        return text[: max_len - 3].rstrip() + "..."
    return text


def _read_regular_bytes_capped(path: Path, max_bytes: int) -> bytes:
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
    return raw


def _describe_read_error(exc: Exception) -> str:
    if isinstance(exc, OSError):
        if exc.errno == errno.ELOOP:
            return "symlink refused"
        if exc.errno == errno.EINVAL:
            return "non-regular file refused"
        if exc.errno == errno.EACCES:
            return "permission denied"
        return f"os error ({errno.errorcode.get(exc.errno or 0, str(exc.errno))})"
    if isinstance(exc, ValueError):
        return _sanitize_text(str(exc), 120)
    return exc.__class__.__name__


def _resolve_tasks_ledger(args: argparse.Namespace) -> Path:
    if args.tasks_ledger:
        return Path(args.tasks_ledger).expanduser()
    if args.data_dir:
        return Path(args.data_dir).expanduser() / "chief" / "tasks.jsonl"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data).expanduser() if xdg_data else (Path.home() / ".local" / "share")
    return base / "chief" / "tasks.jsonl"


def _age_days(ts_raw: str, now: dt.datetime) -> float | None:
    if not ts_raw:
        return None
    try:
        parsed = _AUDIT_MOD._parse_iso_dt(ts_raw)
    except ValueError:
        return None
    return round(max(0.0, (now - parsed).total_seconds() / 86400.0), 1)


def _finite_number(val: Any) -> int | float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    if not math.isfinite(val):
        return None
    return val


def _sort_epoch(ts_raw: str) -> float:
    if not ts_raw:
        return float("inf")
    try:
        return _AUDIT_MOD._parse_iso_dt(ts_raw).timestamp()
    except ValueError:
        return float("inf")


def _load_decisions(ledger_path: Path, now: dt.datetime) -> dict[str, Any]:
    counts = {
        "open": 0,
        "review": 0,
        "backlog": 0,
        "done": 0,
        "dropped": 0,
        "blocked_owner": 0,
        "corrupt_lines": 0,
    }
    try:
        raw = _read_regular_bytes_capped(ledger_path, MAX_LEDGER_BYTES)
    except FileNotFoundError:
        return {
            "ledger_path": _collapse_home(str(ledger_path)),
            "exists": False,
            "blocked_owner": [],
            "counts": counts,
            "error": None,
        }
    except (OSError, ValueError) as exc:
        return {
            "ledger_path": _collapse_home(str(ledger_path)),
            "exists": True,
            "blocked_owner": [],
            "counts": counts,
            "error": _describe_read_error(exc),
        }

    outcome, records, corrupt_lines, rust_err = _load_records_via_rust(ledger_path, _iso_utc(now))
    if outcome == "error":
        return {
            "ledger_path": _collapse_home(str(ledger_path)),
            "exists": True,
            "blocked_owner": [],
            "counts": counts,
            "error": rust_err or "pure-tasks failed",
        }
    if outcome == "absent":
        records, corrupt_lines = _replay_ledger_bytes_fallback(raw)
    counts["corrupt_lines"] = corrupt_lines

    blocked: list[dict[str, Any]] = []
    for rec in records:
        status = rec.get("status")
        if status in counts:
            counts[status] += 1
        if status == "blocked_owner":
            updated_raw = str(rec.get("updated_ts") or rec.get("created_ts") or "")
            prio = str(rec.get("priority") or "p2").lower()
            if prio not in PRIORITY_RANK:
                prio = "p2"
            blocked.append(
                {
                    "id": _sanitize_text(rec.get("id") or "", 80),
                    "priority": prio,
                    "repo": _sanitize_text(rec.get("repo") or "", 64),
                    "title": _sanitize_text(rec.get("title") or "", MAX_CARD_TITLE_LEN),
                    "why": _sanitize_text(rec.get("why") or "", MAX_CARD_TEXT_LEN),
                    "note": _sanitize_text(rec.get("note") or "", MAX_CARD_TEXT_LEN),
                    "updated_at": _sanitize_text(updated_raw, 40),
                    "age_days": _age_days(updated_raw, now),
                }
            )

    blocked.sort(
        key=lambda item: (
            PRIORITY_RANK.get(item["priority"], 9),
            _sort_epoch(item["updated_at"]),
            item["id"],
        )
    )
    return {
        "ledger_path": _collapse_home(str(ledger_path)),
        "exists": True,
        "blocked_owner": blocked,
        "counts": counts,
        "error": None,
    }


def _sanitize_audit_report(report: dict[str, Any]) -> dict[str, Any]:
    s = report.get("summary", {})
    ov = report.get("overlaps", {})
    iof = report.get("idle_or_failed", {})
    ms = report.get("memory_and_state", {})
    aw = ms.get("alert_waivers", {})

    binary_overlaps = [
        {
            "target_key": _sanitize_text(item.get("target_key") or "", 80),
            "timers": [_sanitize_text(t, 128) for t in item.get("timers", [])],
            "severity": _sanitize_text(item.get("severity") or "review", 24),
        }
        for item in ov.get("binary_overlaps", [])
    ]
    schedule_overlaps = [
        {
            "kind": _sanitize_text(item.get("kind") or "", 48),
            "expression": _sanitize_text(item.get("expression") or "", 80),
            "threshold_seconds": item.get("threshold_seconds"),
            "timers": [_sanitize_text(t, 128) for t in item.get("timers", [])],
            "severity": _sanitize_text(item.get("severity") or "info", 24),
        }
        for item in ov.get("schedule_overlaps", [])
    ]
    drift = [
        {
            "timer": _sanitize_text(item.get("timer") or "", 128),
            "kind": _sanitize_text(item.get("kind") or "", 64),
            "detail": _sanitize_text(item.get("detail") or "", MAX_DETAIL_LEN),
            "severity": _sanitize_text(item.get("severity") or "review", 24),
        }
        for item in ov.get("drift", [])
    ]
    failed = [
        {
            "timer": _sanitize_text(item.get("timer") or "", 128),
            "unit": _sanitize_text(item.get("unit") or "", 128),
            "active_state": _sanitize_text(item.get("active_state") or "", 32),
            "result": _sanitize_text(item.get("result") or "", 32),
        }
        for item in iof.get("failed", [])
    ]
    disabled = [
        {
            "timer": _sanitize_text(item.get("timer") or "", 128),
            "unit": _sanitize_text(item.get("unit") or "", 128),
            "target_key": _sanitize_text(item.get("target_key") or "", 80),
        }
        for item in iof.get("disabled", [])
    ]
    orphaned_locks = [
        {
            "path": _sanitize_text(item.get("path") or "", 180),
            "age_days": item.get("age_days"),
        }
        for item in ms.get("orphaned_locks", [])
    ]
    stale_files = []
    for jf in ms.get("jsonl_files", []):
        if jf.get("stale"):
            stale_files.append(
                {
                    "label": _sanitize_text(jf.get("label") or "", 80),
                    "age_days": jf.get("age_days"),
                    "kind": "jsonl",
                }
            )
    for sf in ms.get("state_files", []):
        if sf.get("stale"):
            stale_files.append(
                {
                    "label": _sanitize_text(sf.get("label") or "", 80),
                    "age_days": sf.get("age_days"),
                    "kind": "state",
                }
            )

    summary = {
        "timer_count": int(s.get("timer_count", 0)),
        "enabled_timer_count": int(s.get("enabled_timer_count", 0)),
        "disabled_timer_count": int(s.get("disabled_timer_count", 0)),
        "failed_count": int(s.get("failed_count", 0)),
        "binary_overlap_count": int(s.get("binary_overlap_count", 0)),
        "schedule_overlap_count": int(s.get("schedule_overlap_count", 0)),
        "overlap_count": int(s.get("binary_overlap_count", 0)) + int(s.get("schedule_overlap_count", 0)),
        "drift_count": int(s.get("drift_count", 0)),
        "orphaned_lock_count": int(s.get("orphaned_lock_count", 0)),
        "waiver_active_count": int(aw.get("active", 0)),
        "waiver_expiring_soon_count": int(aw.get("expiring_soon", 0)),
        "waiver_expired_count": int(aw.get("expired", 0)),
        "stale_file_count": int(s.get("stale_jsonl_count", 0)) + int(s.get("stale_state_file_count", 0)),
        "warning_count": int(s.get("warning_count", 0)),
    }

    return {
        "systemctl_queried": bool(report.get("systemctl_queried", False)),
        "summary": summary,
        "overlaps": {
            "binary_overlaps": binary_overlaps,
            "schedule_overlaps": schedule_overlaps,
            "drift": drift,
        },
        "idle_or_failed": {
            "failed": failed,
            "disabled": disabled,
        },
        "waivers": {
            "exists": bool(aw.get("exists", False)),
            "total": int(aw.get("total", 0)),
            "active": int(aw.get("active", 0)),
            "expiring_soon": int(aw.get("expiring_soon", 0)),
            "expired": int(aw.get("expired", 0)),
            "malformed_entries": int(aw.get("malformed_entries", 0)),
            "soonest_expires_at": _sanitize_text(aw.get("soonest_expires_at") or "", 32) or None,
            "error": _sanitize_text(aw.get("error") or "", 120) or None,
        },
        "stale_files": stale_files,
        "orphaned_locks": orphaned_locks,
        "warnings": [_sanitize_text(w, MAX_DETAIL_LEN) for w in report.get("warnings", [])],
    }


def _collect_system_health(offline: bool) -> dict[str, Any]:
    if offline:
        return {
            "mode": "offline",
            "available": False,
            "status": "OFFLINE",
            "summary": {},
            "reasons": [],
            "error": None,
        }
    try:
        proc = subprocess.run(
            ["pure-discord", "health", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError:
        return {
            "mode": "live",
            "available": False,
            "status": "UNAVAILABLE",
            "summary": {},
            "reasons": [],
            "error": "pure-discord binary not found",
        }
    except subprocess.TimeoutExpired:
        return {
            "mode": "live",
            "available": False,
            "status": "TIMEOUT",
            "summary": {},
            "reasons": [],
            "error": "pure-discord health timed out",
        }
    except OSError as exc:
        return {
            "mode": "live",
            "available": False,
            "status": "UNAVAILABLE",
            "summary": {},
            "reasons": [],
            "error": exc.__class__.__name__,
        }

    payload: Any = None
    if proc.returncode in (0, 1) and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            payload = None

    if not isinstance(payload, dict):
        err_msg = (
            f"exit code {proc.returncode}"
            if proc.returncode not in (0, 1)
            else "invalid JSON from pure-discord health"
        )
        return {
            "mode": "live",
            "available": False,
            "status": "ERROR",
            "summary": {},
            "reasons": [],
            "error": err_msg,
        }

    inbox = payload.get("inbox") if isinstance(payload.get("inbox"), dict) else {}
    summary = {
        "service": _sanitize_text(payload.get("service") or "", 32),
        "state": _sanitize_text(payload.get("state") or "", 32),
        "pid_alive": bool(payload.get("pid_alive", False)),
        "listener_alive": bool(payload.get("listener_alive", False)),
        "deaf": bool(payload.get("deaf", False)),
        "uptime_s": _finite_number(payload.get("uptime_s")),
        "heartbeat_ms": _finite_number(payload.get("heartbeat_ms")),
        "reply_lag_p50_s": _finite_number(payload.get("reply_lag_p50_s")),
        "reply_lag_p95_s": _finite_number(payload.get("reply_lag_p95_s")),
        "ack_age_s": _finite_number(payload.get("ack_age_s")),
        "missed_acks": _finite_number(payload.get("missed_acks")),
        "reconnects": _finite_number(payload.get("reconnects")),
        "inbox_unread_count": _finite_number(inbox.get("unread_count")),
        "inbox_oldest_unread_age_s": _finite_number(inbox.get("oldest_unread_age_s")),
    }
    raw_reasons = payload.get("reasons") if isinstance(payload.get("reasons"), list) else []
    reasons = [_sanitize_text(r, MAX_DETAIL_LEN) for r in raw_reasons if str(r).strip()]
    fallback_status = "OK" if payload.get("ok") else "FAIL"
    status = _sanitize_text(payload.get("status") or fallback_status, 24).upper() or fallback_status
    return {
        "mode": "live",
        "available": True,
        "status": status,
        "summary": summary,
        "reasons": reasons,
        "error": None,
    }


def _compute_overall_status(
    decisions: dict[str, Any],
    audit: dict[str, Any],
    system_health: dict[str, Any],
) -> tuple[str, str]:
    aud_s = audit["summary"]
    live_health_alert = (
        system_health.get("mode") == "live"
        and system_health.get("status")
        in ("WARN", "FAIL", "BAD", "ERROR", "DOWN", "TIMEOUT", "UNAVAILABLE")
    )
    needs_attention = (
        aud_s["failed_count"] > 0
        or aud_s["waiver_expired_count"] > 0
        or bool(audit.get("waivers", {}).get("error"))
        or decisions["counts"]["corrupt_lines"] > 0
        or bool(decisions.get("error"))
        or live_health_alert
    )
    if needs_attention:
        return "attention", "需留意"
    if len(decisions["blocked_owner"]) > 0:
        return "pending", "有待決策"
    return "ok", "正常"


def build_view_model(args: argparse.Namespace) -> dict[str, Any]:
    now = _parse_now(args.now)
    audit_ns = argparse.Namespace(
        systemd_dir=args.systemd_dir,
        no_systemctl=bool(args.offline),
        config_dir=args.config_dir,
        state_dir=args.state_dir,
        data_dir=args.data_dir,
        docs_dir=args.docs_dir,
        now=_iso_utc(now),
        stale_days=DEFAULT_STALE_DAYS,
        expiry_warn_days=DEFAULT_EXPIRY_WARN_DAYS,
    )
    raw_audit = _AUDIT_MOD.build_report(audit_ns)
    audit = _sanitize_audit_report(raw_audit)
    ledger_path = _resolve_tasks_ledger(args)
    decisions = _load_decisions(ledger_path, now)
    system_health = _collect_system_health(bool(args.offline))
    overall_key, overall_label = _compute_overall_status(decisions, audit, system_health)

    return {
        "generated_at_utc": _iso_utc(now),
        "generated_at_tpe": _iso_tpe(now),
        "offline": bool(args.offline),
        "overall_status": overall_key,
        "overall_status_label": overall_label,
        "decisions": decisions,
        "audit": audit,
        "system_health": system_health,
    }


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _fmt_age(age_days: float | None) -> str:
    if age_days is None:
        return "—"
    if age_days < 0.1:
        return "剛剛"
    return f"{age_days:.1f} 天前"


def _fmt_num(val: Any, suffix: str = "") -> str:
    if val is None or val == "":
        return "—"
    if isinstance(val, bool):
        return "是" if val else "否"
    if isinstance(val, float):
        return f"{val:.1f}{suffix}"
    return f"{val}{suffix}"


def _render_priority_badge(prio: str) -> str:
    cls_map = {"p0": "badge-red", "p1": "badge-yellow", "p2": "badge-blue", "p3": "badge-muted"}
    cls = cls_map.get(prio, "badge-muted")
    return f'<span class="badge {cls}">{_esc(prio.upper())}</span>'


def _render_decisions_section(decisions: dict[str, Any]) -> str:
    cards: list[str] = []
    if decisions.get("error"):
        cards.append(
            f'<div class="notice notice-red">無法讀取任務帳本：{_esc(decisions["error"])}</div>'
        )
    items = decisions["blocked_owner"]
    if not items:
        cards.append('<div class="empty-state">目前沒有等待拍板的事項。</div>')
    else:
        for item in items:
            details_parts: list[str] = []
            if item["why"]:
                details_parts.append(f'<p class="card-detail"><strong>原因：</strong>{_esc(item["why"])}</p>')
            if item["note"]:
                details_parts.append(f'<p class="card-detail"><strong>備註：</strong>{_esc(item["note"])}</p>')
            repo_html = f'<span class="chip">{_esc(item["repo"])}</span>' if item["repo"] else ""
            updated_disp = item["updated_at"] or "—"
            cards.append(
                f'<article class="decision-card">'
                f'<div class="decision-head">'
                f'<div class="decision-ids">{_render_priority_badge(item["priority"])}'
                f'<code class="task-id">{_esc(item["id"])}</code>{repo_html}</div>'
                f'<span class="age">{_esc(_fmt_age(item["age_days"]))}</span>'
                f'</div>'
                f'<h3 class="decision-title">{_esc(item["title"] or "(無標題)")}</h3>'
                f'{"".join(details_parts)}'
                f'<div class="card-meta">更新時間：{_esc(updated_disp)}</div>'
                f'</article>'
            )

    c = decisions["counts"]
    metric_items = [
        ("open", "進行中", c["open"], "accent-blue"),
        ("review", "待審查", c["review"], "accent-mauve"),
        ("backlog", "待排程", c["backlog"], "accent-lavender"),
        ("done", "已完成", c["done"], "accent-green"),
        ("blocked_owner", "待拍板", c["blocked_owner"], "accent-yellow" if c["blocked_owner"] else "accent-muted"),
        ("corrupt_lines", "損毀行", c["corrupt_lines"], "accent-red" if c["corrupt_lines"] else "accent-muted"),
    ]
    metrics_html = "".join(
        f'<div class="metric {cls}"><div class="metric-val">{_esc(val)}</div>'
        f'<div class="metric-key">{_esc(label)} <span class="mono-dim">{_esc(key)}</span></div></div>'
        for key, label, val, cls in metric_items
    )

    return (
        '<section class="section section-decisions" aria-labelledby="sec-decisions">'
        '<div class="section-head">'
        '<h2 id="sec-decisions">待你拍板（<code>blocked_owner</code>）</h2>'
        f'<span class="count-pill">{_esc(len(items))} 項</span>'
        '</div>'
        f'<div class="decisions-list">{"".join(cards)}</div>'
        f'<div class="metric-strip">{metrics_html}</div>'
        '</section>'
    )


def _render_table(title: str, headers: list[str], rows: list[list[str]], empty_msg: str) -> str:
    if not rows:
        body = f'<div class="table-empty">{_esc(empty_msg)}</div>'
    else:
        ths = "".join(f"<th>{_esc(h)}</th>" for h in headers)
        trs = "".join(
            "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
            for row in rows
        )
        body = f'<div class="table-wrap"><table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table></div>'
    return f'<div class="subpanel"><h3 class="subpanel-title">{_esc(title)}</h3>{body}</div>'


def _render_audit_section(audit: dict[str, Any]) -> str:
    s = audit["summary"]
    w = audit["waivers"]
    waiver_disp = f'{s["waiver_active_count"]} / {s["waiver_expiring_soon_count"]} / {s["waiver_expired_count"]}'
    metrics = [
        ("enabled", s["enabled_timer_count"], "accent-green"),
        ("disabled", s["disabled_timer_count"], "accent-yellow" if s["disabled_timer_count"] else "accent-muted"),
        ("failed", s["failed_count"], "accent-red" if s["failed_count"] else "accent-muted"),
        ("overlaps", s["overlap_count"], "accent-yellow" if s["overlap_count"] else "accent-muted"),
        ("drift", s["drift_count"], "accent-yellow" if s["drift_count"] else "accent-muted"),
        ("orphaned_locks", s["orphaned_lock_count"], "accent-red" if s["orphaned_lock_count"] else "accent-muted"),
        ("waivers (active/expiring/expired)", waiver_disp, "accent-red" if s["waiver_expired_count"] else ("accent-yellow" if s["waiver_expiring_soon_count"] else "accent-teal")),
        ("stale_files", s["stale_file_count"], "accent-yellow" if s["stale_file_count"] else "accent-muted"),
    ]
    metrics_html = "".join(
        f'<div class="metric {cls}"><div class="metric-val">{_esc(val)}</div>'
        f'<div class="metric-key">{_esc(label)}</div></div>'
        for label, val, cls in metrics
    )

    drift_rows = [
        [
            f"<code>{_esc(d['timer'])}</code>",
            f"<code>{_esc(d['kind'])}</code>",
            _esc(d["detail"]),
        ]
        for d in audit["overlaps"]["drift"]
    ]
    overlap_rows: list[list[str]] = []
    for bo in audit["overlaps"]["binary_overlaps"]:
        overlap_rows.append(
            [
                "binary",
                f"<code>{_esc(bo['target_key'])}</code>",
                _esc(", ".join(bo["timers"])),
            ]
        )
    for so in audit["overlaps"]["schedule_overlaps"]:
        detail = so["expression"] or (f"<={so['threshold_seconds']}s" if so.get("threshold_seconds") is not None else "")
        overlap_rows.append(
            [
                _esc(so["kind"]),
                f"<code>{_esc(detail)}</code>",
                _esc(", ".join(so["timers"])),
            ]
        )
    orphan_rows = [
        [
            f"<code>{_esc(ol['path'])}</code>",
            _esc(_fmt_age(ol.get("age_days"))),
        ]
        for ol in audit["orphaned_locks"]
    ]
    disabled_rows = [
        [
            f"<code>{_esc(d['timer'])}</code>",
            f"<code>{_esc(d['unit'])}</code>",
            f"<code>{_esc(d['target_key'] or '—')}</code>",
        ]
        for d in audit["idle_or_failed"]["disabled"]
    ]
    failed_rows = [
        [
            f"<code>{_esc(f['timer'])}</code>",
            f"<code>{_esc(f['unit'])}</code>",
            _esc(f["active_state"] or "—"),
            _esc(f["result"] or "—"),
        ]
        for f in audit["idle_or_failed"]["failed"]
    ]

    panels = []
    if failed_rows:
        panels.append(
            _render_table(
                "失敗排程（failed）",
                ["Timer", "Service", "Active", "Result"],
                failed_rows,
                "無",
            )
        )
    panels.append(
        _render_table(
            "排程漂移（drift）",
            ["Timer", "類型", "說明"],
            drift_rows,
            "無排程或描述漂移。",
        )
    )
    panels.append(
        _render_table(
            "排程重疊（overlaps）",
            ["類型", "目標 / 表達式", "Timers"],
            overlap_rows,
            "無重疊排程。",
        )
    )
    panels.append(
        _render_table(
            "孤兒鎖檔（orphaned_locks）",
            ["路徑", "存在時間"],
            orphan_rows,
            "無孤兒鎖檔。",
        )
    )
    panels.append(
        _render_table(
            "已停用候選排程（disabled）",
            ["Timer", "Service", "目標"],
            disabled_rows,
            "無停用中的 timer。",
        )
    )

    waiver_note = ""
    if w.get("error"):
        waiver_note = f'<div class="notice notice-red">alert-waivers.json 讀取異常：{_esc(w["error"])}</div>'
    elif w.get("soonest_expires_at"):
        waiver_note = (
            f'<div class="subtle-note">Waivers 最早到期日：<code>{_esc(w["soonest_expires_at"])}</code>'
            f'（格式異常：{int(w.get("malformed_entries", 0))}；僅顯示彙總，不揭露 reason）</div>'
        )

    stale_note = ""
    if audit["stale_files"]:
        items_s = "、".join(
            f"{_esc(sf['label'])} ({_esc(_fmt_age(sf.get('age_days')))})"
            for sf in audit["stale_files"]
        )
        stale_note = f'<div class="subtle-note">陳舊檔案：{items_s}</div>'

    warnings_html = ""
    if audit["warnings"]:
        li = "".join(f"<li>{_esc(msg)}</li>" for msg in audit["warnings"])
        warnings_html = f'<div class="subpanel"><h3 class="subpanel-title">警告（{len(audit["warnings"])}）</h3><ul class="warn-list">{li}</ul></div>'

    sys_note = "已查詢 systemctl" if audit["systemctl_queried"] else "離線 / 未查詢 systemctl"
    return (
        '<section class="section" aria-labelledby="sec-audit">'
        '<div class="section-head">'
        '<h2 id="sec-audit">排程與記憶健檢</h2>'
        f'<span class="chip">{_esc(sys_note)}</span>'
        '</div>'
        f'<div class="metric-strip metric-strip-audit">{metrics_html}</div>'
        f'{waiver_note}{stale_note}'
        f'<div class="panel-grid">{"".join(panels)}</div>'
        f'{warnings_html}'
        '</section>'
    )


def _render_health_section(health: dict[str, Any]) -> str:
    mode = health.get("mode")
    if mode == "offline":
        return (
            '<section class="section" aria-labelledby="sec-health">'
            '<div class="section-head">'
            '<h2 id="sec-health">系統健康快照</h2>'
            '<span class="badge badge-muted">離線快照模式</span>'
            '</div>'
            '<div class="empty-state">離線快照模式：已略過即時 <code>pure-discord health</code> 與 <code>systemctl</code> 查詢。</div>'
            '</section>'
        )

    status = health.get("status", "UNKNOWN")
    if status in ("OK", "PASS"):
        badge_cls = "badge-green"
    elif status == "WARN":
        badge_cls = "badge-yellow"
    else:
        badge_cls = "badge-red"

    if not health.get("available"):
        err = health.get("error") or "unavailable"
        return (
            '<section class="section" aria-labelledby="sec-health">'
            '<div class="section-head">'
            '<h2 id="sec-health">系統健康快照</h2>'
            f'<span class="badge {badge_cls}">{_esc(status)}</span>'
            '</div>'
            f'<div class="notice notice-yellow">無法取得 <code>pure-discord health</code>：{_esc(err)}</div>'
            '</section>'
        )

    hs = health["summary"]
    items = [
        ("service", _fmt_num(hs.get("service"))),
        ("state", _fmt_num(hs.get("state"))),
        ("pid_alive", _fmt_num(hs.get("pid_alive"))),
        ("listener_alive", _fmt_num(hs.get("listener_alive"))),
        ("deaf", _fmt_num(hs.get("deaf"))),
        ("heartbeat", _fmt_num(hs.get("heartbeat_ms"), " ms")),
        ("reply_lag p50", _fmt_num(hs.get("reply_lag_p50_s"), " s")),
        ("reply_lag p95", _fmt_num(hs.get("reply_lag_p95_s"), " s")),
        ("missed_acks", _fmt_num(hs.get("missed_acks"))),
        ("reconnects", _fmt_num(hs.get("reconnects"))),
        ("inbox unread", _fmt_num(hs.get("inbox_unread_count"))),
    ]
    grid = "".join(
        f'<div class="metric accent-teal"><div class="metric-val">{_esc(val)}</div>'
        f'<div class="metric-key">{_esc(label)}</div></div>'
        for label, val in items
    )
    reasons_html = ""
    if health["reasons"]:
        rli = "".join(f"<li>{_esc(r)}</li>" for r in health["reasons"])
        reasons_html = f'<ul class="warn-list">{rli}</ul>'

    return (
        '<section class="section" aria-labelledby="sec-health">'
        '<div class="section-head">'
        '<h2 id="sec-health">系統健康快照</h2>'
        f'<span class="badge {badge_cls}">{_esc(status)}</span>'
        '</div>'
        f'<div class="metric-strip metric-strip-audit">{grid}</div>'
        f'{reasons_html}'
        '</section>'
    )


def render_html(vm: dict[str, Any]) -> str:
    overall_key = vm["overall_status"]
    overall_label = vm["overall_status_label"]
    if overall_key == "ok":
        overall_cls = "badge-green"
    elif overall_key == "pending":
        overall_cls = "badge-yellow"
    else:
        overall_cls = "badge-red"

    decisions_html = _render_decisions_section(vm["decisions"])
    audit_html = _render_audit_section(vm["audit"])
    health_html = _render_health_section(vm["system_health"])

    # Catppuccin Mocha neutral and cool accent palette only (no warm peach hue).
    css = """
:root {
  color-scheme: dark;
  --base: #1e1e2e;
  --mantle: #181825;
  --crust: #11111b;
  --surface0: #313244;
  --surface1: #45475a;
  --surface2: #585b70;
  --text: #cdd6f4;
  --subtext1: #bac2de;
  --subtext0: #a6adc8;
  --blue: #89b4fa;
  --mauve: #cba6f7;
  --green: #a6e3a1;
  --red: #f38ba8;
  --yellow: #f9e2af;
  --teal: #94e2d5;
  --lavender: #b4befe;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--base);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Noto Sans TC", "PingFang TC", "Segoe UI", sans-serif;
  line-height: 1.5;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.9em;
  background: var(--crust);
  color: var(--lavender);
  padding: 1px 6px;
  border-radius: 5px;
}
.container { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
.header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 18px 22px;
  background: var(--mantle);
  border: 1px solid var(--surface0);
  border-radius: 12px;
}
.header h1 { margin: 0; font-size: 1.45rem; font-weight: 700; color: var(--text); }
.timestamps { margin-top: 4px; font-size: 0.85rem; color: var(--subtext0); }
.section {
  background: var(--mantle);
  border: 1px solid var(--surface0);
  border-radius: 12px;
  padding: 20px 22px;
}
.section-decisions { border-color: var(--surface2); }
.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}
.section-head h2 { margin: 0; font-size: 1.15rem; color: var(--text); }
.count-pill {
  background: var(--surface0);
  color: var(--lavender);
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.82rem;
  font-weight: 600;
}
.badge {
  display: inline-block;
  padding: 4px 11px;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  border: 1px solid transparent;
}
.badge-green { background: var(--surface0); color: var(--green); border-color: var(--green); }
.badge-yellow { background: var(--surface0); color: var(--yellow); border-color: var(--yellow); }
.badge-red { background: var(--surface0); color: var(--red); border-color: var(--red); }
.badge-blue { background: var(--surface0); color: var(--blue); border-color: var(--blue); }
.badge-muted { background: var(--surface0); color: var(--subtext1); border-color: var(--surface2); }
.chip {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--surface0);
  color: var(--teal);
  font-size: 0.78rem;
}
.decisions-list { display: flex; flex-direction: column; gap: 12px; margin-bottom: 16px; }
.decision-card {
  background: var(--base);
  border: 1px solid var(--surface1);
  border-left: 4px solid var(--yellow);
  border-radius: 10px;
  padding: 14px 16px;
}
.decision-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.decision-ids { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.task-id { color: var(--blue); font-weight: 600; }
.age { font-size: 0.8rem; color: var(--subtext0); }
.decision-title { margin: 8px 0 6px; font-size: 1.02rem; color: var(--text); }
.card-detail { margin: 4px 0; font-size: 0.9rem; color: var(--subtext1); }
.card-meta { margin-top: 8px; font-size: 0.78rem; color: var(--subtext0); }
.metric-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 10px;
}
.metric-strip-audit { margin-bottom: 14px; }
.metric {
  background: var(--base);
  border: 1px solid var(--surface0);
  border-top: 3px solid var(--surface2);
  border-radius: 8px;
  padding: 10px 12px;
}
.metric-val { font-size: 1.25rem; font-weight: 700; color: var(--text); }
.metric-key { font-size: 0.78rem; color: var(--subtext0); margin-top: 2px; }
.mono-dim { color: var(--surface2); font-family: ui-monospace, monospace; }
.accent-blue { border-top-color: var(--blue); }
.accent-mauve { border-top-color: var(--mauve); }
.accent-lavender { border-top-color: var(--lavender); }
.accent-green { border-top-color: var(--green); }
.accent-yellow { border-top-color: var(--yellow); }
.accent-red { border-top-color: var(--red); }
.accent-teal { border-top-color: var(--teal); }
.accent-muted { border-top-color: var(--surface2); }
.panel-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
.subpanel {
  background: var(--base);
  border: 1px solid var(--surface0);
  border-radius: 8px;
  padding: 12px 14px;
}
.subpanel-title { margin: 0 0 8px; font-size: 0.92rem; color: var(--subtext1); }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--surface0); vertical-align: top; }
th { color: var(--subtext0); font-weight: 600; white-space: nowrap; }
.table-empty, .empty-state {
  color: var(--subtext0);
  font-size: 0.9rem;
  padding: 12px 14px;
  background: var(--base);
  border: 1px dashed var(--surface1);
  border-radius: 8px;
}
.notice {
  padding: 10px 12px;
  border-radius: 8px;
  font-size: 0.88rem;
  margin-bottom: 12px;
  background: var(--base);
  border: 1px solid var(--surface1);
}
.notice-red { border-color: var(--red); color: var(--red); }
.notice-yellow { border-color: var(--yellow); color: var(--yellow); }
.subtle-note { font-size: 0.82rem; color: var(--subtext0); margin: 8px 0 12px; }
.warn-list { margin: 8px 0 0; padding-left: 18px; color: var(--yellow); font-size: 0.85rem; }
.footer { text-align: center; font-size: 0.78rem; color: var(--subtext0); padding: 4px 0 12px; }
""".strip()

    return (
        "<!doctype html>\n"
        '<html lang="zh-Hant">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">\n'
        "<title>pure 維運狀態與待決策總覽</title>\n"
        f"<style>\n{css}\n</style>\n"
        "</head>\n"
        "<body>\n"
        '<main class="container">\n'
        '<header class="header">\n'
        "<div>\n"
        "<h1>pure 維運狀態與待決策總覽</h1>\n"
        f'<div class="timestamps">產生時間：{_esc(vm["generated_at_tpe"])} (TPE) · {_esc(vm["generated_at_utc"])} (UTC)</div>\n'
        "</div>\n"
        f'<span class="badge {overall_cls}">{_esc(overall_label)}</span>\n'
        "</header>\n"
        f"{decisions_html}\n"
        f"{audit_html}\n"
        f"{health_html}\n"
        '<footer class="footer">唯讀快照 · 零外部腳本 · 零外部資源 · Catppuccin Mocha</footer>\n'
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def _write_atomic_private(out_path: Path, content: str) -> None:
    """Atomically write UTF-8 content with mode 0600, refusing symlinks/non-regular targets."""
    try:
        st = os.lstat(out_path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink target: {_collapse_home(str(out_path))}")
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular target: {_collapse_home(str(out_path))}")

    parent = out_path.parent
    pst = os.lstat(parent)
    if stat.S_ISLNK(pst.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink parent directory: {_collapse_home(str(parent))}")
    if not stat.S_ISDIR(pst.st_mode):
        raise OSError(errno.ENOTDIR, f"output parent is not a directory: {_collapse_home(str(parent))}")

    data = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".ops-page.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        # Re-check immediately before replace to shrink symlink race window.
        try:
            st_after = os.lstat(out_path)
        except FileNotFoundError:
            st_after = None
        if st_after is not None:
            if stat.S_ISLNK(st_after.st_mode):
                raise OSError(errno.ELOOP, f"refusing symlink target: {_collapse_home(str(out_path))}")
            if not stat.S_ISREG(st_after.st_mode):
                raise OSError(errno.EINVAL, f"refusing non-regular target: {_collapse_home(str(out_path))}")
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render self-contained Catppuccin Mocha HTML ops & decision page."
    )
    parser.add_argument("--out", help="Write atomically (0600) to PATH, or '-' / omit for stdout.")
    parser.add_argument("--offline", action="store_true", help="Skip live systemctl and pure-discord health calls.")
    parser.add_argument("--tasks-ledger", help="Override tasks.jsonl path.")
    parser.add_argument("--systemd-dir", help="Override user systemd unit directory.")
    parser.add_argument("--config-dir", help="Override XDG config directory.")
    parser.add_argument("--state-dir", help="Override XDG state directory.")
    parser.add_argument("--data-dir", help="Override XDG data directory.")
    parser.add_argument("--docs-dir", help="Override plugin docs directory.")
    parser.add_argument("--now", help="Reference ISO 8601 clock for deterministic output.")
    parser.add_argument("--json", action="store_true", help="Emit sanitized view-model JSON instead of HTML.")
    args = parser.parse_args(argv)

    try:
        vm = build_view_model(args)
    except ValueError as exc:
        print(f"error: {_sanitize_text(str(exc), 160)}", file=sys.stderr)
        return 2

    output = (json.dumps(vm, indent=2, ensure_ascii=False) + "\n") if args.json else render_html(vm)

    if args.out and args.out != "-":
        try:
            _write_atomic_private(Path(args.out).expanduser(), output)
        except OSError as exc:
            print(f"error: {_describe_read_error(exc)}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
