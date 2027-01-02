#!/usr/bin/env python3
"""Append-only task commitment ledger (`~/.local/share/chief/tasks.jsonl`).

Zero external dependencies (Python 3 stdlib only). Wired to the generated SSOT
`coo/scripts/task_fsm_spec_gen.py` (6-state FSM, WIP=1 lock across `open` and
`review`, deterministic dependency/priority/backoff scheduler, lease TTL guards,
corrupt-tail / trailing-newline fail-closed checks, and secret + private/CGNAT
IPv4 redaction).

Hard gate: transitioning any task to `done` or `dropped` without non-empty
`--evidence` fails non-zero. Also enforces a `WIP=1` lock per normalized repo
(empty/omitted `--repo` defaults to `_default`) across `open` and `review`.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import importlib.util
import json
import math
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys


def _load_spec_gen():
    spec_path = pathlib.Path(__file__).resolve().with_name("task_fsm_spec_gen.py")
    if not spec_path.is_file():
        raise RuntimeError(f"missing generated task FSM spec: {spec_path}")
    mod_name = "pure_task_fsm_spec_gen"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, spec_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load generated task FSM spec: {spec_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_SPEC = _load_spec_gen()

TASK_FSM_SPEC_SHA256: str = _SPEC.TASK_FSM_SPEC_SHA256
TASK_FSM_VERSION: int = _SPEC.TASK_FSM_VERSION
TASK_INITIAL_STATE: str = _SPEC.TASK_INITIAL_STATE
TASK_DEFAULT_PRIORITY: str = _SPEC.TASK_DEFAULT_PRIORITY
MAX_ATTEMPTS: int = _SPEC.MAX_ATTEMPTS
BACKOFF_BASE_S: int = _SPEC.BACKOFF_BASE_S
BACKOFF_MAX_S: int = _SPEC.BACKOFF_MAX_S
LEASE_TTL_DEFAULT_S: int = _SPEC.LEASE_TTL_DEFAULT_S
LEASE_TTL_MIN_S: int = _SPEC.LEASE_TTL_MIN_S
LEASE_TTL_MAX_S: int = _SPEC.LEASE_TTL_MAX_S
MAX_DEPS: int = _SPEC.MAX_DEPS
MAX_REJECTED: int = _SPEC.MAX_REJECTED
TASK_STATES: tuple[str, ...] = _SPEC.TASK_STATES
ALLOWED_INITIAL_STATES: tuple[str, ...] = _SPEC.ALLOWED_INITIAL_STATES
TERMINAL_STATES: tuple[str, ...] = _SPEC.TERMINAL_STATES
EVIDENCE_REQUIRED_STATES: tuple[str, ...] = _SPEC.EVIDENCE_REQUIRED_STATES
WIP_ACTIVE_STATES: tuple[str, ...] = _SPEC.WIP_ACTIVE_STATES
DERIVED_STATES: tuple[str, ...] = _SPEC.DERIVED_STATES
PRIORITIES: dict[str, int] = dict(_SPEC.PRIORITIES)
PRIORITY_CHOICES: tuple[str, ...] = tuple(sorted(PRIORITIES, key=lambda k: PRIORITIES[k]))
TASK_TRANSITION_MATRIX: dict[str, frozenset[str]] = _SPEC.TASK_TRANSITION_MATRIX
TASK_EVENTS: dict[str, dict[str, object]] = _SPEC.TASK_EVENTS

# Backward-compatible aliases used by existing callers/tests.
ADD_STATUSES = ALLOWED_INITIAL_STATES
ALL_STATUSES = TASK_STATES
TERMINAL_EVIDENCE_STATUSES = EVIDENCE_REQUIRED_STATES

DEFAULT_LEDGER = pathlib.Path.home() / ".local/share/chief/tasks.jsonl"
DEFAULT_INBOX = pathlib.Path.home() / ".local/share/chief-discord/inbox.jsonl"
DEFAULT_REPO = "_default"
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
SRC_MSG_ID_RE = ID_RE
MAX_SRC_MSGS = 64
MAX_LINE_BYTES = 64 * 1024
MAX_LEDGER_BYTES = 64 * 1024 * 1024
MAX_LEDGER_LINES = 100_000
_MAX_I64 = (1 << 63) - 1
_MAX_SORT_EPOCH = _MAX_I64
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_INBOX_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:?\d{2})$"
)

_PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
_HEADER_RES = [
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
]
_SECRET_RES = [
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
    (re.compile(r"(?i)\bbearer\s+(?!\[REDACTED)[^\s,\"'\)\]\};]+"), "[REDACTED]"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "[REDACTED]"),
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
]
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
    for p in parts:
        if not p or len(p) > 3 or not p.isascii() or not p.isdigit():
            return False
        v = int(p)
        if v > 255:
            return False
        octets.append(v)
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


def redact(text: str) -> str:
    """Redact credentials, tokens, headers, cookies, webhooks, PEM keys, sensitive KV, and private/CGNAT IPv4."""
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


def compute_backoff_s(attempts: int) -> int:
    """Saturating exponential retry backoff capped at BACKOFF_MAX_S."""
    if attempts <= 0:
        return 0
    shift = attempts - 1
    if shift >= 63:
        return BACKOFF_MAX_S
    return min(BACKOFF_BASE_S * (1 << shift), BACKOFF_MAX_S)


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(ts: dt.datetime | None = None) -> str:
    return (ts or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str) -> dt.datetime | None:
    s = (raw or "").strip()
    if not s or not _RFC3339_RE.match(s):
        return None
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def parse_now_epoch(raw: str | None) -> int:
    if raw is None or not str(raw).strip():
        return int(utc_now().timestamp())
    s = str(raw).strip()
    if s.isascii() and s.isdigit():
        ep = int(s)
    else:
        parsed = parse_iso_utc(s)
        if parsed is None:
            raise ValueError(f"invalid --now value '{raw}' (expected epoch seconds or RFC3339 UTC)")
        ep = int(parsed.timestamp())
    if ep < 0 or ep > _MAX_I64:
        raise ValueError(f"--now timestamp out of range: '{raw}'")
    try:
        dt.datetime.fromtimestamp(ep, tz=dt.timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"--now timestamp out of range: '{raw}'") from exc
    return ep


def resolve_ledger(cli_ledger: str | None) -> pathlib.Path:
    if cli_ledger and cli_ledger.strip():
        return pathlib.Path(cli_ledger).expanduser()
    env_val = os.environ.get("PURE_TASKS_LEDGER", "").strip()
    if env_val:
        return pathlib.Path(env_val).expanduser()
    return DEFAULT_LEDGER


def validate_id(tid: str) -> str:
    clean = (tid or "").strip()
    if not ID_RE.match(clean):
        raise ValueError(f"invalid task id '{tid}' (expected [A-Za-z0-9._-]{{1,80}})")
    return clean


def normalize_repo(repo: str | None) -> str:
    clean = (repo or "").strip()
    return clean.lower() if clean else DEFAULT_REPO


def parse_depends_on_args(values: list[str] | None, owner_id: str) -> list[str] | None:
    if values is None:
        return None
    deps: list[str] = []
    seen: set[str] = set()
    for raw in values:
        for part in str(raw).split(","):
            clean = part.strip()
            if not clean:
                continue
            dep_id = validate_id(clean)
            if dep_id == owner_id:
                raise ValueError(f"self dependency on task '{owner_id}'")
            if dep_id not in seen:
                seen.add(dep_id)
                deps.append(dep_id)
    if len(deps) > MAX_DEPS:
        raise ValueError(f"too many dependencies: {len(deps)} > {MAX_DEPS}")
    return deps


def normalize_src_msg_id(raw: str) -> str:
    """Normalize a single source message ID (strip optional leading discord: prefix)."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("empty src_msg id")
    if len(s) >= 8 and s[:8].lower() == "discord:":
        s = s[8:].strip()
    if not s:
        raise ValueError(f"invalid src_msg id '{redact(raw)}'")
    red = redact(s)
    if red != s or not SRC_MSG_ID_RE.match(s):
        raise ValueError(f"invalid src_msg id '{redact(raw)}' (expected [A-Za-z0-9._-]{{1,80}})")
    return s


def parse_src_msg_args(values: list[str] | None, *, allow_empty: bool) -> list[str]:
    """Parse repeatable/comma-separated --src-msg CLI values into deduplicated IDs."""
    if values is None:
        return []
    ids: list[str] = []
    seen: set[str] = set()
    for raw in values:
        s = str(raw).strip()
        if not s:
            if not allow_empty:
                raise ValueError("empty --src-msg value")
            continue
        parts = [p.strip() for p in s.split(",") if p.strip()]
        if not parts:
            raise ValueError(f"invalid --src-msg value '{redact(str(raw))}'")
        for part in parts:
            mid = normalize_src_msg_id(part)
            if mid not in seen:
                seen.add(mid)
                ids.append(mid)
    if not ids and not allow_empty:
        raise ValueError("at least one valid --src-msg id is required")
    if len(ids) > MAX_SRC_MSGS:
        raise ValueError(f"too many src_msgs: {len(ids)} > {MAX_SRC_MSGS}")
    return ids


def _parse_inbox_ts_epoch(val: object) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        try:
            ep = float(val)
        except OverflowError:
            return None
        return ep if (math.isfinite(ep) and 0.0 < ep < float(_MAX_I64)) else None
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s or not _INBOX_ISO_RE.match(s):
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", s):
        s = s[:-2] + ":" + s[-2:]
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    try:
        ep = parsed.astimezone(dt.timezone.utc).timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    return ep if (math.isfinite(ep) and 0.0 < ep < float(_MAX_I64)) else None


def _extract_inbox_msg_id(rec: object) -> str | None:
    if not isinstance(rec, dict):
        return None
    raw_id = rec.get("id")
    if isinstance(raw_id, bool) or not isinstance(raw_id, (str, int)):
        return None
    try:
        return normalize_src_msg_id(str(raw_id))
    except ValueError:
        return None


def _parse_src_msgs_fields(
    ev: dict[str, object],
    line_no: int,
    diag: dict[str, list],
) -> tuple[bool, list[str]]:
    has_single = "src_msg" in ev
    has_multi = "src_msgs" in ev
    if not has_single and not has_multi:
        return (False, [])
    out: list[str] = []
    seen: set[str] = set()

    if has_single:
        raw_single = ev["src_msg"]
        if raw_single is None:
            pass
        elif isinstance(raw_single, str):
            s = raw_single.strip()
            if s:
                parts = [p.strip() for p in s.split(",") if p.strip()]
                if not parts:
                    diag["corrupt_lines"].append(redact(f"line {line_no}: invalid 'src_msg'"))
                else:
                    for part in parts:
                        try:
                            mid = normalize_src_msg_id(part)
                        except ValueError:
                            diag["corrupt_lines"].append(redact(f"line {line_no}: invalid src_msg id"))
                            continue
                        if mid not in seen:
                            seen.add(mid)
                            out.append(mid)
        else:
            diag["corrupt_lines"].append(redact(f"line {line_no}: field 'src_msg' must be string or null"))

    if has_multi:
        raw_multi = ev["src_msgs"]
        if raw_multi is None:
            pass
        elif isinstance(raw_multi, list):
            if len(raw_multi) > MAX_SRC_MSGS:
                diag["corrupt_lines"].append(
                    redact(f"line {line_no}: too many src_msgs ({len(raw_multi)} > {MAX_SRC_MSGS})")
                )
            for item in raw_multi:
                if not isinstance(item, str):
                    diag["corrupt_lines"].append(redact(f"line {line_no}: src_msgs entry must be string"))
                    continue
                try:
                    mid = normalize_src_msg_id(item)
                except ValueError:
                    diag["corrupt_lines"].append(redact(f"line {line_no}: invalid src_msgs id"))
                    continue
                if mid not in seen:
                    seen.add(mid)
                    out.append(mid)
        else:
            diag["corrupt_lines"].append(redact(f"line {line_no}: field 'src_msgs' must be array or null"))

    if len(out) > MAX_SRC_MSGS:
        diag["corrupt_lines"].append(redact(f"line {line_no}: too many src_msgs ({len(out)} > {MAX_SRC_MSGS})"))
        out = out[:MAX_SRC_MSGS]
    return (True, out)


def _no_dup_keys_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate object key '{k}'")
        obj[k] = v
    return obj


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _push_rejected_capped(items: list[str], reason: str) -> None:
    clean = redact(reason.strip())
    if not clean:
        return
    items.append(clean)
    if len(items) > MAX_REJECTED:
        del items[: len(items) - MAX_REJECTED]


def _empty_diagnostics() -> dict[str, list]:
    return {
        "corrupt_lines": [],
        "clock_skew": [],
        "illegal_transitions": [],
        "missing_evidence": [],
    }


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"invalid JSON constant '{token}'")


def _parse_retry_after_field(
    ev: dict[str, object],
    tid: str,
    line_no: int,
    diag: dict[str, list],
) -> tuple[bool, int | None, bool]:
    def _parse_one(key: str, val: object) -> tuple[int | None, bool]:
        if val is None:
            return (None, False)
        if _is_strict_int(val) and 0 <= val <= _MAX_I64:
            return (int(val), False)
        if isinstance(val, str):
            if val == "":
                return (None, False)
            parsed = parse_iso_utc(val)
            if parsed is not None:
                ep = int(parsed.timestamp())
                if 0 <= ep <= _MAX_I64:
                    return (ep, False)
        diag["clock_skew"].append(redact(f"{tid}:line {line_no}: malformed '{key}' (holding retry_wait)"))
        return (None, True)

    has_ra = "retry_after" in ev
    has_nra = "next_retry_at" in ev
    if not has_ra and not has_nra:
        return (False, None, False)
    ra_pair = _parse_one("retry_after", ev["retry_after"]) if has_ra else (None, False)
    nra_pair = _parse_one("next_retry_at", ev["next_retry_at"]) if has_nra else (None, False)
    val, bad = ra_pair if has_ra else nra_pair
    return (True, val, bad)


def _parse_opt_u64(
    ev: dict[str, object],
    key: str,
    tid: str,
    line_no: int,
    diag: dict[str, list],
    *,
    flag_clock_skew: bool = False,
) -> tuple[bool, int | None, bool]:
    if key not in ev:
        return (False, None, False)
    val = ev[key]
    if val is None:
        return (True, None, False)
    if _is_strict_int(val) and 0 <= val <= _MAX_I64:
        return (True, int(val), False)
    msg = redact(f"line {line_no}: field '{key}' must be non-negative int64 or null")
    diag["corrupt_lines"].append(msg)
    if flag_clock_skew:
        diag["clock_skew"].append(redact(f"{tid}:{msg}"))
    return (True, None, True)


def _parse_opt_u32(
    ev: dict[str, object],
    key: str,
    line_no: int,
    diag: dict[str, list],
) -> tuple[bool, int | None]:
    if key not in ev:
        return (False, None)
    val = ev[key]
    if val is None:
        return (True, 0)
    if _is_strict_int(val) and 0 <= val <= 0xFFFFFFFF:
        return (True, int(val))
    diag["corrupt_lines"].append(redact(f"line {line_no}: field '{key}' must be uint32 or null"))
    return (False, None)


def _parse_deps_field(
    ev: dict[str, object],
    tid: str,
    line_no: int,
    diag: dict[str, list],
) -> list[str] | None:
    if "depends_on" not in ev:
        return None
    val = ev["depends_on"]
    if val is None:
        return []
    if not isinstance(val, list):
        diag["corrupt_lines"].append(redact(f"line {line_no}: field 'depends_on' must be array or null"))
        return None
    if len(val) > MAX_DEPS:
        diag["corrupt_lines"].append(redact(f"line {line_no}: too many dependencies ({len(val)} > {MAX_DEPS})"))
        return None
    out: list[str] = []
    ok = True
    for item in val:
        if not isinstance(item, str) or not ID_RE.match(item):
            diag["corrupt_lines"].append(redact(f"line {line_no}: invalid dependency id"))
            ok = False
        elif item == tid:
            diag["corrupt_lines"].append(redact(f"line {line_no}: self dependency on task '{tid}'"))
            ok = False
        else:
            out.append(item)
    return out if ok else None


def _parse_rejected_field(
    ev: dict[str, object],
    line_no: int,
    diag: dict[str, list],
) -> list[str] | None:
    if "rejected" not in ev:
        return None
    val = ev["rejected"]
    if val is None:
        return []
    if not isinstance(val, list):
        diag["corrupt_lines"].append(redact(f"line {line_no}: field 'rejected' must be array or null"))
        return None
    out: list[str] = []
    for item in val:
        if not isinstance(item, str):
            diag["corrupt_lines"].append(redact(f"line {line_no}: rejected entry must be string"))
            return None
        _push_rejected_capped(out, item)
    return out


def _parse_opt_str(
    ev: dict[str, object],
    key: str,
    line_no: int,
    diag: dict[str, list],
) -> str | None:
    if key not in ev:
        return None
    val = ev[key]
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    diag["corrupt_lines"].append(redact(f"line {line_no}: field '{key}' must be string or null"))
    return None


def _ensure_regular_or_absent(path: pathlib.Path) -> None:
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink path: {redact(str(path))}")
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"refusing non-regular path: {redact(str(path))}")


def _read_ledger_bytes_strict(ledger: pathlib.Path) -> bytes:
    """Read a regular ledger file via O_NOFOLLOW | O_NONBLOCK with size cap.

    Raises FileNotFoundError if absent, OSError(ELOOP) on symlink,
    OSError(EINVAL) on non-regular files (FIFO/dir/device), and ValueError if
    larger than MAX_LEDGER_BYTES.
    """
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(ledger), os.O_RDONLY | nofollow | nonblock)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular ledger: {redact(str(ledger))}")
        if st.st_size > MAX_LEDGER_BYTES:
            raise ValueError(f"ledger exceeds max size ({MAX_LEDGER_BYTES} bytes)")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            raw = f.read(MAX_LEDGER_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_LEDGER_BYTES:
        raise ValueError(f"ledger exceeds max size ({MAX_LEDGER_BYTES} bytes)")
    return raw


def _replay_ledger_bytes(raw: bytes) -> tuple[dict[str, dict], dict[str, list]]:
    tasks: dict[str, dict] = {}
    diag = _empty_diagnostics()
    if raw and not raw.endswith(b"\n"):
        diag["corrupt_lines"].append("missing trailing newline (possible truncated tail)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        diag["corrupt_lines"].append(redact(f"invalid UTF-8 sequence: {exc}"))
        return tasks, diag

    lines = (text[:-1] if text.endswith("\n") else text).split("\n")
    for line_no, line in enumerate(lines, start=1):
        if line_no > MAX_LEDGER_LINES:
            diag["corrupt_lines"].append(f"line limit exceeded (max={MAX_LEDGER_LINES})")
            break
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            diag["corrupt_lines"].append(f"line {line_no}: exceeds {MAX_LINE_BYTES} bytes")
            continue
        s = line.strip()
        if not s:
            continue
        try:
            ev = json.loads(
                s,
                object_pairs_hook=_no_dup_keys_hook,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            diag["corrupt_lines"].append(redact(f"line {line_no}: invalid JSON: {exc}"))
            continue
        if not isinstance(ev, dict):
            diag["corrupt_lines"].append(f"line {line_no}: expected JSON object")
            continue
        op = ev.get("op")
        raw_id = ev.get("id")
        tid = raw_id.strip() if isinstance(raw_id, str) else ""
        if not ID_RE.match(tid):
            diag["corrupt_lines"].append(redact(f"line {line_no}: invalid task id"))
            continue
        ts_opt = _parse_opt_str(ev, "ts", line_no, diag)
        ts = ts_opt or ""

        if op == "add":
            if tid in tasks:
                diag["corrupt_lines"].append(redact(f"line {line_no}: duplicate task id '{tid}'"))
                continue
            raw_status = ev.get("status", TASK_INITIAL_STATE)
            if not isinstance(raw_status, str) or raw_status not in TASK_STATES:
                diag["corrupt_lines"].append(redact(f"line {line_no}: invalid status"))
                continue
            if raw_status not in ALLOWED_INITIAL_STATES:
                diag["corrupt_lines"].append(redact(f"line {line_no}: invalid initial status '{raw_status}'"))
                continue
            raw_prio = ev.get("priority")
            if raw_prio is None:
                priority = TASK_DEFAULT_PRIORITY
            elif isinstance(raw_prio, str) and raw_prio in PRIORITIES:
                priority = raw_prio
            else:
                diag["corrupt_lines"].append(redact(f"line {line_no}: invalid priority"))
                continue
            deps = _parse_deps_field(ev, tid, line_no, diag)
            rej = _parse_rejected_field(ev, line_no, diag)
            _, att_opt = _parse_opt_u32(ev, "attempts", line_no, diag)
            _, lease_until, lease_bad = _parse_opt_u64(
                ev, "lease_until", tid, line_no, diag, flag_clock_skew=True
            )
            _, retry_after, retry_bad = _parse_retry_after_field(ev, tid, line_no, diag)
            owner_raw = _parse_opt_str(ev, "owner", line_no, diag)
            owner = owner_raw if owner_raw else None
            evidence = _parse_opt_str(ev, "evidence", line_no, diag) or ""
            if raw_status in EVIDENCE_REQUIRED_STATES and not evidence.strip():
                diag["missing_evidence"].append(f"{tid}:{raw_status}")
            _, src_msgs = _parse_src_msgs_fields(ev, line_no, diag)
            tasks[tid] = {
                "id": tid,
                "title": _parse_opt_str(ev, "title", line_no, diag) or "",
                "status": raw_status,
                "src_msg": src_msgs[0] if src_msgs else "",
                "src_msgs": src_msgs,
                "repo": _parse_opt_str(ev, "repo", line_no, diag) or "",
                "priority": priority,
                "depends_on": deps if deps is not None else [],
                "attempts": att_opt if att_opt is not None else 0,
                "owner": owner,
                "lease_until": lease_until,
                "lease_invalid": lease_bad,
                "retry_after": retry_after,
                "retry_after_invalid": retry_bad,
                "evidence": evidence,
                "note": _parse_opt_str(ev, "note", line_no, diag) or "",
                "why": _parse_opt_str(ev, "why", line_no, diag) or "",
                "falsification": _parse_opt_str(ev, "falsification", line_no, diag) or "",
                "rejected": rej if rej is not None else [],
                "created_ts": ts,
                "updated_ts": ts,
            }
        elif op == "set":
            if tid not in tasks:
                diag["corrupt_lines"].append(redact(f"line {line_no}: unknown task id '{tid}'"))
                continue
            rec = tasks[tid]
            prev = rec["status"]
            raw_status = ev.get("status")
            if raw_status is None:
                new_status = prev
            elif isinstance(raw_status, str) and raw_status in TASK_STATES:
                new_status = raw_status
            else:
                diag["corrupt_lines"].append(redact(f"line {line_no}: invalid status"))
                continue
            if new_status != prev and new_status not in TASK_TRANSITION_MATRIX.get(prev, frozenset()):
                diag["illegal_transitions"].append(f"{tid}:{prev}->{new_status}")
            rec["status"] = new_status
            ev_str = _parse_opt_str(ev, "evidence", line_no, diag)
            if ev_str is not None and ev_str.strip():
                rec["evidence"] = ev_str
            elif new_status in ALLOWED_INITIAL_STATES:
                rec["evidence"] = ""
            if new_status in EVIDENCE_REQUIRED_STATES and not str(rec.get("evidence") or "").strip():
                diag["missing_evidence"].append(f"{tid}:{new_status}")
            note_val = _parse_opt_str(ev, "note", line_no, diag)
            if note_val:
                rec["note"] = note_val
            why_val = _parse_opt_str(ev, "why", line_no, diag)
            if why_val is not None:
                rec["why"] = why_val
            fals_val = _parse_opt_str(ev, "falsification", line_no, diag)
            if fals_val is not None:
                rec["falsification"] = fals_val
            if "priority" in ev:
                p_val = ev["priority"]
                if isinstance(p_val, str) and p_val in PRIORITIES:
                    rec["priority"] = p_val
                else:
                    diag["corrupt_lines"].append(redact(f"line {line_no}: invalid priority"))
            deps = _parse_deps_field(ev, tid, line_no, diag)
            if deps is not None:
                rec["depends_on"] = deps
            has_att, att_opt = _parse_opt_u32(ev, "attempts", line_no, diag)
            if has_att and att_opt is not None:
                rec["attempts"] = att_opt
            owner_raw = _parse_opt_str(ev, "owner", line_no, diag)
            if owner_raw is not None:
                rec["owner"] = owner_raw if owner_raw else None
            has_lease, lease_opt, lease_bad = _parse_opt_u64(
                ev, "lease_until", tid, line_no, diag, flag_clock_skew=True
            )
            if has_lease:
                rec["lease_until"] = lease_opt
                rec["lease_invalid"] = lease_bad
            has_retry, retry_opt, retry_bad = _parse_retry_after_field(ev, tid, line_no, diag)
            if has_retry:
                rec["retry_after"] = retry_opt
                rec["retry_after_invalid"] = retry_bad
            rej = _parse_rejected_field(ev, line_no, diag)
            if rej is not None:
                rec["rejected"] = rej
            has_src, added_srcs = _parse_src_msgs_fields(ev, line_no, diag)
            if has_src and added_srcs:
                merged_srcs = list(rec.get("src_msgs") or [])
                seen_srcs = set(merged_srcs)
                for mid in added_srcs:
                    if mid not in seen_srcs:
                        seen_srcs.add(mid)
                        merged_srcs.append(mid)
                if len(merged_srcs) > MAX_SRC_MSGS:
                    diag["corrupt_lines"].append(
                        redact(
                            f"line {line_no}: task '{tid}' exceeds max src_msgs ({len(merged_srcs)} > {MAX_SRC_MSGS})"
                        )
                    )
                    merged_srcs = merged_srcs[:MAX_SRC_MSGS]
                rec["src_msgs"] = merged_srcs
                rec["src_msg"] = merged_srcs[0] if merged_srcs else ""
            if ts:
                rec["updated_ts"] = ts
        else:
            diag["corrupt_lines"].append(redact(f"line {line_no}: unknown op '{op}'"))
    return tasks, diag


def replay_ledger_detailed(ledger: pathlib.Path) -> tuple[dict[str, dict], dict[str, list]]:
    """Replay JSONL ledger strictly, returning (tasks, diagnostics).

    Refuses symlinks via O_NOFOLLOW (raises OSError(ELOOP)) and non-regular
    files (FIFOs, devices, dirs) via O_NONBLOCK + fstat S_ISREG (raises
    OSError(EINVAL)). Checks trailing newline, line/file size caps, JSON
    validity, duplicate keys, schema types, illegal transitions, missing
    evidence, and malformed timestamps.
    """
    try:
        raw = _read_ledger_bytes_strict(ledger)
    except FileNotFoundError:
        return {}, _empty_diagnostics()
    except ValueError as exc:
        diag = _empty_diagnostics()
        diag["corrupt_lines"].append(redact(str(exc)))
        return {}, diag
    return _replay_ledger_bytes(raw)


def replay_ledger(ledger: pathlib.Path) -> dict[str, dict]:
    tasks, _ = replay_ledger_detailed(ledger)
    return tasks


def detect_cycles(tasks: dict[str, dict]) -> set[str]:
    """Iterative O(V+E) 3-color cycle detector matching task_fsm.rs.

    Marks every task that lies on or transitively depends on a dependency cycle.
    """
    # 0 = unvisited, 1 = visiting, 2 = safe, 3 = in cycle or reaches cycle
    color: dict[str, int] = {}
    for start in sorted(tasks):
        if color.get(start, 0) != 0:
            continue
        stack: list[list] = [[start, 0]]
        color[start] = 1
        while stack:
            frame = stack[-1]
            node = frame[0]
            idx = frame[1]
            deps = tasks[node].get("depends_on") or []
            if idx < len(deps):
                dep = deps[idx]
                frame[1] = idx + 1
                if dep not in tasks:
                    continue
                dep_color = color.get(dep, 0)
                if dep_color == 0:
                    color[dep] = 1
                    stack.append([dep, 0])
                elif dep_color in (1, 3):
                    for sn, _ in reversed(stack):
                        if color.get(sn, 0) == 3:
                            break
                        color[sn] = 3
            else:
                if color.get(node, 0) == 1:
                    color[node] = 2
                stack.pop()
    return {tid for tid, c in color.items() if c == 3}


def find_wip_conflict(tasks: dict[str, dict], repo: str, exclude_id: str) -> str | None:
    norm = normalize_repo(repo)
    for other_id in sorted(tasks):
        if other_id == exclude_id:
            continue
        rec = tasks[other_id]
        if rec.get("status") in WIP_ACTIVE_STATES and normalize_repo(rec.get("repo")) == norm:
            return other_id
    return None


def find_unmet_deps(tasks: dict[str, dict], deps: list[str] | None) -> list[str]:
    return [
        dep
        for dep in (deps or [])
        if (dep not in tasks) or tasks[dep].get("status") != "done"
    ]


find_open_conflict = find_wip_conflict


def pick_next_ready(
    tasks: dict[str, dict],
    now_epoch_s: int,
    repo_filter: str | None = None,
) -> dict:
    """Deterministic next-task scheduler matching task_fsm.rs::pick_next_ready."""
    cycles = detect_cycles(tasks)
    wip_locked_repos = sorted({
        normalize_repo(rec.get("repo"))
        for rec in tasks.values()
        if rec.get("status") in WIP_ACTIVE_STATES
    })
    wip_locked_set = set(wip_locked_repos)
    norm_filter = normalize_repo(repo_filter) if repo_filter and repo_filter.strip() else None

    derived: dict[str, str] = {}
    best_key: tuple[int, int, str] | None = None
    best_id: str | None = None

    for tid in sorted(tasks):
        rec = tasks[tid]
        if rec.get("status") != "backlog":
            continue
        if tid in cycles:
            derived[tid] = "blocked_cycle"
            continue
        deps = rec.get("depends_on") or []
        dep_blocked = any(
            (dep not in tasks) or tasks[dep].get("status") != "done"
            for dep in deps
        )
        if dep_blocked:
            derived[tid] = "blocked_dep"
            continue
        if rec.get("retry_after_invalid"):
            derived[tid] = "retry_wait"
            continue
        ra = rec.get("retry_after")
        if ra is not None and now_epoch_s < ra:
            derived[tid] = "retry_wait"
            continue
        derived[tid] = "ready"

        repo_norm = normalize_repo(rec.get("repo"))
        if repo_norm in wip_locked_set:
            continue
        if norm_filter is not None and repo_norm != norm_filter:
            continue
        created_dt = parse_iso_utc(str(rec.get("created_ts") or ""))
        epoch = int(created_dt.timestamp()) if created_dt is not None else _MAX_SORT_EPOCH
        prio_rank = PRIORITIES.get(str(rec.get("priority") or TASK_DEFAULT_PRIORITY), PRIORITIES[TASK_DEFAULT_PRIORITY])
        key = (prio_rank, epoch, tid)
        if best_key is None or key < best_key:
            best_key = key
            best_id = tid

    return {
        "next_ready": best_id,
        "derived": derived,
        "wip_locked_repos": wip_locked_repos,
        "cycles": sorted(cycles),
    }


@contextlib.contextmanager
def _ledger_lock(ledger: pathlib.Path):
    _ensure_regular_or_absent(ledger)
    created_dirs: list[pathlib.Path] = []
    cur = ledger.parent
    while not cur.exists() and cur != cur.parent:
        created_dirs.append(cur)
        cur = cur.parent
    ledger.parent.mkdir(parents=True, exist_ok=True)
    for d in created_dirs:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    lock_path = ledger.with_suffix(ledger.suffix + ".lock")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    fd_lock = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | nofollow | nonblock, 0o600)
    locked = False
    try:
        if not stat.S_ISREG(os.fstat(fd_lock).st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular lockfile: {redact(str(lock_path))}")
        fcntl.flock(fd_lock, fcntl.LOCK_EX)
        locked = True
        os.fchmod(fd_lock, 0o600)
        yield
    finally:
        if locked:
            fcntl.flock(fd_lock, fcntl.LOCK_UN)
        os.close(fd_lock)


def _append_events_unlocked(ledger: pathlib.Path, events: list[dict]) -> None:
    if not events:
        return
    encoded_lines: list[bytes] = []
    for event in events:
        raw_line = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(raw_line) > MAX_LINE_BYTES:
            raise ValueError(f"serialized event exceeds {MAX_LINE_BYTES} bytes")
        encoded_lines.append(raw_line)
    blob = b"".join(encoded_lines)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(ledger), os.O_CREAT | os.O_APPEND | os.O_WRONLY | nofollow | nonblock, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular ledger: {redact(str(ledger))}")
        orig_size = st.st_size
        os.fchmod(fd, 0o600)
        data = memoryview(blob)
        total = 0
        try:
            while total < len(data):
                written = os.write(fd, data[total:])
                if written <= 0:
                    raise OSError("short write to tasks ledger returned 0 bytes")
                total += written
            os.fsync(fd)
        except Exception:
            try:
                os.ftruncate(fd, orig_size)
                os.fsync(fd)
            except OSError:
                pass
            raise
    finally:
        os.close(fd)


def _append_event_unlocked(ledger: pathlib.Path, event: dict) -> None:
    _append_events_unlocked(ledger, [event])


def append_event(ledger: pathlib.Path, event: dict) -> None:
    with _ledger_lock(ledger):
        _append_event_unlocked(ledger, event)


def _fail_if_corrupt(diag: dict[str, list]) -> bool:
    if diag["corrupt_lines"]:
        first = diag["corrupt_lines"][0]
        print(
            f"error: refusing append to corrupt ledger ({len(diag['corrupt_lines'])} issue(s)): {first} "
            "| fix=inspect with 'pure-tasks.py check' and repair tail before retrying",
            file=sys.stderr,
        )
        return True
    return False


def _check_transition_allowed(event_name: str, from_status: str, target_status: str) -> str | None:
    spec = TASK_EVENTS.get(event_name)
    if spec is None:
        return f"unknown event '{event_name}'"
    allowed_from = spec.get("allowed_from") or []
    allowed_to = spec.get("allowed_to") or []
    if from_status not in allowed_from:
        return f"invalid task event '{event_name}' from state '{from_status}'"
    if target_status not in allowed_to:
        return f"invalid target state '{target_status}' for event '{event_name}'"
    if target_status not in TASK_TRANSITION_MATRIX.get(from_status, frozenset()):
        return f"invalid task transition: {from_status} -> {target_status}"
    return None


def _attach_optional_meta(ev: dict, args: argparse.Namespace) -> None:
    event_id = redact((getattr(args, "event_id", "") or "").strip())
    if event_id:
        ev["event_id"] = event_id


def _validate_cycle_free(tasks: dict[str, dict], tid: str, deps: list[str]) -> str | None:
    sim = {k: {"depends_on": list(v.get("depends_on") or [])} for k, v in tasks.items()}
    sim[tid] = {"depends_on": list(deps)}
    cycles = detect_cycles(sim)
    if tid in cycles:
        return f"dependency cycle detected involving '{tid}' (cycle set: {','.join(sorted(cycles))})"
    return None


def _resolve_now_or_error(raw: str | None) -> int | None:
    try:
        return parse_now_epoch(raw)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None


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


def _strip_internal(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if k not in ("lease_invalid", "retry_after_invalid")}


# --- CLI handlers ---


def cmd_add(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
        deps = parse_depends_on_args(args.depends_on, tid)
        src_msgs = parse_src_msg_args(args.src_msg, allow_empty=True)
    except ValueError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2
    title = redact((args.title or "").strip())
    if not title:
        print("error: --title must be non-empty", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    repo = redact((args.repo or "").strip())
    src_msg = src_msgs[0] if src_msgs else ""
    why = redact((args.why or "").strip())
    falsification = redact((args.falsification or "").strip())
    note = redact((args.note or "").strip())
    priority = args.priority

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid in tasks:
            cur_status = tasks[tid]["status"]
            print(
                f"error: task '{tid}' already exists (status={cur_status}) "
                "| fix=use 'set --id' to update or choose a new id",
                file=sys.stderr,
            )
            return 1
        if deps:
            cyc_err = _validate_cycle_free(tasks, tid, deps)
            if cyc_err:
                print(f"error: {cyc_err}", file=sys.stderr)
                return 2
        if args.status in WIP_ACTIVE_STATES:
            unmet = find_unmet_deps(tasks, deps)
            if unmet:
                print(
                    f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                    "| fix=use --status backlog or complete prerequisite task(s) with --evidence first",
                    file=sys.stderr,
                )
                return 2
            norm_repo = normalize_repo(repo)
            conflict = find_wip_conflict(tasks, norm_repo, tid)
            if conflict is not None:
                print(
                    f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}' "
                    "| fix=use --status backlog or close the active task first",
                    file=sys.stderr,
                )
                return 2
        ts_str = iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc))
        ev: dict = {
            "op": "add",
            "id": tid,
            "title": title,
            "status": args.status,
            "src_msg": src_msg,
            "src_msgs": src_msgs,
            "repo": repo,
            "priority": priority,
            "depends_on": deps or [],
            "ts": ts_str,
        }
        if why:
            ev["why"] = why
        if falsification:
            ev["falsification"] = falsification
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"ADDED {tid} status={args.status}")
    return 0


def cmd_set(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
        deps = parse_depends_on_args(args.depends_on, tid)
        req_srcs = parse_src_msg_args(args.src_msg, allow_empty=False) if args.src_msg is not None else None
    except ValueError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    status = args.status
    evidence = redact((args.evidence or "").strip())
    note = redact((args.note or "").strip())
    why = redact(args.why.strip()) if args.why is not None else None
    falsification = redact(args.falsification.strip()) if args.falsification is not None else None

    if status in EVIDENCE_REQUIRED_STATES and not evidence:
        print(
            f"error: status '{status}' requires non-empty --evidence "
            "| fix=pass --evidence '<sha|cmd|msg_id>'",
            file=sys.stderr,
        )
        return 2

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found | fix=run 'add --id {tid} --title ...' first", file=sys.stderr)
            return 1
        rec = tasks[tid]
        prev = rec["status"]
        if status != prev and status not in TASK_TRANSITION_MATRIX.get(prev, frozenset()):
            print(f"error: invalid task transition: {prev} -> {status}", file=sys.stderr)
            return 2
        if deps is not None:
            cyc_err = _validate_cycle_free(tasks, tid, deps)
            if cyc_err:
                print(f"error: {cyc_err}", file=sys.stderr)
                return 2
        if status in WIP_ACTIVE_STATES or status == "done":
            eff_deps = deps if deps is not None else rec.get("depends_on")
            unmet = find_unmet_deps(tasks, eff_deps)
            if unmet:
                print(
                    f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                    "| fix=complete prerequisite task(s) with --evidence first",
                    file=sys.stderr,
                )
                return 2
        if status in WIP_ACTIVE_STATES:
            norm_repo = normalize_repo(rec.get("repo"))
            conflict = find_wip_conflict(tasks, norm_repo, tid)
            if conflict is not None:
                print(
                    f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}' "
                    "| fix=use --status backlog or close the active task first",
                    file=sys.stderr,
                )
                return 2

        added_srcs: list[str] = []
        if req_srcs is not None:
            existing_srcs = list(rec.get("src_msgs") or [])
            existing_set = set(existing_srcs)
            added_srcs = [m for m in req_srcs if m not in existing_set]
            if len(existing_srcs) + len(added_srcs) > MAX_SRC_MSGS:
                print(
                    f"error: too many src_msgs for task '{tid}': "
                    f"{len(existing_srcs) + len(added_srcs)} > {MAX_SRC_MSGS}",
                    file=sys.stderr,
                )
                return 2

        ts_str = iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc))
        ev: dict = {"op": "set", "id": tid, "status": status, "ts": ts_str}
        if evidence:
            ev["evidence"] = evidence
        if note:
            ev["note"] = note
        if why is not None:
            ev["why"] = why
        if falsification is not None:
            ev["falsification"] = falsification
        if args.priority is not None:
            ev["priority"] = args.priority
        if deps is not None:
            ev["depends_on"] = deps
        if added_srcs:
            ev["src_msgs"] = added_srcs
        if prev in TERMINAL_STATES and status in ALLOWED_INITIAL_STATES:
            ev["evidence"] = ""
            ev["owner"] = None
            ev["lease_until"] = None
            ev["retry_after"] = None
            ev["attempts"] = 0
        elif prev == "blocked_owner" and status in ("backlog", "open"):
            ev["attempts"] = 0
            ev["retry_after"] = None
            if status != "open":
                ev["owner"] = None
                ev["lease_until"] = None
        elif status in TERMINAL_STATES or status == "blocked_owner":
            ev["owner"] = None
            ev["lease_until"] = None
            ev["retry_after"] = None
        elif status != "open":
            ev["owner"] = None
            ev["lease_until"] = None
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"SET {tid} status={status}")
    return 0


def _resolve_inbox_range_ids(inbox_path: pathlib.Path, since_raw: str, until_raw: str) -> list[str]:
    """Resolve an inclusive [--since, --until] message ID or RFC3339 range from inbox.jsonl."""
    try:
        raw = _read_ledger_bytes_strict(inbox_path)
    except FileNotFoundError as exc:
        raise ValueError(f"inbox not found: {redact(str(inbox_path))}") from exc
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception as exc:
        raise ValueError(f"cannot decode inbox: {redact(str(exc))}") from exc

    entries: list[tuple[str, float | None, int]] = []
    by_id: dict[str, tuple[float | None, int]] = {}
    lines = (text[:-1] if text.endswith("\n") else text).split("\n")
    for idx, line in enumerate(lines):
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        mid = _extract_inbox_msg_id(rec)
        if mid is None or mid in by_id:
            continue
        ep = _parse_inbox_ts_epoch(rec.get("ts"))
        by_id[mid] = (ep, idx)
        entries.append((mid, ep, idx))

    def _resolve_bound(raw_val: str, flag: str) -> tuple[str, float | None, int | None]:
        ts_ep = _parse_inbox_ts_epoch(raw_val)
        if ts_ep is not None:
            return ("ts", ts_ep, None)
        mid = normalize_src_msg_id(raw_val)
        hit = by_id.get(mid)
        if hit is None:
            raise ValueError(f"{flag} message id '{redact(mid)}' not found in inbox")
        return ("id", hit[0], hit[1])

    s_kind, s_ep, s_idx = _resolve_bound(since_raw, "--since")
    u_kind, u_ep, u_idx = _resolve_bound(until_raw, "--until")

    matched: list[tuple[float, int, str]] = []
    if s_kind == "id" and u_kind == "id" and (s_ep is None or u_ep is None):
        if s_idx is None or u_idx is None:
            raise ValueError("missing inbox index for --since/--until bounds")
        if s_idx > u_idx:
            raise ValueError("--since message occurs after --until message in inbox")
        for mid, _ep, idx in entries:
            if s_idx <= idx <= u_idx:
                matched.append((0.0, idx, mid))
    else:
        if s_ep is None or u_ep is None:
            raise ValueError("cannot compare --since/--until bounds without valid inbox timestamps")
        if s_ep > u_ep or (
            s_kind == "id" and u_kind == "id" and s_ep == u_ep and s_idx is not None and u_idx is not None and s_idx > u_idx
        ):
            raise ValueError("--since must be <= --until")
        for mid, ep, idx in entries:
            if ep is None:
                continue
            if ep < s_ep or ep > u_ep:
                continue
            if s_kind == "id" and s_idx is not None and ep == s_ep and idx < s_idx:
                continue
            if u_kind == "id" and u_idx is not None and ep == u_ep and idx > u_idx:
                continue
            matched.append((ep, idx, mid))

    matched.sort(key=lambda item: (item[0], item[1]))
    ids = [mid for _, _, mid in matched]
    if not ids:
        raise ValueError("no inbox messages matched --since/--until range")
    if len(ids) > MAX_SRC_MSGS:
        raise ValueError(f"range matched too many messages: {len(ids)} > {MAX_SRC_MSGS}")
    return ids


def cmd_link_msg(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    since_raw = (args.since or "").strip()
    until_raw = (args.until or "").strip()
    if bool(since_raw) != bool(until_raw):
        print("error: --since and --until must be provided together", file=sys.stderr)
        return 2
    if args.src_msg is None and not since_raw:
        print("error: provide --src-msg and/or --since + --until", file=sys.stderr)
        return 2

    try:
        tid = validate_id(args.id)
        explicit_ids = parse_src_msg_args(args.src_msg, allow_empty=False) if args.src_msg is not None else []
        range_ids: list[str] = []
        if since_raw:
            inbox_path = pathlib.Path(args.inbox).expanduser() if (args.inbox or "").strip() else DEFAULT_INBOX
            range_ids = _resolve_inbox_range_ids(inbox_path, since_raw, until_raw)
    except ValueError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2

    target_ids: list[str] = []
    seen_targets: set[str] = set()
    for mid in (*explicit_ids, *range_ids):
        if mid not in seen_targets:
            seen_targets.add(mid)
            target_ids.append(mid)
    if not target_ids:
        print("error: at least one valid message id is required", file=sys.stderr)
        return 2
    if len(target_ids) > MAX_SRC_MSGS:
        print(f"error: too many src_msgs: {len(target_ids)} > {MAX_SRC_MSGS}", file=sys.stderr)
        return 2

    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found | fix=run 'add --id {tid} --title ...' first", file=sys.stderr)
            return 1
        rec = tasks[tid]
        existing = list(rec.get("src_msgs") or [])
        existing_set = set(existing)
        added = [m for m in target_ids if m not in existing_set]
        merged = existing + added
        if len(merged) > MAX_SRC_MSGS:
            print(
                f"error: too many src_msgs for task '{tid}': {len(merged)} > {MAX_SRC_MSGS}",
                file=sys.stderr,
            )
            return 2
        if added or note:
            ev: dict = {
                "op": "set",
                "event": "link_msg",
                "id": tid,
                "src_msgs": added,
                "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
            }
            if note:
                ev["note"] = note
            _attach_optional_meta(ev, args)
            _append_event_unlocked(ledger, ev)

    if args.json:
        print(
            json.dumps(
                {"id": tid, "added": added, "src_msgs": merged, "total": len(merged)},
                ensure_ascii=False,
            )
        )
    else:
        print(f"LINKED {tid} added={len(added)} total={len(merged)}")
    return 0


def cmd_claim(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    owner = redact((args.owner or "").strip())
    if not owner:
        print("error: --owner must be non-empty", file=sys.stderr)
        return 2
    ttl = args.ttl
    if ttl < LEASE_TTL_MIN_S or ttl > LEASE_TTL_MAX_S:
        print(
            f"error: lease_ttl_s {ttl} out of bounds [{LEASE_TTL_MIN_S}, {LEASE_TTL_MAX_S}]",
            file=sys.stderr,
        )
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed("claim", rec["status"], "open")
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        unmet = find_unmet_deps(tasks, rec.get("depends_on"))
        if unmet:
            print(
                f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                "| fix=complete prerequisite task(s) with --evidence first",
                file=sys.stderr,
            )
            return 2
        norm_repo = normalize_repo(rec.get("repo"))
        conflict = find_wip_conflict(tasks, norm_repo, tid)
        if conflict is not None:
            print(f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'", file=sys.stderr)
            return 2
        cur_owner = rec.get("owner")
        cur_lease = rec.get("lease_until")
        if (
            rec["status"] == "open"
            and cur_owner
            and cur_owner != owner
            and cur_lease is not None
            and cur_lease > now_ep
        ):
            print(
                f"error: task '{tid}' already leased by '{cur_owner}' until {cur_lease}",
                file=sys.stderr,
            )
            return 2
        lease_until = now_ep + ttl
        ev: dict = {
            "op": "set",
            "event": "claim",
            "id": tid,
            "status": "open",
            "owner": owner,
            "lease_until": lease_until,
            "retry_after": None,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"CLAIMED {tid} owner={owner} lease_until={lease_until}")
    return 0


def cmd_promote(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed("promote", rec["status"], "open")
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        unmet = find_unmet_deps(tasks, rec.get("depends_on"))
        if unmet:
            print(
                f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                "| fix=complete prerequisite task(s) with --evidence first",
                file=sys.stderr,
            )
            return 2
        norm_repo = normalize_repo(rec.get("repo"))
        conflict = find_wip_conflict(tasks, norm_repo, tid)
        if conflict is not None:
            print(f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'", file=sys.stderr)
            return 2
        ev: dict = {
            "op": "set",
            "event": "promote",
            "id": tid,
            "status": "open",
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"PROMOTED {tid} status=open")
    return 0


def cmd_submit_review(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed("submit_review", rec["status"], "review")
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        unmet = find_unmet_deps(tasks, rec.get("depends_on"))
        if unmet:
            print(
                f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                "| fix=complete prerequisite task(s) with --evidence first",
                file=sys.stderr,
            )
            return 2
        norm_repo = normalize_repo(rec.get("repo"))
        conflict = find_wip_conflict(tasks, norm_repo, tid)
        if conflict is not None:
            print(f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'", file=sys.stderr)
            return 2
        ev: dict = {
            "op": "set",
            "event": "submit_review",
            "id": tid,
            "status": "review",
            "owner": None,
            "lease_until": None,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"REVIEW {tid} status=review")
    return 0


def _cmd_terminal_event(args: argparse.Namespace, event_name: str, target_status: str, label: str) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    evidence = redact((args.evidence or "").strip())
    if not evidence:
        print(
            f"error: event '{event_name}' requires non-empty --evidence "
            "| fix=pass --evidence '<sha|cmd|pr|msg_id>'",
            file=sys.stderr,
        )
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed(event_name, rec["status"], target_status)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        if target_status == "done":
            unmet = find_unmet_deps(tasks, rec.get("depends_on"))
            if unmet:
                print(
                    f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                    "| fix=complete prerequisite task(s) with --evidence first",
                    file=sys.stderr,
                )
                return 2
        ev: dict = {
            "op": "set",
            "event": event_name,
            "id": tid,
            "status": target_status,
            "evidence": evidence,
            "owner": None,
            "lease_until": None,
            "retry_after": None,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"{label} {tid} status={target_status}")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    return _cmd_terminal_event(args, "approve", "done", "APPROVED")


def cmd_complete(args: argparse.Namespace) -> int:
    return _cmd_terminal_event(args, "complete", "done", "COMPLETED")


def cmd_drop(args: argparse.Namespace) -> int:
    return _cmd_terminal_event(args, "drop", "dropped", "DROPPED")


def cmd_reject(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    reason = redact((args.reason or "").strip())
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        next_attempts = min(int(rec.get("attempts") or 0) + 1, 0xFFFFFFFF)
        target = "blocked_owner" if next_attempts >= MAX_ATTEMPTS else "backlog"
        err = _check_transition_allowed("reject", rec["status"], target)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        rejected = list(rec.get("rejected") or [])
        if reason:
            _push_rejected_capped(rejected, reason)
        retry_after = None if target == "blocked_owner" else now_ep + compute_backoff_s(next_attempts)
        ev: dict = {
            "op": "set",
            "event": "reject",
            "id": tid,
            "status": target,
            "attempts": next_attempts,
            "owner": None,
            "lease_until": None,
            "retry_after": retry_after,
            "rejected": rejected,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"REJECTED {tid} status={target} attempts={next_attempts}")
    return 0


def cmd_block_owner(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    reason = redact((args.reason or "").strip())
    note = redact((args.note or "").strip()) or reason

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed("block_owner", rec["status"], "blocked_owner")
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        ev: dict = {
            "op": "set",
            "event": "block_owner",
            "id": tid,
            "status": "blocked_owner",
            "owner": None,
            "lease_until": None,
            "retry_after": None,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"BLOCKED_OWNER {tid} status=blocked_owner")
    return 0


def cmd_unblock(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    target = args.to
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed("unblock", rec["status"], target)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        if target in WIP_ACTIVE_STATES:
            unmet = find_unmet_deps(tasks, rec.get("depends_on"))
            if unmet:
                print(
                    f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                    "| fix=complete prerequisite task(s) with --evidence first",
                    file=sys.stderr,
                )
                return 2
            norm_repo = normalize_repo(rec.get("repo"))
            conflict = find_wip_conflict(tasks, norm_repo, tid)
            if conflict is not None:
                print(f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'", file=sys.stderr)
                return 2
        ev: dict = {
            "op": "set",
            "event": "unblock",
            "id": tid,
            "status": target,
            "attempts": 0,
            "retry_after": None,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"UNBLOCKED {tid} status={target}")
    return 0


def cmd_reopen(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    target = args.to
    reason = redact((args.reason or "").strip())
    note = redact((args.note or "").strip()) or reason

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        err = _check_transition_allowed("reopen", rec["status"], target)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        if target in WIP_ACTIVE_STATES:
            unmet = find_unmet_deps(tasks, rec.get("depends_on"))
            if unmet:
                print(
                    f"error: unmet dependencies for '{tid}': {','.join(unmet)} "
                    "| fix=complete prerequisite task(s) with --evidence first",
                    file=sys.stderr,
                )
                return 2
            norm_repo = normalize_repo(rec.get("repo"))
            conflict = find_wip_conflict(tasks, norm_repo, tid)
            if conflict is not None:
                print(f"error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'", file=sys.stderr)
                return 2
        ev: dict = {
            "op": "set",
            "event": "reopen",
            "id": tid,
            "status": target,
            "evidence": "",
            "owner": None,
            "lease_until": None,
            "retry_after": None,
            "attempts": 0,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"REOPENED {tid} status={target}")
    return 0


def cmd_expire_lease(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        tid = validate_id(args.id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    note = redact((args.note or "").strip())

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        if tid not in tasks:
            print(f"error: task '{tid}' not found", file=sys.stderr)
            return 1
        rec = tasks[tid]
        if rec["status"] != "open":
            print(f"error: invalid task event 'expire_lease' from state '{rec['status']}'", file=sys.stderr)
            return 2
        lease_until = rec.get("lease_until")
        if lease_until is None:
            print(f"error: task '{tid}' has no active lease", file=sys.stderr)
            return 2
        if now_ep < lease_until:
            print(f"error: lease not expired: lease_until={lease_until} > now={now_ep}", file=sys.stderr)
            return 2
        next_attempts = min(int(rec.get("attempts") or 0) + 1, 0xFFFFFFFF)
        target = "blocked_owner" if next_attempts >= MAX_ATTEMPTS else "backlog"
        retry_after = None if target == "blocked_owner" else now_ep + compute_backoff_s(next_attempts)
        ev: dict = {
            "op": "set",
            "event": "expire_lease",
            "id": tid,
            "status": target,
            "attempts": next_attempts,
            "owner": None,
            "lease_until": None,
            "retry_after": retry_after,
            "ts": iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)),
        }
        if note:
            ev["note"] = note
        _attach_optional_meta(ev, args)
        _append_event_unlocked(ledger, ev)
    print(f"LEASE_EXPIRED {tid} status={target} attempts={next_attempts}")
    return 0


def cmd_next(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    tasks, _ = replay_ledger_detailed(ledger)
    dec = pick_next_ready(tasks, now_ep, repo_filter=args.repo)
    next_id = dec["next_ready"]
    payload = {
        "next_ready": next_id,
        "task": _strip_internal(tasks[next_id]) if next_id and next_id in tasks else None,
        "derived": dec["derived"],
        "wip_locked_repos": dec["wip_locked_repos"],
        "cycles": dec["cycles"],
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False))
        return 0
    if not next_id:
        print("NEXT NONE")
        return 0
    rec = tasks[next_id]
    print(f"NEXT {next_id} priority={rec['priority']} repo={normalize_repo(rec.get('repo'))} title={rec['title']}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    tasks, _ = replay_ledger_detailed(ledger)
    now = utc_now()
    show_all = bool(args.all)
    rows = []
    for rec in tasks.values():
        if not show_all and rec["status"] in TERMINAL_STATES:
            continue
        item = _strip_internal(rec)
        ah = age_hours(rec.get("updated_ts") or rec.get("created_ts") or "", now)
        item["age_hours"] = round(ah, 2) if ah is not None else None
        rows.append(item)

    status_rank = {
        "open": 0,
        "review": 1,
        "backlog": 2,
        "blocked_owner": 3,
        "done": 4,
        "dropped": 5,
    }
    rows.sort(
        key=lambda r: (
            status_rank.get(r["status"], 9),
            PRIORITIES.get(str(r.get("priority") or TASK_DEFAULT_PRIORITY), 9),
            r["created_ts"],
            r["id"],
        )
    )

    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("TASKS (none)")
        return 0
    for r in rows:
        age_s = fmt_age(r["age_hours"])
        repo_s = f" [{r['repo']}]" if r.get("repo") else ""
        src_list = r.get("src_msgs") or ([r["src_msg"]] if r.get("src_msg") else [])
        src_s = f" src={','.join(src_list)}" if src_list else ""
        ev_s = f" evidence={r['evidence']}" if r.get("evidence") else ""
        prio_s = f" ({r['priority']})" if r.get("priority") and r["priority"] != TASK_DEFAULT_PRIORITY else ""
        print(f"- {r['status']} ({age_s}){prio_s} {r['id']}{repo_s}: {r['title']}{src_s}{ev_s}")
    print(f"TOTAL {len(rows)}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    now = dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc)
    tasks, diag = replay_ledger_detailed(ledger)
    stale_open: list[dict] = []
    backlog_count = 0
    blocked_count = 0
    open_count = 0
    review_count = 0
    wip_by_repo: dict[str, list[str]] = {}
    missing_src: list[str] = []
    expired_leases: list[dict] = []
    clock_skew: list[str] = list(diag["clock_skew"])
    corrupt_lines: list[str] = list(diag["corrupt_lines"])
    illegal_transitions: list[str] = list(diag["illegal_transitions"])
    missing_evidence: list[str] = list(diag["missing_evidence"])

    inbox_ids: set[str] = set()
    inbox_checked = False
    if args.inbox:
        ip = pathlib.Path(args.inbox).expanduser()
        try:
            raw_inbox = _read_ledger_bytes_strict(ip)
        except FileNotFoundError:
            raw_inbox = None
        except ValueError as exc:
            corrupt_lines.append(redact(f"inbox error: {exc}"))
            raw_inbox = None
        if raw_inbox is not None:
            inbox_text = raw_inbox.decode("utf-8", errors="ignore")
            inbox_lines = (inbox_text[:-1] if inbox_text.endswith("\n") else inbox_text).split("\n")
            for ln in inbox_lines:
                s = ln.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except json.JSONDecodeError:
                    continue
                mid = _extract_inbox_msg_id(rec)
                if mid is not None:
                    inbox_ids.add(mid)
            inbox_checked = True

    for tid in sorted(tasks):
        rec = tasks[tid]
        st = rec["status"]
        if st == "blocked_owner":
            blocked_count += 1
        elif st == "backlog":
            backlog_count += 1
        elif st == "review":
            review_count += 1
            wip_by_repo.setdefault(normalize_repo(rec.get("repo")), []).append(tid)
        elif st == "open":
            open_count += 1
            wip_by_repo.setdefault(normalize_repo(rec.get("repo")), []).append(tid)
            ah = age_hours(rec.get("updated_ts") or rec.get("created_ts") or "", now)
            if ah is not None and ah >= args.stale_hours:
                stale_open.append({"id": tid, "age_hours": round(ah, 2), "title": rec["title"]})
        elif st in EVIDENCE_REQUIRED_STATES:
            if not str(rec.get("evidence") or "").strip():
                entry = f"{tid}:{st}"
                if entry not in missing_evidence:
                    missing_evidence.append(entry)

        if st not in TERMINAL_STATES and inbox_checked:
            for mid in rec.get("src_msgs") or []:
                if mid not in inbox_ids:
                    missing_src.append(f"{tid}:{mid}")

        lease_until = rec.get("lease_until")
        if lease_until is not None:
            if lease_until > now_ep + LEASE_TTL_MAX_S:
                clock_skew.append(f"{tid}:lease_until={lease_until} exceeds max TTL horizon")
            elif st == "open" and lease_until <= now_ep:
                expired_leases.append({"id": tid, "owner": rec.get("owner"), "lease_until": lease_until})

        retry_after = rec.get("retry_after")
        if retry_after is not None and retry_after > now_ep + BACKOFF_MAX_S:
            clock_skew.append(f"{tid}:retry_after={retry_after} exceeds max backoff horizon")

    wip_violations = [
        {"repo": repo_name, "ids": sorted(ids)}
        for repo_name, ids in sorted(wip_by_repo.items())
        if len(ids) > 1
    ]
    dep_cycles = sorted(detect_cycles(tasks))

    ok = (
        len(stale_open) == 0
        and len(missing_src) == 0
        and len(missing_evidence) == 0
        and len(wip_violations) == 0
        and len(dep_cycles) == 0
        and len(corrupt_lines) == 0
        and len(expired_leases) == 0
        and len(clock_skew) == 0
        and len(illegal_transitions) == 0
    )
    summary = {
        "ok": ok,
        "open": open_count,
        "review": review_count,
        "backlog": backlog_count,
        "blocked_owner": blocked_count,
        "stale_hours_threshold": args.stale_hours,
        "stale_open": stale_open,
        "inbox_checked": inbox_checked,
        "missing_src_msg": missing_src,
        "missing_evidence": missing_evidence,
        "wip_violations": wip_violations,
        "dep_cycles": dep_cycles,
        "corrupt_lines": corrupt_lines,
        "expired_leases": expired_leases,
        "clock_skew": clock_skew,
        "illegal_transitions": illegal_transitions,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    else:
        tag = "PASS" if ok else "FAIL"
        print(
            f"TASKS_CHECK {tag} open={open_count} review={review_count} backlog={backlog_count} "
            f"blocked_owner={blocked_count} stale_open={len(stale_open)} missing_src={len(missing_src)} "
            f"missing_evidence={len(missing_evidence)} wip_violations={len(wip_violations)} "
            f"dep_cycles={len(dep_cycles)} corrupt_lines={len(corrupt_lines)} "
            f"expired_leases={len(expired_leases)} clock_skew={len(clock_skew)} "
            f"illegal_transitions={len(illegal_transitions)}"
        )
        for item in stale_open:
            print(f"  STALE {item['id']} ({item['age_hours']}h): {item['title']}")
        for m in missing_src:
            print(f"  MISSING_SRC {m}")
        for me in missing_evidence:
            print(f"  MISSING_EVIDENCE {me}")
        for v in wip_violations:
            print(f"  WIP_VIOLATION {v['repo']}: {','.join(v['ids'])}")
        for c in dep_cycles:
            print(f"  DEP_CYCLE {c}")
        for cl in corrupt_lines:
            print(f"  CORRUPT_LINE {cl}")
        for el in expired_leases:
            print(f"  EXPIRED_LEASE {el['id']} owner={el.get('owner')} lease_until={el['lease_until']}")
        for cs in clock_skew:
            print(f"  CLOCK_SKEW {cs}")
        for it in illegal_transitions:
            print(f"  ILLEGAL_TRANSITION {it}")
    return 0 if ok else 1


def _build_home_redact_re() -> re.Pattern[str] | None:
    home_str = str(pathlib.Path.home()).rstrip("/")
    if not home_str:
        return None
    return re.compile(re.escape(home_str) + r"(?=$|[/\\:\s\"'`,;)\]}>])")


def _sanitize_value(val: object, *, home_re: re.Pattern[str] | None = None) -> object:
    if isinstance(val, str):
        out = redact(val)
        if home_re is not None:
            out = home_re.sub("~", out)
        return out
    if isinstance(val, list):
        return [_sanitize_value(item, home_re=home_re) for item in val]
    if isinstance(val, dict):
        return {k: _sanitize_value(v, home_re=home_re) for k, v in val.items()}
    return val


def _scan_value_for_leak(val: object, *, home_re: re.Pattern[str] | None) -> str | None:
    if isinstance(val, str):
        if _PEM_BEGIN_RE.search(val):
            return "truncated_pem_header"
        if redact(val) != val:
            return "unredacted_secret_or_ip"
        if home_re is not None and home_re.search(val):
            return "unredacted_home_path"
        return None
    if isinstance(val, list):
        for item in val:
            found = _scan_value_for_leak(item, home_re=home_re)
            if found is not None:
                return found
        return None
    if isinstance(val, dict):
        for k, v in val.items():
            found = _scan_value_for_leak(k, home_re=home_re)
            if found is not None:
                return found
            found = _scan_value_for_leak(v, home_re=home_re)
            if found is not None:
                return found
        return None
    return None


def _find_mirror_leak(serialized: str, *, home_re: re.Pattern[str] | None = None) -> str | None:
    if _PEM_BEGIN_RE.search(serialized):
        return "truncated_pem_header"
    if not serialized:
        return None
    for line in (serialized[:-1] if serialized.endswith("\n") else serialized).split("\n"):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(
                s,
                object_pairs_hook=_no_dup_keys_hook,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, ValueError):
            return "invalid_serialized_jsonl"
        found = _scan_value_for_leak(obj, home_re=home_re)
        if found is not None:
            return found
    return None


def _validate_dst_path(dst: pathlib.Path) -> None:
    if dst.name in ("", ".", ".."):
        raise OSError(errno.EINVAL, f"invalid mirror destination filename: {redact(str(dst))}")
    _ensure_regular_or_absent(dst)
    cur = dst.parent
    while True:
        try:
            pst = os.lstat(str(cur))
            break
        except FileNotFoundError:
            if cur == cur.parent:
                return
            cur = cur.parent
    if stat.S_ISLNK(pst.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink parent directory: {redact(str(cur))}")
    if not stat.S_ISDIR(pst.st_mode):
        raise OSError(errno.ENOTDIR, f"mirror parent path is not a directory: {redact(str(cur))}")


def _sha256_regular_file(path: pathlib.Path) -> str | None:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | nofollow | nonblock)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular destination: {redact(str(path))}")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as f:
            fd = -1
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_0600(dst: pathlib.Path, data: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    _validate_dst_path(dst)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    tmp_name = f".{dst.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = dst.parent / tmp_name
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow, 0o600)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("short write to mirror temp file returned 0 bytes")
            total += written
        os.fsync(fd)
        os.close(fd)
        fd = -1
        _validate_dst_path(dst)
        os.replace(str(tmp_path), str(dst))
        replaced = True
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(str(tmp_path))
            except OSError:
                pass
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dir_fd = -1
    try:
        dir_fd = os.open(str(dst.parent), dir_flags)
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)


def _resolve_git_mirror_target(dst: pathlib.Path, repo_dir_arg: str | None) -> tuple[pathlib.Path, str]:
    if ".." in dst.parts:
        raise ValueError(f"--dst must not contain '..' segments with --commit: {redact(str(dst))}")
    dst_abs = pathlib.Path(os.path.abspath(str(dst)))
    if repo_dir_arg and repo_dir_arg.strip():
        raw_repo = pathlib.Path(repo_dir_arg).expanduser()
        if ".." in raw_repo.parts:
            raise ValueError(f"--repo-dir must not contain '..' segments: {redact(str(raw_repo))}")
        repo_abs = pathlib.Path(os.path.abspath(str(raw_repo)))
    else:
        repo_abs = None
        cur = dst_abs.parent
        while True:
            if (cur / ".git").exists():
                repo_abs = cur
                break
            if cur == cur.parent:
                break
            cur = cur.parent
        if repo_abs is None:
            raise ValueError("cannot locate git repo containing --dst (missing .git)")

    st = os.lstat(str(repo_abs))
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink repo-dir: {redact(str(repo_abs))}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"--repo-dir is not a directory: {redact(str(repo_abs))}")
    if not (repo_abs / ".git").exists():
        raise ValueError(f"--repo-dir does not contain .git: {redact(str(repo_abs))}")

    repo_real = repo_abs.resolve(strict=True)
    # Validate raw dst against repo_real BEFORE relying on lexical relative_to.
    dst_parent_real = dst.parent.resolve(strict=False)
    try:
        dst_parent_real.relative_to(repo_real)
    except ValueError as exc:
        raise ValueError(f"--dst escapes --repo-dir after symlink resolution: {redact(str(dst))}") from exc
    if os.path.lexists(str(dst)):
        dst_real = dst.resolve(strict=False)
        try:
            dst_real.relative_to(repo_real)
        except ValueError as exc:
            raise ValueError(f"--dst escapes --repo-dir after symlink resolution: {redact(str(dst))}") from exc

    try:
        rel_path = dst_abs.relative_to(repo_abs)
    except ValueError as exc:
        raise ValueError(f"--dst escapes --repo-dir: {redact(str(dst_abs))}") from exc
    if not rel_path.parts or ".." in rel_path.parts:
        raise ValueError(f"--dst escapes --repo-dir: {redact(str(dst_abs))}")
    if ".git" in rel_path.parts:
        raise ValueError(f"--dst must not target .git directory: {redact(str(dst_abs))}")

    cur = repo_abs
    for part in rel_path.parts:
        cur = cur / part
        try:
            cst = os.lstat(str(cur))
        except FileNotFoundError:
            break
        if stat.S_ISLNK(cst.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink path inside repo-dir: {redact(str(cur))}")

    return repo_real, rel_path.as_posix()


def _git_commit_mirror(repo_dir: pathlib.Path, rel: str, sha12: str) -> bool:
    add_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "add", "--", rel],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if add_proc.returncode != 0:
        detail = redact((add_proc.stderr or add_proc.stdout).strip())
        raise RuntimeError(f"git add failed (rc={add_proc.returncode}): {detail}")
    diff_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", "--cached", "--quiet", "--", rel],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if diff_proc.returncode == 0:
        return False
    if diff_proc.returncode != 1:
        detail = redact((diff_proc.stderr or diff_proc.stdout).strip())
        raise RuntimeError(f"git diff --cached failed (rc={diff_proc.returncode}): {detail}")
    commit_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", f"chore(tasks): mirror snapshot {sha12}", "--", rel],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if commit_proc.returncode != 0:
        detail = redact((commit_proc.stderr or commit_proc.stdout).strip())
        raise RuntimeError(f"git commit failed (rc={commit_proc.returncode}): {detail}")
    return True


def _emit_mirror_result(
    *,
    as_json: bool,
    ok: bool,
    check_only: bool,
    changed: bool,
    lines: int,
    sha256: str,
    committed: bool,
    dst: pathlib.Path,
    redact_home: bool,
    home_re: re.Pattern[str] | None,
) -> None:
    sha12 = sha256[:12]
    if as_json:
        dst_out = redact(str(dst))
        if home_re is not None:
            dst_out = home_re.sub("~", dst_out)
        print(
            json.dumps(
                {
                    "ok": ok,
                    "check_only": check_only,
                    "changed": changed,
                    "lines": lines,
                    "sha256": sha256,
                    "sha256_short": sha12,
                    "committed": committed,
                    "dst": dst_out,
                    "redact_home": redact_home,
                },
                ensure_ascii=False,
            )
        )
        return
    tag = "MIRROR_DRIFT" if (check_only and changed) else "MIRROR_OK"
    changed_s = "true" if changed else "false"
    committed_s = "true" if committed else "false"
    print(f"{tag} changed={changed_s} lines={lines} sha256={sha12} committed={committed_s}")


def cmd_mirror(args: argparse.Namespace) -> int:
    if args.check_only and args.commit:
        print("error: --check-only and --commit are mutually exclusive", file=sys.stderr)
        return 2
    ledger = resolve_ledger(args.ledger)
    dst = pathlib.Path(args.dst).expanduser()
    _validate_dst_path(dst)

    repo_dir: pathlib.Path | None = None
    rel_dst = ""
    if args.commit:
        try:
            repo_dir, rel_dst = _resolve_git_mirror_target(dst, args.repo_dir)
        except ValueError as exc:
            print(f"error: {redact(str(exc))}", file=sys.stderr)
            return 2
        dst = repo_dir / rel_dst
        _validate_dst_path(dst)

    try:
        raw = _read_ledger_bytes_strict(ledger)
    except FileNotFoundError:
        print(f"error: ledger not found: {redact(str(ledger))}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2

    _, diag = _replay_ledger_bytes(raw)
    if _fail_if_corrupt(diag):
        return 2

    home_re = _build_home_redact_re() if args.redact_home else None
    text = raw.decode("utf-8")
    raw_lines = (text[:-1] if text.endswith("\n") else text).split("\n")
    sanitized_lines: list[str] = []
    for line in raw_lines:
        s = line.strip()
        if not s:
            continue
        ev = json.loads(
            s,
            object_pairs_hook=_no_dup_keys_hook,
            parse_constant=_reject_json_constant,
        )
        san_ev = _sanitize_value(ev, home_re=home_re)
        sanitized_lines.append(json.dumps(san_ev, ensure_ascii=False, separators=(",", ":")))

    serialized = ("\n".join(sanitized_lines) + "\n") if sanitized_lines else ""
    leak = _find_mirror_leak(serialized, home_re=home_re)
    if leak is not None:
        print(
            f"error: mirror post-scan aborted ({leak}); destination was not modified",
            file=sys.stderr,
        )
        return 2

    data = serialized.encode("utf-8")
    sha256 = hashlib.sha256(data).hexdigest()
    existing_sha = _sha256_regular_file(dst)
    changed = existing_sha != sha256

    if args.check_only:
        _emit_mirror_result(
            as_json=args.json,
            ok=not changed,
            check_only=True,
            changed=changed,
            lines=len(sanitized_lines),
            sha256=sha256,
            committed=False,
            dst=dst,
            redact_home=bool(args.redact_home),
            home_re=home_re,
        )
        return 1 if changed else 0

    committed = False
    if changed:
        _atomic_write_0600(dst, data)
        if args.commit and repo_dir is not None:
            try:
                committed = _git_commit_mirror(repo_dir, rel_dst, sha256[:12])
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                print(f"error: {redact(str(exc))}", file=sys.stderr)
                return 2

    _emit_mirror_result(
        as_json=args.json,
        ok=True,
        check_only=False,
        changed=changed,
        lines=len(sanitized_lines),
        sha256=sha256,
        committed=committed,
        dst=dst,
        redact_home=bool(args.redact_home),
        home_re=home_re,
    )
    return 0


def _count_ledger_lines(ledger: pathlib.Path) -> int:
    try:
        raw = _read_ledger_bytes_strict(ledger)
    except FileNotFoundError:
        return 0
    if not raw:
        return 0
    return raw.count(b"\n") + (0 if raw.endswith(b"\n") else 1)


def _parse_wave_specs(raw_waves: list[str] | None) -> list[tuple[str, str]]:
    if not raw_waves or len(raw_waves) < 2:
        raise ValueError("plan-waves requires at least 2 --wave entries")
    if len(raw_waves) > 26:
        raise ValueError(f"too many waves: {len(raw_waves)} > 26")
    parsed: list[tuple[str, str]] = []
    for idx, raw in enumerate(raw_waves, start=1):
        s = str(raw or "")
        if "::" not in s:
            raise ValueError(f"malformed --wave #{idx} (expected '<title>::<why>')")
        raw_title, raw_why = s.split("::", 1)
        title = redact(raw_title.strip())
        why = redact(raw_why.strip())
        if not title or not why:
            raise ValueError(f"--wave #{idx} must have non-empty title and why")
        parsed.append((title, why))
    return parsed


def cmd_plan_waves(args: argparse.Namespace) -> int:
    ledger = resolve_ledger(args.ledger)
    try:
        prefix = validate_id(args.prefix)
        if redact(prefix) != prefix:
            raise ValueError("prefix contains sensitive token or private IP")
        wave_specs = _parse_wave_specs(args.wave)
        src_msgs = parse_src_msg_args(args.src_msg, allow_empty=False) if args.src_msg is not None else []
        wave_ids: list[str] = []
        for idx in range(len(wave_specs)):
            label = chr(ord("a") + idx)
            wave_ids.append(validate_id(f"{prefix}-wave-{label}"))
    except ValueError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2

    now_ep = _resolve_now_or_error(args.now)
    if now_ep is None:
        return 2
    repo = redact((args.repo or "").strip())
    norm_repo = normalize_repo(repo)
    src_msg = src_msgs[0] if src_msgs else ""
    falsification = redact((args.falsification or "").strip())
    note = redact((args.note or "").strip())
    priority = args.priority
    base_event_id = redact((getattr(args, "event_id", "") or "").strip())
    ts_str = iso_utc(dt.datetime.fromtimestamp(now_ep, tz=dt.timezone.utc))

    with _ledger_lock(ledger):
        tasks, diag = replay_ledger_detailed(ledger)
        if _fail_if_corrupt(diag):
            return 2
        collisions = [wid for wid in wave_ids if wid in tasks]
        if collisions:
            print(
                f"error: wave id collision ({','.join(collisions)}); aborted atomically with zero writes "
                "| fix=choose a unique --prefix",
                file=sys.stderr,
            )
            return 1

        existing_wip = find_wip_conflict(tasks, norm_repo, "")
        first_status = "backlog" if (args.backlog_all or existing_wip is not None) else "open"

        events: list[dict] = []
        summary_waves: list[dict] = []
        for idx, (wid, (title, why)) in enumerate(zip(wave_ids, wave_specs)):
            status = first_status if idx == 0 else "backlog"
            deps = [] if idx == 0 else [wave_ids[idx - 1]]
            ev: dict = {
                "op": "add",
                "id": wid,
                "title": title,
                "status": status,
                "src_msg": src_msg,
                "src_msgs": src_msgs,
                "repo": repo,
                "priority": priority,
                "depends_on": deps,
                "why": why,
                "ts": ts_str,
            }
            if falsification:
                ev["falsification"] = falsification
            if note:
                ev["note"] = note
            if base_event_id:
                ev["event_id"] = f"{base_event_id}-w{idx + 1}"
            events.append(ev)
            summary_waves.append(
                {
                    "id": wid,
                    "status": status,
                    "depends_on": deps,
                    "title": title,
                    "why": why,
                }
            )

        existing_lines = _count_ledger_lines(ledger)
        if existing_lines + len(events) > MAX_LEDGER_LINES:
            print(f"error: ledger line limit exceeded (max={MAX_LEDGER_LINES})", file=sys.stderr)
            return 2
        try:
            _append_events_unlocked(ledger, events)
        except ValueError as exc:
            print(f"error: {redact(str(exc))}", file=sys.stderr)
            return 2

    if args.json:
        print(
            json.dumps(
                {
                    "prefix": prefix,
                    "repo": repo,
                    "norm_repo": norm_repo,
                    "wip_conflict": existing_wip,
                    "waves": summary_waves,
                },
                ensure_ascii=False,
            )
        )
    else:
        print(
            f"PLANNED_WAVES prefix={prefix} repo={norm_repo} count={len(summary_waves)} "
            f"first_status={first_status}"
        )
        for w in summary_waves:
            dep_s = ",".join(w["depends_on"]) if w["depends_on"] else "-"
            print(f"  - {w['id']} status={w['status']} depends_on={dep_s}: {w['title']}")
    return 0


def _add_common_event_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--id", required=True)
    p.add_argument("--note", default="")
    p.add_argument("--event-id", default="")
    p.add_argument("--now", default=None, help="Override UTC wall clock (epoch seconds or RFC3339)")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ledger", help="Override ledger JSONL path (default: ~/.local/share/chief/tasks.jsonl)")

    parser = argparse.ArgumentParser(
        description="Append-only task commitment ledger (zero-dep stdlib, FSM v1)",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", parents=[common], help="Append a new task commitment")
    p_add.add_argument("--id", required=True)
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--src-msg", action="append", default=None)
    p_add.add_argument("--repo", default="")
    p_add.add_argument("--status", choices=ALLOWED_INITIAL_STATES, default="open")
    p_add.add_argument("--priority", choices=PRIORITY_CHOICES, default=TASK_DEFAULT_PRIORITY)
    p_add.add_argument("--depends-on", action="append", default=None)
    p_add.add_argument("--why", default="")
    p_add.add_argument("--falsification", default="")
    p_add.add_argument("--note", default="")
    p_add.add_argument("--event-id", default="")
    p_add.add_argument("--now", default=None)
    p_add.set_defaults(func=cmd_add)

    p_plan = sub.add_parser(
        "plan-waves",
        parents=[common],
        help="Atomically create an ordered dependency-linked wave chain (<prefix>-wave-a, b, c, ...)",
    )
    p_plan.add_argument("--prefix", required=True, help="Wave ID prefix (<prefix>-wave-a, b, ...)")
    p_plan.add_argument("--repo", default="", help="Target repository name (normalized for WIP=1)")
    p_plan.add_argument("--src-msg", action="append", default=None, help="Source message ID(s)")
    p_plan.add_argument("--priority", choices=PRIORITY_CHOICES, default=TASK_DEFAULT_PRIORITY)
    p_plan.add_argument(
        "--wave",
        action="append",
        required=True,
        help="Wave spec in '<title>::<why>' format (repeat >= 2 times)",
    )
    p_plan.add_argument(
        "--backlog-all",
        action="store_true",
        help="Start Wave A in backlog even when the repo has 0 active tasks",
    )
    p_plan.add_argument("--falsification", default="")
    p_plan.add_argument("--note", default="")
    p_plan.add_argument("--event-id", default="")
    p_plan.add_argument("--now", default=None)
    p_plan.add_argument("--json", action="store_true")
    p_plan.set_defaults(func=cmd_plan_waves)

    p_set = sub.add_parser("set", parents=[common], help="Update task status (done/dropped require --evidence)")
    p_set.add_argument("--id", required=True)
    p_set.add_argument("--status", choices=TASK_STATES, required=True)
    p_set.add_argument("--src-msg", action="append", default=None)
    p_set.add_argument("--evidence", default="")
    p_set.add_argument("--note", default="")
    p_set.add_argument("--priority", choices=PRIORITY_CHOICES, default=None)
    p_set.add_argument("--depends-on", action="append", default=None)
    p_set.add_argument("--why", default=None)
    p_set.add_argument("--falsification", default=None)
    p_set.add_argument("--event-id", default="")
    p_set.add_argument("--now", default=None)
    p_set.set_defaults(func=cmd_set)

    p_link = sub.add_parser(
        "link-msg",
        parents=[common],
        help="Attach additional source message IDs (or an inclusive inbox range) to an existing task",
    )
    p_link.add_argument("--id", required=True)
    p_link.add_argument("--src-msg", action="append", default=None)
    p_link.add_argument("--since", default="", help="Inclusive start message ID or RFC3339 timestamp in --inbox")
    p_link.add_argument("--until", default="", help="Inclusive end message ID or RFC3339 timestamp in --inbox")
    p_link.add_argument("--inbox", default="", help="Override inbox JSONL path for --since/--until resolution")
    p_link.add_argument("--note", default="")
    p_link.add_argument("--event-id", default="")
    p_link.add_argument("--now", default=None)
    p_link.add_argument("--json", action="store_true")
    p_link.set_defaults(func=cmd_link_msg)

    p_claim = sub.add_parser("claim", parents=[common], help="Claim a task with an expiring lease")
    _add_common_event_args(p_claim)
    p_claim.add_argument("--owner", required=True)
    p_claim.add_argument("--ttl", type=int, default=LEASE_TTL_DEFAULT_S)
    p_claim.set_defaults(func=cmd_claim)

    p_promo = sub.add_parser("promote", parents=[common], help="Promote a backlog task to open")
    _add_common_event_args(p_promo)
    p_promo.set_defaults(func=cmd_promote)

    p_subrev = sub.add_parser("submit-review", parents=[common], help="Move an open task into review")
    _add_common_event_args(p_subrev)
    p_subrev.set_defaults(func=cmd_submit_review)

    p_app = sub.add_parser("approve", parents=[common], help="Approve a task in review (requires --evidence)")
    _add_common_event_args(p_app)
    p_app.add_argument("--evidence", default="")
    p_app.set_defaults(func=cmd_approve)

    p_rej = sub.add_parser("reject", parents=[common], help="Reject a task in review (backoff -> blocked_owner)")
    _add_common_event_args(p_rej)
    p_rej.add_argument("--reason", default="")
    p_rej.set_defaults(func=cmd_reject)

    p_blk = sub.add_parser("block-owner", parents=[common], help="Block task awaiting owner decision")
    _add_common_event_args(p_blk)
    p_blk.add_argument("--reason", default="")
    p_blk.set_defaults(func=cmd_block_owner)

    p_unblk = sub.add_parser("unblock", parents=[common], help="Unblock task (resets attempts=0, retry_after=None)")
    _add_common_event_args(p_unblk)
    p_unblk.add_argument("--to", choices=("backlog", "open"), default="backlog")
    p_unblk.set_defaults(func=cmd_unblock)

    p_comp = sub.add_parser("complete", parents=[common], help="Complete a task to done (requires --evidence)")
    _add_common_event_args(p_comp)
    p_comp.add_argument("--evidence", default="")
    p_comp.set_defaults(func=cmd_complete)

    p_drop = sub.add_parser("drop", parents=[common], help="Drop a task (requires --evidence)")
    _add_common_event_args(p_drop)
    p_drop.add_argument("--evidence", default="")
    p_drop.set_defaults(func=cmd_drop)

    p_reopen = sub.add_parser("reopen", parents=[common], help="Reopen a done/dropped task (clears evidence)")
    _add_common_event_args(p_reopen)
    p_reopen.add_argument("--to", choices=ALLOWED_INITIAL_STATES, default="backlog")
    p_reopen.add_argument("--reason", default="")
    p_reopen.set_defaults(func=cmd_reopen)

    p_exp = sub.add_parser("expire-lease", parents=[common], help="Expire an overdue task lease")
    _add_common_event_args(p_exp)
    p_exp.set_defaults(func=cmd_expire_lease)

    p_next = sub.add_parser("next", parents=[common], help="Select next deterministic ready task")
    p_next.add_argument("--repo", default="")
    p_next.add_argument("--now", default=None)
    p_next.add_argument("--json", action="store_true")
    p_next.set_defaults(func=cmd_next)

    p_list = sub.add_parser("list", parents=[common], help="List replayed task states")
    grp = p_list.add_mutually_exclusive_group()
    grp.add_argument("--open", action="store_true", help="Show non-terminal items (default)")
    grp.add_argument("--all", action="store_true", help="Show all items including done/dropped")
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=cmd_list)

    p_chk = sub.add_parser("check", parents=[common], help="Check ledger integrity, leases, cycles, WIP, and clock skew")
    p_chk.add_argument("--stale-hours", type=float, default=2.0)
    p_chk.add_argument("--inbox", default="")
    p_chk.add_argument("--now", default=None)
    p_chk.add_argument("--json", action="store_true")
    p_chk.set_defaults(func=cmd_check)

    p_mir = sub.add_parser("mirror", parents=[common], help="Atomically write a redacted snapshot of the ledger")
    p_mir.add_argument("--dst", required=True, help="Destination snapshot file path")
    p_mir.add_argument("--redact-home", action="store_true", help="Replace current user home path with ~")
    p_mir.add_argument("--check-only", action="store_true", help="Report drift without writing (exit 1 if drifted)")
    p_mir.add_argument("--commit", action="store_true", help="Stage and commit changed snapshot inside git repo (no push)")
    p_mir.add_argument("--repo-dir", default=None, help="Explicit git repo root for --commit")
    p_mir.add_argument("--json", action="store_true")
    p_mir.set_defaults(func=cmd_mirror)

    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except OSError as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
