#!/usr/bin/env python3
"""pure-watchdog.py — zero-token, zero-dependency 3-layer FSM watchdog.

Layers:
  L1 Service : systemd (--user or system) `is-active` check
  L2 Effect  : disk free % threshold, file freshness (max age s), or shell probe
               validating real stdout content (not just exit code 0)
  L3 Self-Heal & Cooldown : debounced SUSPECT -> HEALING with cooldown/backoff,
               RECOVERED -> HEALTHY on recovery, ALERTING with cooldown dedup

Explicit 5-state FSM:
  HEALTHY, SUSPECT, HEALING, ALERTING, RECOVERED
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from pure_lib import atomic_write_0600, flock_guard, redact, rotate_jsonl, run_cmd  # noqa: E402

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "pure" / "watchdog.json"
DEFAULT_STATE_PATH = Path.home() / ".local" / "state" / "pure" / "watchdog-state.json"
DEFAULT_EVENTS_PATH = Path.home() / ".local" / "state" / "pure" / "watchdog-events.jsonl"
DEFAULT_ALLOWED_BRIDGE_LEVELS = ("warn", "bad", "critical", "error")
BRIDGE_SEEN_IDS_MAX = 200
ALERT_TEXT_MAX_LEN = 400
DEFAULT_LEARN_SIGNAL_COOLDOWN_S = 3600.0
REPEAT_HEAL_WINDOW_S = 86400.0
_PURE_REFLECT_EMITTER_CACHE: dict[str, Callable[..., dict[str, Any]]] = {}

STATES = ("HEALTHY", "SUSPECT", "HEALING", "ALERTING", "RECOVERED")

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "HEALTHY": frozenset({"HEALTHY", "SUSPECT"}),
    "SUSPECT": frozenset({"HEALTHY", "SUSPECT", "HEALING", "ALERTING"}),
    "HEALING": frozenset({"HEALING", "RECOVERED", "ALERTING"}),
    "ALERTING": frozenset({"ALERTING", "HEALING", "RECOVERED"}),
    "RECOVERED": frozenset({"HEALTHY", "SUSPECT"}),
}

EVENTS_KEEP_LINES = 1000
EVENTS_MAX_BYTES = 512 * 1024
STALE_SOCKET_PREFIX = "stale_socket:"
_SSH_OPTS_WITH_ARG = frozenset({
    "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
    "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R",
    "-S", "-W", "-w",
})

TEMPLATE_CONFIG: dict[str, Any] = {
    "version": 1,
    "defaults": {
        "debounce": 2,
        "heal_cooldown_s": 300,
        "alert_cooldown_s": 900,
        "alert_cmd": "",
        "chief_events_path": "",
        "learn_signals_path": "",
        "learn_signal_cooldown_s": 3600,
    },
    "alert_bridges": [],
    "targets": [
        {
            "name": "disk-root",
            "enabled": True,
            "debounce": 2,
            "checks": [
                {"type": "disk_free_pct", "path": "/", "min_pct": 10.0}
            ],
            "heal_cmd": "",
            "alert_cmd": "",
        },
        {
            "name": "example-user-service",
            "enabled": False,
            "debounce": 2,
            "checks": [
                {"type": "systemd", "unit": "example.service", "scope": "user"},
                {
                    "type": "file_freshness",
                    "path": "~/.local/state/pure/heartbeat",
                    "max_age_s": 300,
                },
                {
                    "type": "probe",
                    "cmd": "printf ok",
                    "expect_contains": "ok",
                    "timeout_s": 5,
                },
            ],
            "heal_cmd": "systemctl --user restart example.service",
            "alert_cmd": "",
        },
    ],
}


def utc_now_iso(ts: float | None = None) -> str:
    value = time.time() if ts is None else ts
    return dt.datetime.fromtimestamp(value, tz=dt.timezone.utc).isoformat()


def validate_transition(src: str, dst: str) -> None:
    if src not in ALLOWED_TRANSITIONS:
        raise ValueError(f"Unknown source FSM state: {src!r}")
    if dst not in STATES:
        raise ValueError(f"Unknown destination FSM state: {dst!r}")
    if dst not in ALLOWED_TRANSITIONS[src]:
        raise ValueError(f"Invalid FSM transition: {src} -> {dst}")


def atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    atomic_write_0600(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode=mode)


def append_event(
    path: Path,
    event: dict[str, Any],
    mode: int = 0o600,
    *,
    keep_lines: int = EVENTS_KEEP_LINES,
    max_bytes: int = EVENTS_MAX_BYTES,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, sort_keys=True) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)
    rotate_jsonl(path, keep_lines=keep_lines, max_bytes=max_bytes, mode=mode)


def load_json(path: Path, default: dict[str, Any], *, allow_corrupt: bool = False) -> dict[str, Any]:
    if not path.exists():
        return json.loads(json.dumps(default))
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"JSON root must be an object: {path}")
        return data
    except (json.JSONDecodeError, OSError, ValueError):
        if allow_corrupt:
            return json.loads(json.dumps(default))
        raise


def default_target_state() -> dict[str, Any]:
    return {
        "state": "HEALTHY",
        "consecutive_failures": 0,
        "last_check_ts": 0.0,
        "last_transition_ts": 0.0,
        "last_heal_ts": 0.0,
        "last_alert_ts": 0.0,
        "last_chief_alert_ts": 0.0,
        "last_learn_signal_ts": 0.0,
        "last_reason": "init",
        "heal_attempts": 0,
        "alert_count": 0,
        "chief_alert_count": 0,
        "learn_signal_count": 0,
    }


def default_bridge_state() -> dict[str, Any]:
    return {
        "cursor": "",
        "seen_ids": [],
        "key_cooldowns": {},
        "last_poll_ts": 0.0,
        "last_ok": True,
        "last_error": "",
        "emitted_count": 0,
        "suppressed_count": 0,
    }


def _resolve_optional_path(raw: Any) -> Path | None:
    s = str(raw or "").strip()
    if not s:
        return None
    return Path(os.path.expanduser(s))


def emit_chief_alert(
    chief_events_path: Path | None,
    *,
    source: str,
    key: str,
    level: str,
    title: str,
    detail: str,
    now: float,
    event_id: str | None = None,
    mode: int = 0o600,
) -> dict[str, Any] | None:
    """Append a redacted, idempotent SYSTEM_ALERT JSON line to chief-events.jsonl (flock + 0600 + fsync).

    Never rotates/replaces chief-events.jsonl so wait-event's inode/offset cursor stays intact.
    """
    if chief_events_path is None:
        return None
    clean_source = redact(str(source or "pure-watchdog").strip())[:64]
    clean_key = redact(str(key or "unknown").strip())[:120]
    clean_level = str(level or "warn").strip().lower()[:16] or "warn"
    clean_title = redact(str(title or clean_key).strip().replace("\r", " ").replace("\n", " "))[:200]
    clean_detail = redact(str(detail or "").strip().replace("\r", " "))[:ALERT_TEXT_MAX_LEN]
    if event_id:
        eid = str(event_id).strip()[:80]
    else:
        raw_id = f"{clean_source}|{clean_key}|{clean_level}|{int(now)}|{clean_title}"
        eid = hashlib.sha1(raw_id.encode("utf-8", errors="replace")).hexdigest()[:16]

    ev: dict[str, Any] = {
        "event": "SYSTEM_ALERT",
        "event_id": eid,
        "ts": utc_now_iso(now),
        "epoch": int(now),
        "source": clean_source,
        "level": clean_level,
        "key": clean_key,
        "title": clean_title,
        "detail": clean_detail,
    }
    chief_events_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = chief_events_path.with_name(f"{chief_events_path.name}.lock")
    line = (json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    with flock_guard(lock_path, blocking=True):
        fd = os.open(str(chief_events_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
        try:
            os.fchmod(fd, mode)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
    return ev


def _load_pure_reflect_emitter(reflect_script: Path | None = None) -> Callable[..., dict[str, Any]]:
    """Lazily load and cache pure-reflect.py's _emit_signal helper (zero subprocess overhead)."""
    script = (
        Path(reflect_script)
        if reflect_script is not None
        else Path(__file__).resolve().parent / "pure-reflect.py"
    )
    key = str(script.resolve())
    cached = _PURE_REFLECT_EMITTER_CACHE.get(key)
    if cached is not None:
        return cached
    if not script.is_file():
        raise FileNotFoundError(f"pure-reflect script not found: {script}")
    spec = importlib.util.spec_from_file_location("_pure_reflect_emitter_hook", str(script))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load pure-reflect spec from {script}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "_emit_signal", None)
    if not callable(fn):
        raise AttributeError(f"_emit_signal helper missing in {script}")
    _PURE_REFLECT_EMITTER_CACHE[key] = fn
    return fn


def emit_learn_signal(
    learn_signals_path: Path | None,
    *,
    target_name: str,
    reason: str,
    now: float,
    heal_attempts: int = 0,
    consecutive_failures: int = 0,
    incident_kind: str = "unhealed",
    emitter: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Append one redacted repeat_failure signal to learn-signals.jsonl via pure-reflect."""
    if learn_signals_path is None:
        return None
    clean_target = redact(str(target_name or "unknown").strip().replace("\r", " ").replace("\n", " "))[:120]
    safe_reason = redact(str(reason or "").strip().replace("\r", " ").replace("\n", " "))[:ALERT_TEXT_MAX_LEN]
    if incident_kind == "repeat_heal":
        summary = f"Target {clean_target} required repeat self-heal (attempt #{heal_attempts}): {safe_reason}"
    elif heal_attempts > 0:
        summary = f"Target {clean_target} remained unhealed after {heal_attempts} heal attempt(s): {safe_reason}"
    else:
        summary = (
            f"Target {clean_target} entered unhealed ALERTING "
            f"({consecutive_failures} consecutive failure(s)): {safe_reason}"
        )
    one_line_rule = f"Investigate recurring/unhealed watchdog target {clean_target} using alert-triage playbook"
    emit_fn = emitter if emitter is not None else _load_pure_reflect_emitter()
    return emit_fn(
        signals_path=learn_signals_path,
        kind="repeat_failure",
        evidence_ref=f"watchdog:{clean_target}:{int(now)}",
        summary=summary,
        root_cause=safe_reason,
        one_line_rule=one_line_rule,
        source="pure-watchdog",
        target="insights",
        now=now,
    )


def _maybe_emit_learn_signal(
    target_name: str,
    tstate: dict[str, Any],
    learn_signals_path: Path | None,
    cooldown_s: float,
    reason: str,
    now: float,
    events_path: Path,
    *,
    incident_kind: str = "unhealed",
    learn_emitter: Callable[..., dict[str, Any]] | None = None,
) -> None:
    """Non-blocking, cooldown-gated, error-isolated hook emitting signals for pure-reflect."""
    if learn_signals_path is None:
        return
    last_ts = float(tstate.get("last_learn_signal_ts", 0.0))
    if cooldown_s > 0 and last_ts > 0 and (now - last_ts) < cooldown_s:
        return
    try:
        res = emit_learn_signal(
            learn_signals_path,
            target_name=target_name,
            reason=reason,
            now=now,
            heal_attempts=int(tstate.get("heal_attempts", 0)),
            consecutive_failures=int(tstate.get("consecutive_failures", 0)),
            incident_kind=incident_kind,
            emitter=learn_emitter,
        )
        if res is not None and res.get("ok") and not res.get("ignored"):
            tstate["last_learn_signal_ts"] = now
            tstate["learn_signal_count"] = int(tstate.get("learn_signal_count", 0)) + 1
            append_event(
                events_path,
                {
                    "ts": utc_now_iso(now),
                    "target": target_name,
                    "action": "learn_signal",
                    "rc": 0,
                    "event_id": str(res.get("event_id", "")),
                    "incident_kind": incident_kind,
                    "learn_signal_count": int(tstate["learn_signal_count"]),
                },
            )
    except Exception as exc:
        append_event(
            events_path,
            {
                "ts": utc_now_iso(now),
                "target": target_name,
                "action": "learn_signal",
                "rc": -1,
                "incident_kind": incident_kind,
                "reason": f"learn_signal error={redact(str(exc))[:120]}",
            },
        )


def _run_shell(cmd: str, timeout_s: int = 10, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    return run_cmd(cmd, timeout_s=timeout_s, shell=True, env=env)


def _parse_ssh_control_socket(cmd: str) -> tuple[str, str] | None:
    """Return (expanded_socket_path, host) for an ssh command with a literal -S socket."""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return None
    if not tokens or Path(tokens[0]).name != "ssh":
        return None
    socket_path = ""
    host = ""
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            if i + 1 < len(tokens):
                host = tokens[i + 1]
            break
        if tok == "-S":
            if i + 1 >= len(tokens):
                return None
            socket_path = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("-S") and len(tok) > 2:
            socket_path = tok[2:]
            i += 1
            continue
        if tok in _SSH_OPTS_WITH_ARG:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        host = tok
        break
    if not socket_path or socket_path.lower() == "none" or "%" in socket_path:
        return None
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if "://" in host:
        return None
    return os.path.expanduser(socket_path), host


def run_check(check: dict[str, Any], now: float) -> tuple[bool, str]:
    ctype = str(check.get("type", "")).strip()

    if ctype == "systemd":
        unit = str(check.get("unit", "")).strip()
        if not unit:
            return False, "systemd check missing 'unit'"
        scope = str(check.get("scope", "user")).strip().lower()
        cmd = ["systemctl"]
        if scope == "user":
            cmd.append("--user")
        elif scope != "system":
            return False, f"invalid systemd scope: {scope}"
        cmd.extend(["is-active", unit])
        try:
            rc, out, _err = run_cmd(cmd, timeout_s=5, shell=False)
        except subprocess.TimeoutExpired:
            return False, f"systemd {unit} timeout after 5s"
        except OSError as exc:
            return False, f"systemd exec error: {exc}"
        if rc == 0 and out == "active":
            return True, f"systemd {unit}=active"
        return False, f"systemd {unit}={out or f'rc={rc}'}"

    if ctype == "disk_free_pct":
        target_path = os.path.expanduser(str(check.get("path", "/")))
        min_pct = float(check.get("min_pct", 10.0))
        try:
            usage = shutil.disk_usage(target_path)
        except OSError as exc:
            return False, f"disk usage error for {target_path}: {exc}"
        free_pct = (usage.free / usage.total * 100.0) if usage.total > 0 else 0.0
        if free_pct >= min_pct:
            return True, f"disk {target_path} free={free_pct:.1f}% >= {min_pct:.1f}%"
        return False, f"disk {target_path} free={free_pct:.1f}% < {min_pct:.1f}%"

    if ctype == "file_freshness":
        raw_path = str(check.get("path", "")).strip()
        max_age_s = float(check.get("max_age_s", 300.0))
        if not raw_path:
            return False, "file_freshness missing 'path'"
        target_path = Path(os.path.expanduser(raw_path))
        if not target_path.exists():
            return False, f"file missing: {target_path}"
        try:
            age_s = now - target_path.stat().st_mtime
        except OSError as exc:
            return False, f"file stat error for {target_path}: {exc}"
        if age_s <= max_age_s:
            return True, f"file {target_path.name} age={age_s:.1f}s <= {max_age_s:.1f}s"
        return False, f"file {target_path.name} stale age={age_s:.1f}s > {max_age_s:.1f}s"

    if ctype == "probe":
        cmd = str(check.get("cmd", "")).strip()
        if not cmd:
            return False, "probe missing 'cmd'"
        ssh_info = _parse_ssh_control_socket(cmd)
        optional_socket = bool(check.get("optional_socket", False))
        if ssh_info is not None and optional_socket and not Path(ssh_info[0]).exists():
            return True, f"{STALE_SOCKET_PREFIX} skipped missing optional socket {ssh_info[0]}"
        timeout_s = int(check.get("timeout_s", 10))
        expect_contains = check.get("expect_contains")
        expect_equals = check.get("expect_equals")
        try:
            rc, out, err = _run_shell(cmd, timeout_s=timeout_s)
        except subprocess.TimeoutExpired:
            return False, f"probe timeout after {timeout_s}s"
        except OSError as exc:
            return False, f"probe exec error: {exc}"
        if (
            rc == 255
            and ssh_info is not None
            and ssh_info[1]
            and not Path(ssh_info[0]).exists()
            and "could not resolve hostname" in (err or "").lower()
        ):
            return True, f"{STALE_SOCKET_PREFIX} skipped {ssh_info[0]} (host {ssh_info[1]} unresolvable)"
        if rc != 0:
            parts = [f"probe rc={rc}"]
            if out:
                parts.append(f"out={out[:80]}")
            if err:
                parts.append(f"err={err[:120]}")
            return False, " ".join(parts)
        if not out:
            return False, "probe returned empty output"
        if expect_equals is not None and out != str(expect_equals):
            return False, f"probe output mismatch: got {out[:80]!r}"
        if expect_contains is not None and str(expect_contains) not in out:
            return False, f"probe missing expected token {str(expect_contains)!r}"
        return True, f"probe ok: {out[:80]}"

    return False, f"unknown check type: {ctype!r}"


def _transition(
    target_name: str,
    tstate: dict[str, Any],
    dst: str,
    reason: str,
    now: float,
    events_path: Path,
) -> None:
    src = str(tstate.get("state", "HEALTHY"))
    validate_transition(src, dst)
    tstate["state"] = dst
    if src != dst:
        tstate["last_transition_ts"] = now
        append_event(
            events_path,
            {
                "ts": utc_now_iso(now),
                "target": target_name,
                "from": src,
                "to": dst,
                "reason": reason,
                "consecutive_failures": tstate["consecutive_failures"],
            },
        )
    tstate["last_reason"] = reason


def _maybe_run_heal(
    target_name: str,
    tstate: dict[str, Any],
    heal_cmd: str,
    cooldown_s: float,
    now: float,
    events_path: Path,
    runner: Callable[[str, int], tuple[int, str, str]],
    *,
    trigger_reason: str = "",
    learn_signals_path: Path | None = None,
    learn_signal_cooldown_s: float = DEFAULT_LEARN_SIGNAL_COOLDOWN_S,
    learn_emitter: Callable[..., dict[str, Any]] | None = None,
) -> None:
    if not heal_cmd:
        return
    last_heal_ts = float(tstate.get("last_heal_ts", 0.0))
    if last_heal_ts > 0 and now - last_heal_ts < cooldown_s:
        return
    repeat_within_window = last_heal_ts > 0 and (now - last_heal_ts) <= REPEAT_HEAL_WINDOW_S
    tstate["last_heal_ts"] = now
    tstate["heal_attempts"] = int(tstate.get("heal_attempts", 0)) + 1
    try:
        rc, out, err = runner(heal_cmd, 30)
        reason = f"heal rc={rc}" + (f" out={out[:80]}" if out else "") + (f" err={err[:80]}" if err else "")
    except Exception as exc:
        rc = -1
        reason = f"heal error={exc}"
    append_event(
        events_path,
        {
            "ts": utc_now_iso(now),
            "target": target_name,
            "action": "heal",
            "rc": rc,
            "reason": reason,
            "attempt": tstate["heal_attempts"],
        },
    )
    if repeat_within_window:
        _maybe_emit_learn_signal(
            target_name,
            tstate,
            learn_signals_path,
            learn_signal_cooldown_s,
            trigger_reason or reason,
            now,
            events_path,
            incident_kind="repeat_heal",
            learn_emitter=learn_emitter,
        )


def _maybe_run_alert(
    target_name: str,
    tstate: dict[str, Any],
    alert_cmd: str,
    cooldown_s: float,
    reason: str,
    now: float,
    events_path: Path,
    runner: Callable[[str, int], tuple[int, str, str]],
    chief_events_path: Path | None = None,
    learn_signals_path: Path | None = None,
    learn_signal_cooldown_s: float = DEFAULT_LEARN_SIGNAL_COOLDOWN_S,
    learn_emitter: Callable[..., dict[str, Any]] | None = None,
) -> None:
    safe_reason = redact(reason)
    msg = f"[pure-watchdog] {target_name} ALERTING: {safe_reason}"

    if alert_cmd:
        last_alert_ts = float(tstate.get("last_alert_ts", 0.0))
        if not (last_alert_ts > 0 and now - last_alert_ts < cooldown_s):
            try:
                if runner is _run_shell:
                    argv = shlex.split(alert_cmd) + [msg]
                    rc, out, err = run_cmd(argv, timeout_s=20, shell=False)
                else:
                    cmd = f"{alert_cmd} {shlex.quote(msg)}"
                    rc, out, err = runner(cmd, 20)
                detail = f"alert rc={rc}" + (f" err={redact(err)[:80]}" if err else "")
            except Exception as exc:
                rc = -1
                detail = f"alert error={redact(str(exc))[:120]}"
            if rc == 0:
                tstate["last_alert_ts"] = now
                tstate["alert_count"] = int(tstate.get("alert_count", 0)) + 1
            append_event(
                events_path,
                {
                    "ts": utc_now_iso(now),
                    "target": target_name,
                    "action": "alert",
                    "rc": rc,
                    "reason": detail,
                    "alert_count": int(tstate.get("alert_count", 0)),
                },
            )

    if chief_events_path is not None:
        last_chief_ts = float(tstate.get("last_chief_alert_ts", 0.0))
        if not (last_chief_ts > 0 and now - last_chief_ts < cooldown_s):
            try:
                ev = emit_chief_alert(
                    chief_events_path,
                    source="pure-watchdog",
                    key=target_name,
                    level="bad",
                    title=f"[pure-watchdog] {target_name} ALERTING",
                    detail=safe_reason,
                    now=now,
                    event_id=f"watchdog:{target_name}:{int(now)}",
                )
                if ev is not None:
                    tstate["last_chief_alert_ts"] = now
                    tstate["chief_alert_count"] = int(tstate.get("chief_alert_count", 0)) + 1
                    append_event(
                        events_path,
                        {
                            "ts": utc_now_iso(now),
                            "target": target_name,
                            "action": "chief_alert",
                            "rc": 0,
                            "event_id": ev["event_id"],
                            "chief_alert_count": int(tstate["chief_alert_count"]),
                        },
                    )
            except Exception as exc:
                append_event(
                    events_path,
                    {
                        "ts": utc_now_iso(now),
                        "target": target_name,
                        "action": "chief_alert",
                        "rc": -1,
                        "reason": f"chief_alert error={redact(str(exc))[:120]}",
                    },
                )

    _maybe_emit_learn_signal(
        target_name,
        tstate,
        learn_signals_path,
        learn_signal_cooldown_s,
        safe_reason,
        now,
        events_path,
        incident_kind="unhealed",
        learn_emitter=learn_emitter,
    )


def _is_bridge_alert_allowed(
    item: dict[str, Any],
    allowed_levels: set[str],
    exclude_key_prefixes: tuple[str, ...],
    exclude_title_substrings: tuple[str, ...],
) -> tuple[bool, str]:
    level = str(item.get("level") or "").strip().lower()
    if level not in allowed_levels:
        return False, f"level:{level or 'empty'}"
    key = str(item.get("key") or "").strip()
    if not key:
        return False, "empty_key"
    for pref in exclude_key_prefixes:
        if pref and key.startswith(pref):
            return False, f"key_prefix:{pref}"
    title_low = str(item.get("title") or "").strip().lower()
    for sub in exclude_title_substrings:
        if sub and sub in title_low:
            return False, f"title_filter:{sub}"
    return True, "ok"


def _run_alert_bridge(
    bridge: dict[str, Any],
    bstate: dict[str, Any],
    *,
    default_cooldown_s: float,
    default_alert_cmd: str,
    chief_events_path: Path | None,
    events_path: Path,
    now: float,
    bridge_runner: Callable[[str, int, dict[str, str]], tuple[int, str, str]] | None = None,
    cmd_runner: Callable[[str, int], tuple[int, str, str]] = _run_shell,
) -> None:
    name = str(bridge.get("name", "")).strip()
    cmd = str(bridge.get("cmd", "")).strip()
    if not name or not cmd:
        return
    timeout_s = max(2, int(bridge.get("timeout_s", 15)))
    cooldown_s = max(0.0, float(bridge.get("cooldown_s", default_cooldown_s)))
    raw_levels = bridge.get("allowed_levels")
    allowed_levels = {
        str(x).strip().lower()
        for x in (raw_levels if isinstance(raw_levels, list) and raw_levels else DEFAULT_ALLOWED_BRIDGE_LEVELS)
        if str(x).strip()
    }
    exclude_key_prefixes = tuple(
        str(x).strip() for x in (bridge.get("exclude_key_prefixes") or []) if str(x).strip()
    )
    exclude_title_substrings = tuple(
        str(x).strip().lower() for x in (bridge.get("exclude_title_substrings") or []) if str(x).strip()
    )
    notify_alert_cmd = bool(bridge.get("notify_alert_cmd", False))
    alert_cmd = str(bridge.get("alert_cmd", default_alert_cmd)).strip() if notify_alert_cmd else ""

    prev_cursor = str(bstate.get("cursor") or "").strip()
    bstate["last_poll_ts"] = now

    env = dict(os.environ)
    env["WATCHDOG_ALERT_CURSOR"] = prev_cursor

    try:
        if bridge_runner is not None:
            rc, out, err = bridge_runner(cmd, timeout_s, env)
        else:
            argv = shlex.split(cmd)
            rc, out, err = run_cmd(argv, timeout_s=timeout_s, shell=False, env=env)
    except subprocess.TimeoutExpired:
        bstate["last_ok"] = False
        bstate["last_error"] = f"timeout after {timeout_s}s"
        append_event(events_path, {"ts": utc_now_iso(now), "bridge": name, "action": "bridge_error", "reason": bstate["last_error"]})
        return
    except Exception as exc:
        bstate["last_ok"] = False
        bstate["last_error"] = redact(str(exc))[:160]
        append_event(events_path, {"ts": utc_now_iso(now), "bridge": name, "action": "bridge_error", "reason": bstate["last_error"]})
        return

    if rc != 0:
        bstate["last_ok"] = False
        bstate["last_error"] = f"rc={rc}" + (f" err={redact(err)[:120]}" if err else "")
        append_event(events_path, {"ts": utc_now_iso(now), "bridge": name, "action": "bridge_error", "reason": bstate["last_error"]})
        return

    try:
        payload = json.loads(out)
        if not isinstance(payload, dict):
            raise ValueError("bridge stdout must be a JSON object")
    except Exception as exc:
        bstate["last_ok"] = False
        bstate["last_error"] = f"invalid json: {redact(str(exc))[:120]}"
        append_event(events_path, {"ts": utc_now_iso(now), "bridge": name, "action": "bridge_error", "reason": bstate["last_error"]})
        return

    new_cursor = str(payload.get("cursor") if payload.get("cursor") is not None else prev_cursor).strip()
    alerts = payload.get("alerts")
    if not isinstance(alerts, list):
        alerts = []

    bstate["last_ok"] = True
    bstate["last_error"] = ""

    # Bootstrap safety: first run with empty cursor establishes watermark without replaying history.
    if not prev_cursor:
        if not new_cursor and alerts:
            ids = [str(a.get("id", "")).strip() for a in alerts if isinstance(a, dict) and str(a.get("id", "")).strip()]
            if ids:
                new_cursor = ids[-1]
        bstate["cursor"] = new_cursor or "0"
        append_event(
            events_path,
            {"ts": utc_now_iso(now), "bridge": name, "action": "bridge_bootstrap", "cursor": bstate["cursor"]},
        )
        return

    seen_ids: list[str] = [str(x) for x in (bstate.get("seen_ids") or [])[-BRIDGE_SEEN_IDS_MAX:]]
    seen_set = set(seen_ids)
    key_cooldowns: dict[str, float] = {}
    cutoff = now - max(cooldown_s * 2.0, 86400.0)
    if isinstance(bstate.get("key_cooldowns"), dict):
        for k, v in bstate["key_cooldowns"].items():
            try:
                fv = float(v)
                if fv >= cutoff:
                    key_cooldowns[str(k)] = fv
            except (TypeError, ValueError):
                continue

    prev_cursor_int = int(prev_cursor) if prev_cursor.isdigit() else None
    max_cursor_int = prev_cursor_int

    for item in alerts:
        if not isinstance(item, dict):
            continue
        raw_id = str(item.get("id") or "").strip()
        if raw_id:
            if raw_id in seen_set:
                bstate["suppressed_count"] = int(bstate.get("suppressed_count", 0)) + 1
                continue
            if prev_cursor_int is not None and raw_id.isdigit():
                iid = int(raw_id)
                if iid <= prev_cursor_int:
                    bstate["suppressed_count"] = int(bstate.get("suppressed_count", 0)) + 1
                    continue
                if max_cursor_int is None or iid > max_cursor_int:
                    max_cursor_int = iid
            seen_set.add(raw_id)
            seen_ids.append(raw_id)

        allowed, filter_reason = _is_bridge_alert_allowed(
            item, allowed_levels, exclude_key_prefixes, exclude_title_substrings
        )
        if not allowed:
            bstate["suppressed_count"] = int(bstate.get("suppressed_count", 0)) + 1
            continue

        key = redact(str(item.get("key") or "").strip())[:120]
        level = str(item.get("level") or "warn").strip().lower()
        title = redact(str(item.get("title") or key).strip())[:200]
        detail = redact(str(item.get("detail") or "").strip())[:ALERT_TEXT_MAX_LEN]
        source = redact(str(item.get("source") or name).strip())[:64]

        last_k_ts = float(key_cooldowns.get(key, 0.0))
        if cooldown_s > 0 and last_k_ts > 0 and (now - last_k_ts) < cooldown_s:
            bstate["suppressed_count"] = int(bstate.get("suppressed_count", 0)) + 1
            append_event(
                events_path,
                {
                    "ts": utc_now_iso(now),
                    "bridge": name,
                    "action": "bridge_deduped",
                    "key": key,
                    "id": raw_id,
                },
            )
            continue

        event_id = f"bridge:{name}:{raw_id}" if raw_id else f"bridge:{name}:{key}:{int(now)}"
        emitted_ev = emit_chief_alert(
            chief_events_path,
            source=source,
            key=key,
            level=level,
            title=title,
            detail=detail,
            now=now,
            event_id=event_id,
        )
        if alert_cmd:
            msg = redact(f"[{source}] ({level}) {title}: {detail}" if detail else f"[{source}] ({level}) {title}")
            try:
                if cmd_runner is _run_shell:
                    run_cmd(shlex.split(alert_cmd) + [msg], timeout_s=20, shell=False)
                else:
                    cmd_runner(f"{alert_cmd} {shlex.quote(msg)}", 20)
            except Exception:
                pass
        if emitted_ev is not None or alert_cmd:
            key_cooldowns[key] = now
            bstate["emitted_count"] = int(bstate.get("emitted_count", 0)) + 1
            append_event(
                events_path,
                {
                    "ts": utc_now_iso(now),
                    "bridge": name,
                    "action": "bridge_alert",
                    "key": key,
                    "level": level,
                    "event_id": event_id,
                },
            )

    if new_cursor:
        if max_cursor_int is not None and new_cursor.isdigit():
            bstate["cursor"] = str(max(int(new_cursor), max_cursor_int))
        else:
            bstate["cursor"] = new_cursor
    elif max_cursor_int is not None:
        bstate["cursor"] = str(max_cursor_int)

    bstate["seen_ids"] = seen_ids[-BRIDGE_SEEN_IDS_MAX:]
    bstate["key_cooldowns"] = key_cooldowns


def run_cycle(
    config_path: Path,
    state_path: Path,
    events_path: Path,
    now: float | None = None,
    check_fn: Callable[[dict[str, Any], float], tuple[bool, str]] = run_check,
    cmd_runner: Callable[[str, int], tuple[int, str, str]] = _run_shell,
    bridge_runner: Callable[[str, int, dict[str, str]], tuple[int, str, str]] | None = None,
    learn_emitter: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    lock_path = state_path.with_name(f"{state_path.name}.lock")
    with flock_guard(lock_path, blocking=False) as acquired:
        if not acquired:
            return load_json(state_path, {"version": 1, "updated_at": "", "targets": {}}, allow_corrupt=True)

        ts = time.time() if now is None else now
        cfg = load_json(config_path, {"version": 1, "defaults": {}, "targets": []})
        defaults = cfg.get("defaults", {})
        default_debounce = max(1, int(defaults.get("debounce", 2)))
        default_heal_cd = float(defaults.get("heal_cooldown_s", 300.0))
        default_alert_cd = float(defaults.get("alert_cooldown_s", 900.0))
        default_alert_cmd = str(defaults.get("alert_cmd", "")).strip()
        default_chief_events_path = _resolve_optional_path(defaults.get("chief_events_path", ""))
        default_learn_signals_path = _resolve_optional_path(defaults.get("learn_signals_path", ""))
        default_learn_signal_cd = max(
            0.0, float(defaults.get("learn_signal_cooldown_s", DEFAULT_LEARN_SIGNAL_COOLDOWN_S))
        )

        state = load_json(state_path, {"version": 1, "updated_at": "", "targets": {}, "bridges": {}}, allow_corrupt=True)
        targets_state = state.setdefault("targets", {})
        if not isinstance(targets_state, dict):
            targets_state = {}
            state["targets"] = targets_state
        bridges_state = state.setdefault("bridges", {})
        if not isinstance(bridges_state, dict):
            bridges_state = {}
            state["bridges"] = bridges_state

        for target in cfg.get("targets", []):
            if not target.get("enabled", True):
                continue
            name = str(target.get("name", "")).strip()
            if not name:
                continue
            debounce = max(1, int(target.get("debounce", default_debounce)))
            heal_cd = float(target.get("heal_cooldown_s", default_heal_cd))
            alert_cd = float(target.get("alert_cooldown_s", default_alert_cd))
            heal_cmd = str(target.get("heal_cmd", "")).strip()
            alert_cmd = str(target.get("alert_cmd", default_alert_cmd)).strip()
            chief_path = (
                _resolve_optional_path(target.get("chief_events_path"))
                if "chief_events_path" in target
                else default_chief_events_path
            )
            learn_path = (
                _resolve_optional_path(target.get("learn_signals_path"))
                if "learn_signals_path" in target
                else default_learn_signals_path
            )
            learn_cd = max(0.0, float(target.get("learn_signal_cooldown_s", default_learn_signal_cd)))

            tstate = targets_state.setdefault(name, default_target_state())
            tstate["last_check_ts"] = ts

            all_ok = True
            stale_socket_reason = ""
            reasons: list[str] = []
            for chk in target.get("checks", []):
                ok, detail = check_fn(chk, ts)
                reasons.append(detail)
                if detail.startswith(STALE_SOCKET_PREFIX):
                    stale_socket_reason = detail
                    continue
                if not ok:
                    all_ok = False
                    break
            summary = "; ".join(reasons) if reasons else "no checks configured"

            if all_ok and stale_socket_reason:
                tstate["consecutive_failures"] = 0
                prev_stale = bool(tstate.get("stale_socket", False))
                tstate["stale_socket"] = True
                tstate["last_reason"] = summary
                if not prev_stale:
                    append_event(
                        events_path,
                        {
                            "ts": utc_now_iso(ts),
                            "target": name,
                            "action": "stale_socket",
                            "level": "info",
                            "reason": redact(stale_socket_reason)[:ALERT_TEXT_MAX_LEN],
                        },
                    )
                continue
            if tstate.get("stale_socket"):
                tstate["stale_socket"] = False

            cur = str(tstate.get("state", "HEALTHY"))
            if all_ok:
                tstate["consecutive_failures"] = 0
                if cur in ("HEALING", "ALERTING"):
                    _transition(name, tstate, "RECOVERED", summary, ts, events_path)
                    _transition(name, tstate, "HEALTHY", "recovered_settled", ts, events_path)
                elif cur == "RECOVERED":
                    _transition(name, tstate, "HEALTHY", "recovered_settled", ts, events_path)
                elif cur == "SUSPECT":
                    _transition(name, tstate, "HEALTHY", f"debounced_recovered: {summary}", ts, events_path)
                else:
                    _transition(name, tstate, "HEALTHY", summary, ts, events_path)
            else:
                tstate["consecutive_failures"] = int(tstate.get("consecutive_failures", 0)) + 1
                fails = tstate["consecutive_failures"]
                if cur == "HEALTHY":
                    _transition(name, tstate, "SUSPECT", summary, ts, events_path)
                    if fails >= debounce:
                        if heal_cmd:
                            _transition(name, tstate, "HEALING", summary, ts, events_path)
                            _maybe_run_heal(
                                name,
                                tstate,
                                heal_cmd,
                                heal_cd,
                                ts,
                                events_path,
                                cmd_runner,
                                trigger_reason=summary,
                                learn_signals_path=learn_path,
                                learn_signal_cooldown_s=learn_cd,
                                learn_emitter=learn_emitter,
                            )
                        else:
                            _transition(name, tstate, "ALERTING", f"unhealed_failure: {summary}", ts, events_path)
                            _maybe_run_alert(
                                name,
                                tstate,
                                alert_cmd,
                                alert_cd,
                                summary,
                                ts,
                                events_path,
                                cmd_runner,
                                chief_path,
                                learn_signals_path=learn_path,
                                learn_signal_cooldown_s=learn_cd,
                                learn_emitter=learn_emitter,
                            )
                elif cur == "SUSPECT":
                    if fails >= debounce:
                        if heal_cmd:
                            _transition(name, tstate, "HEALING", summary, ts, events_path)
                            _maybe_run_heal(
                                name,
                                tstate,
                                heal_cmd,
                                heal_cd,
                                ts,
                                events_path,
                                cmd_runner,
                                trigger_reason=summary,
                                learn_signals_path=learn_path,
                                learn_signal_cooldown_s=learn_cd,
                                learn_emitter=learn_emitter,
                            )
                        else:
                            _transition(name, tstate, "ALERTING", f"unhealed_failure: {summary}", ts, events_path)
                            _maybe_run_alert(
                                name,
                                tstate,
                                alert_cmd,
                                alert_cd,
                                summary,
                                ts,
                                events_path,
                                cmd_runner,
                                chief_path,
                                learn_signals_path=learn_path,
                                learn_signal_cooldown_s=learn_cd,
                                learn_emitter=learn_emitter,
                            )
                    else:
                        _transition(name, tstate, "SUSPECT", summary, ts, events_path)
                elif cur == "HEALING":
                    _transition(name, tstate, "ALERTING", f"still_failing_after_heal: {summary}", ts, events_path)
                    _maybe_run_alert(
                        name,
                        tstate,
                        alert_cmd,
                        alert_cd,
                        summary,
                        ts,
                        events_path,
                        cmd_runner,
                        chief_path,
                        learn_signals_path=learn_path,
                        learn_signal_cooldown_s=learn_cd,
                        learn_emitter=learn_emitter,
                    )
                elif cur == "ALERTING":
                    _transition(name, tstate, "ALERTING", summary, ts, events_path)
                    if ts - float(tstate.get("last_heal_ts", 0.0)) >= heal_cd and heal_cmd:
                        _transition(name, tstate, "HEALING", f"retry_heal: {summary}", ts, events_path)
                        _maybe_run_heal(
                            name,
                            tstate,
                            heal_cmd,
                            heal_cd,
                            ts,
                            events_path,
                            cmd_runner,
                            trigger_reason=summary,
                            learn_signals_path=learn_path,
                            learn_signal_cooldown_s=learn_cd,
                            learn_emitter=learn_emitter,
                        )
                    else:
                        _maybe_run_alert(
                            name,
                            tstate,
                            alert_cmd,
                            alert_cd,
                            summary,
                            ts,
                            events_path,
                            cmd_runner,
                            chief_path,
                            learn_signals_path=learn_path,
                            learn_signal_cooldown_s=learn_cd,
                            learn_emitter=learn_emitter,
                        )
                elif cur == "RECOVERED":
                    _transition(name, tstate, "SUSPECT", summary, ts, events_path)

        for bridge in cfg.get("alert_bridges", []):
            if not isinstance(bridge, dict) or not bridge.get("enabled", True):
                continue
            bname = str(bridge.get("name", "")).strip()
            if not bname:
                continue
            bstate = bridges_state.setdefault(bname, default_bridge_state())
            b_chief_path = (
                _resolve_optional_path(bridge.get("chief_events_path"))
                if "chief_events_path" in bridge
                else default_chief_events_path
            )
            _run_alert_bridge(
                bridge,
                bstate,
                default_cooldown_s=default_alert_cd,
                default_alert_cmd=default_alert_cmd,
                chief_events_path=b_chief_path,
                events_path=events_path,
                now=ts,
                bridge_runner=bridge_runner,
                cmd_runner=cmd_runner,
            )

        state["updated_at"] = utc_now_iso(ts)
        atomic_write_json(state_path, state, mode=0o600)
        return state


def cmd_init(config_path: Path, force: bool = False) -> int:
    if config_path.exists() and not force:
        print(f"Config already exists: {config_path} (use --force to overwrite)")
        return 0
    atomic_write_json(config_path, TEMPLATE_CONFIG, mode=0o600)
    print(f"Wrote template config: {config_path}")
    return 0


def cmd_status(state_path: Path) -> int:
    if not state_path.exists():
        print(f"No state file yet: {state_path}")
        return 0
    state = load_json(state_path, {"targets": {}, "bridges": {}})
    targets = state.get("targets", {})
    bridges = state.get("bridges", {})
    if not targets and not bridges:
        print("No tracked targets.")
        return 0
    print(f"updated_at={state.get('updated_at', '')}")
    for name in sorted(targets):
        t = targets[name]
        print(
            f"{name}: state={t.get('state')} fails={t.get('consecutive_failures', 0)} "
            f"heals={t.get('heal_attempts', 0)} alerts={t.get('alert_count', 0)} "
            f"chief_alerts={t.get('chief_alert_count', 0)} "
            f"learn_signals={t.get('learn_signal_count', 0)} "
            f"reason={t.get('last_reason', '')}"
        )
    for bname in sorted(bridges):
        b = bridges[bname]
        err_part = f" err={b.get('last_error')}" if b.get("last_error") else ""
        print(
            f"bridge:{bname}: ok={b.get('last_ok', True)} cursor={b.get('cursor', '')} "
            f"emitted={b.get('emitted_count', 0)} suppressed={b.get('suppressed_count', 0)}{err_part}"
        )
    return 0


def _assert_mode_0600(path: Path) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600, f"expected 0600 on {path}, got {oct(mode)}"


def run_selftest() -> int:
    with tempfile.TemporaryDirectory(prefix="pure-watchdog-test-") as td:
        root = Path(td)
        cfg_path = root / "watchdog.json"
        state_path = root / "watchdog-state.json"
        events_path = root / "watchdog-events.jsonl"

        cfg = {
            "version": 1,
            "defaults": {"debounce": 2, "heal_cooldown_s": 300, "alert_cooldown_s": 600},
            "targets": [
                {
                    "name": "svc",
                    "enabled": True,
                    "checks": [{"type": "probe", "cmd": "printf ok", "expect_contains": "ok"}],
                    "heal_cmd": "echo heal",
                    "alert_cmd": "echo alert",
                }
            ],
        }
        atomic_write_json(cfg_path, cfg, mode=0o600)

        calls: list[str] = []

        def fake_runner(cmd: str, _timeout: int) -> tuple[int, str, str]:
            calls.append(cmd)
            return 0, "ran", ""

        # 1. HEALTHY stays quiet
        st = run_cycle(cfg_path, state_path, events_path, now=100.0,
                       check_fn=lambda _c, _t: (True, "ok"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "HEALTHY"
        assert calls == []
        _assert_mode_0600(state_path)

        # 2. Transient 1-tick failure debounced: SUSPECT -> HEALTHY, zero heal/alert
        st = run_cycle(cfg_path, state_path, events_path, now=110.0,
                       check_fn=lambda _c, _t: (False, "blip"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "SUSPECT"
        assert calls == []
        st = run_cycle(cfg_path, state_path, events_path, now=120.0,
                       check_fn=lambda _c, _t: (True, "ok"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "HEALTHY"
        assert calls == []
        _assert_mode_0600(events_path)

        # 3. Sustained failure triggers HEALING
        run_cycle(cfg_path, state_path, events_path, now=200.0,
                  check_fn=lambda _c, _t: (False, "down1"), cmd_runner=fake_runner)
        st = run_cycle(cfg_path, state_path, events_path, now=210.0,
                       check_fn=lambda _c, _t: (False, "down2"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "HEALING"
        assert len(calls) == 1 and calls[0] == "echo heal"

        # 4. Successful heal transitions RECOVERED -> HEALTHY
        st = run_cycle(cfg_path, state_path, events_path, now=220.0,
                       check_fn=lambda _c, _t: (True, "back"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "HEALTHY"
        ev_lines = [json.loads(x) for x in events_path.read_text(encoding="utf-8").splitlines()]
        pairs = [(e.get("from"), e.get("to")) for e in ev_lines if "from" in e]
        assert ("HEALING", "RECOVERED") in pairs and ("RECOVERED", "HEALTHY") in pairs

        # 5. Failed heal escalates to ALERTING and respects cooldown (no alert storm)
        calls.clear()
        run_cycle(cfg_path, state_path, events_path, now=600.0,
                  check_fn=lambda _c, _t: (False, "f1"), cmd_runner=fake_runner)
        run_cycle(cfg_path, state_path, events_path, now=610.0,
                  check_fn=lambda _c, _t: (False, "f2"), cmd_runner=fake_runner)
        st = run_cycle(cfg_path, state_path, events_path, now=620.0,
                       check_fn=lambda _c, _t: (False, "still_down"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "ALERTING"
        assert sum(1 for c in calls if c.startswith("echo alert")) == 1

        # Next tick inside cooldown must NOT send another alert
        st = run_cycle(cfg_path, state_path, events_path, now=650.0,
                       check_fn=lambda _c, _t: (False, "still_down"), cmd_runner=fake_runner)
        assert st["targets"]["svc"]["state"] == "ALERTING"
        assert sum(1 for c in calls if c.startswith("echo alert")) == 1

        # 6. Invalid FSM transition rejected (negative test)
        try:
            validate_transition("HEALTHY", "ALERTING")
        except ValueError:
            pass
        else:
            raise AssertionError("HEALTHY -> ALERTING must be rejected")

        # 7. Real probe check rejects empty output even with exit code 0, and surfaces stdout on non-zero rc
        ok, _ = run_check({"type": "probe", "cmd": "true"}, now=700.0)
        assert not ok, "probe must reject empty stdout"
        ok, _ = run_check({"type": "probe", "cmd": "printf alive", "expect_contains": "alive"}, now=700.0)
        assert ok
        ok, detail = run_check({"type": "probe", "cmd": "printf inactive; exit 3"}, now=700.0)
        assert not ok and "out=inactive" in detail, f"expected stdout on non-zero probe: {detail}"

        # 8. Negative: file_freshness rejects missing/empty path instead of checking cwd '.'
        ok, detail = run_check({"type": "file_freshness", "path": ""}, now=700.0)
        assert not ok and "missing 'path'" in detail, detail

        # 9. Negative: shell metacharacters in alert reason neither inject commands nor fail syntax
        pwn_marker = root / "pwned"
        capture_file = root / "alert_captured.txt"
        sink_py = root / "alert_sink.py"
        sink_py.write_text(
            "import sys\n"
            f"open({str(capture_file)!r}, 'w', encoding='utf-8').write(sys.argv[1])\n",
            encoding="utf-8",
        )
        tstate_inj = default_target_state()
        nasty_reason = f"err=`unpaired $(touch {pwn_marker}) $HOME"
        _maybe_run_alert(
            "inj",
            tstate_inj,
            f"{sys.executable} {shlex.quote(str(sink_py))}",
            600.0,
            nasty_reason,
            now=800.0,
            events_path=events_path,
            runner=_run_shell,
        )
        assert not pwn_marker.exists(), "shell command injection executed!"
        assert capture_file.exists() and nasty_reason in capture_file.read_text(encoding="utf-8")
        assert tstate_inj["alert_count"] == 1 and tstate_inj["last_alert_ts"] == 800.0

        # 10. Negative+Positive: failed alert (rc!=0) does NOT burn cooldown; retry succeeds and sets cooldown
        tstate_retry = default_target_state()
        _maybe_run_alert(
            "retry",
            tstate_retry,
            "echo alert",
            600.0,
            "boom",
            now=900.0,
            events_path=events_path,
            runner=lambda _c, _t: (1, "", "network down"),
        )
        assert tstate_retry["last_alert_ts"] == 0.0 and tstate_retry["alert_count"] == 0
        _maybe_run_alert(
            "retry",
            tstate_retry,
            "echo alert",
            600.0,
            "boom",
            now=910.0,
            events_path=events_path,
            runner=lambda _c, _t: (0, "sent", ""),
        )
        assert tstate_retry["last_alert_ts"] == 910.0 and tstate_retry["alert_count"] == 1

        # 11. Negative: target with empty heal_cmd skips HEALING and escalates SUSPECT -> ALERTING directly
        cfg_noheal = root / "noheal.json"
        st_noheal = root / "noheal-state.json"
        ev_noheal = root / "noheal-events.jsonl"
        atomic_write_json(
            cfg_noheal,
            {
                "version": 1,
                "defaults": {"debounce": 2, "alert_cooldown_s": 600},
                "targets": [
                    {
                        "name": "disk",
                        "enabled": True,
                        "checks": [{"type": "probe", "cmd": "printf ok"}],
                        "heal_cmd": "",
                        "alert_cmd": "echo alert",
                    }
                ],
            },
        )
        calls.clear()
        run_cycle(cfg_noheal, st_noheal, ev_noheal, now=1000.0,
                  check_fn=lambda _c, _t: (False, "low1"), cmd_runner=fake_runner)
        st_nh = run_cycle(cfg_noheal, st_noheal, ev_noheal, now=1010.0,
                          check_fn=lambda _c, _t: (False, "low2"), cmd_runner=fake_runner)
        assert st_nh["targets"]["disk"]["state"] == "ALERTING", st_nh
        assert len(calls) == 1 and calls[0].startswith("echo alert"), calls

        # 12. Negative: corrupt state JSON recovers cleanly instead of crashing run_cycle
        st_noheal.write_text("{corrupt json", encoding="utf-8")
        st_rec = run_cycle(cfg_noheal, st_noheal, ev_noheal, now=1020.0,
                           check_fn=lambda _c, _t: (True, "ok"), cmd_runner=fake_runner)
        assert st_rec["targets"]["disk"]["state"] == "HEALTHY"

        # 13. Negative: systemd check catches TimeoutExpired cleanly (no uncaught crash)
        orig_run_cmd = globals()["run_cmd"]
        try:
            def _boom_timeout(*_a, **_kw):
                raise subprocess.TimeoutExpired(cmd=["systemctl"], timeout=5)
            globals()["run_cmd"] = _boom_timeout
            ok_sd, det_sd = run_check({"type": "systemd", "unit": "demo.service", "scope": "user"}, now=1030.0)
            assert not ok_sd and "timeout" in det_sd, (ok_sd, det_sd)
        finally:
            globals()["run_cmd"] = orig_run_cmd

        # 14. Negative: concurrent flock_guard prevents overlapping run_cycle execution
        lock_file = st_noheal.with_name(f"{st_noheal.name}.lock")
        with flock_guard(lock_file, blocking=False) as held:
            assert held is True
            rc_conc, out_conc, err_conc = run_cmd(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--check",
                    "--config",
                    str(cfg_noheal),
                    "--state",
                    str(st_noheal),
                    "--events",
                    str(ev_noheal),
                ],
                timeout_s=5.0,
            )
            assert rc_conc == 0, (rc_conc, out_conc, err_conc)

        # 15. Positive: append_event rotates oversized events JSONL
        rot_ev = root / "rot-events.jsonl"
        for i in range(40):
            append_event(rot_ev, {"i": i}, keep_lines=10, max_bytes=100)
        rot_lines = rot_ev.read_text(encoding="utf-8").splitlines()
        assert len(rot_lines) == 10 and json.loads(rot_lines[-1])["i"] == 39, len(rot_lines)

        # 16. Positive + Negative: target ALERTING wakes Chief local queue even if alert_cmd fails, respects cooldown, redacts secrets
        chief_ev = root / "chief-events.jsonl"
        cfg_chief = root / "chief.json"
        st_chief = root / "chief-state.json"
        ev_chief = root / "chief-wd-events.jsonl"
        fake_wh = "https://discord.com/api/webhooks/1111111111/" + "SyntheticWebhookSecretABC"
        fake_sk = "sk-" + "syntheticAlertSecret1234567890"
        atomic_write_json(
            cfg_chief,
            {
                "version": 1,
                "defaults": {
                    "debounce": 1,
                    "alert_cooldown_s": 600,
                    "chief_events_path": str(chief_ev),
                },
                "targets": [
                    {
                        "name": "discord-down",
                        "enabled": True,
                        "checks": [{"type": "probe", "cmd": "printf ok"}],
                        "heal_cmd": "",
                        "alert_cmd": "echo discord_send",
                    }
                ],
            },
        )
        # alert_cmd fails (rc=1), yet Chief local queue STILL receives redacted SYSTEM_ALERT
        run_cycle(
            cfg_chief,
            st_chief,
            ev_chief,
            now=2000.0,
            check_fn=lambda _c, _t: (False, f"down webhook={fake_wh} key={fake_sk}"),
            cmd_runner=lambda _c, _t: (1, "", f"fail {fake_wh}"),
        )
        assert chief_ev.exists(), "chief-events.jsonl must be written even when alert_cmd fails"
        _assert_mode_0600(chief_ev)
        c_lines = [json.loads(x) for x in chief_ev.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert len(c_lines) == 1 and c_lines[0]["event"] == "SYSTEM_ALERT"
        assert c_lines[0]["key"] == "discord-down" and c_lines[0]["level"] == "bad"
        raw_chief_txt = chief_ev.read_text(encoding="utf-8")
        assert "SyntheticWebhookSecretABC" not in raw_chief_txt and fake_sk not in raw_chief_txt
        assert "[REDACTED:" in raw_chief_txt
        # Next tick inside cooldown must NOT append a duplicate SYSTEM_ALERT
        run_cycle(
            cfg_chief,
            st_chief,
            ev_chief,
            now=2060.0,
            check_fn=lambda _c, _t: (False, "still down"),
            cmd_runner=lambda _c, _t: (0, "ok", ""),
        )
        c_lines2 = [json.loads(x) for x in chief_ev.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert len(c_lines2) == 1, f"expected cooldown dedupe, got {len(c_lines2)}"

        # 17. Positive + Negative: alert_bridges bootstrap safety, infra filtering, cooldown dedup, chatter drop, secret redaction, fault isolation
        b_chief = root / "bridge-chief-events.jsonl"
        cfg_bridge = root / "bridge.json"
        st_bridge = root / "bridge-state.json"
        ev_bridge = root / "bridge-events.jsonl"
        atomic_write_json(
            cfg_bridge,
            {
                "version": 1,
                "defaults": {"alert_cooldown_s": 900, "chief_events_path": str(b_chief)},
                "targets": [],
                "alert_bridges": [
                    {
                        "name": "remote-ops",
                        "enabled": True,
                        "cmd": "poll-remote",
                        "cooldown_s": 900,
                        "allowed_levels": ["warn", "bad"],
                        "exclude_key_prefixes": ["watch:stream_", "ask:", "central:broadcast:", "lp:"],
                        "exclude_title_substrings": ["開播", "下播", "收播"],
                    }
                ],
            },
        )

        # 17a. Bootstrap run (cursor == "") records cursor=100 and emits ZERO historical alerts
        def _bridge_boot(_cmd: str, _to: int, env: dict[str, str]) -> tuple[int, str, str]:
            assert env.get("WATCHDOG_ALERT_CURSOR") == ""
            return 0, json.dumps({
                "cursor": "100",
                "alerts": [{"id": 99, "key": "old:bad", "level": "bad", "title": "old", "detail": "old"}],
            }), ""

        st_b1 = run_cycle(cfg_bridge, st_bridge, ev_bridge, now=3000.0, bridge_runner=_bridge_boot)
        assert st_b1["bridges"]["remote-ops"]["cursor"] == "100"
        assert not b_chief.exists(), "bootstrap must not emit historical alerts"

        # 17b. Next poll: 1 valid infra alert + 1 same-key dup + 1 old-id replay + 1 info + 3 chatter + 1 secret-laden warn
        def _bridge_poll(_cmd: str, _to: int, env: dict[str, str]) -> tuple[int, str, str]:
            assert env.get("WATCHDOG_ALERT_CURSOR") == "100"
            return 0, json.dumps({
                "cursor": "108",
                "alerts": [
                    {"id": 100, "key": "replay:old", "level": "bad", "title": "replayed", "detail": ""},
                    {"id": 101, "key": "watch:exit_online", "level": "info", "title": "recovered", "detail": ""},
                    {"id": 102, "key": "watch:stream_start", "level": "warn", "title": "stream started", "detail": ""},
                    {"id": 103, "key": "central:broadcast:s01", "level": "warn", "title": "normal end", "detail": ""},
                    {"id": 104, "key": "watch:other", "level": "warn", "title": "主播開播了", "detail": ""},
                    {"id": 105, "key": "watch:exit_offline", "level": "bad", "title": "exit offline", "detail": "no heartbeat 3m"},
                    {"id": 106, "key": "watch:exit_offline", "level": "bad", "title": "exit offline again", "detail": "dup in cooldown"},
                    {"id": 107, "key": "recorder:gs3_probing", "level": "warn", "title": "gs3 probe", "detail": f"leaked {fake_wh}"},
                ],
            }), ""

        st_b2 = run_cycle(cfg_bridge, st_bridge, ev_bridge, now=3100.0, bridge_runner=_bridge_poll)
        assert st_b2["bridges"]["remote-ops"]["cursor"] == "108"
        assert st_b2["bridges"]["remote-ops"]["emitted_count"] == 2
        assert st_b2["bridges"]["remote-ops"]["suppressed_count"] == 6
        b_lines = [json.loads(x) for x in b_chief.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert [x["key"] for x in b_lines] == ["watch:exit_offline", "recorder:gs3_probing"]
        assert "SyntheticWebhookSecretABC" not in b_chief.read_text(encoding="utf-8")
        assert "[REDACTED:DISCORD_WEBHOOK]" in b_lines[1]["detail"]

        # 17c. Bridge command failure does NOT advance cursor or crash run_cycle
        st_b3 = run_cycle(
            cfg_bridge,
            st_bridge,
            ev_bridge,
            now=3200.0,
            bridge_runner=lambda _c, _t, _e: (255, "", "ssh failed"),
        )
        assert st_b3["bridges"]["remote-ops"]["cursor"] == "108"
        assert st_b3["bridges"]["remote-ops"]["last_ok"] is False

        # 18. Positive + Negative + Mutation Sanity: pure-reflect emitter hook (unhealed, repeat heal, cooldown, redaction, error isolation)
        learn_sig = root / "learn-signals.jsonl"
        learn_cur = root / "learn-signals.cursor"
        learn_ins = root / "INSIGHTS.local.md"
        learn_prop = root / "learn-proposals.jsonl"
        learn_chief = root / "learn-chief-events.jsonl"
        cfg_learn = root / "learn.json"
        st_learn = root / "learn-state.json"
        ev_learn = root / "learn-events.jsonl"
        atomic_write_json(
            cfg_learn,
            {
                "version": 1,
                "defaults": {
                    "debounce": 2,
                    "heal_cooldown_s": 300,
                    "alert_cooldown_s": 600,
                    "chief_events_path": str(learn_chief),
                    "learn_signals_path": str(learn_sig),
                    "learn_signal_cooldown_s": 1200,
                },
                "targets": [
                    {
                        "name": "flaky-svc",
                        "enabled": True,
                        "checks": [{"type": "probe", "cmd": "printf ok"}],
                        "heal_cmd": "echo heal",
                        "alert_cmd": "echo alert",
                    }
                ],
            },
        )
        # 18a. Transient blip + single successful self-heal emit ZERO learn signals
        run_cycle(cfg_learn, st_learn, ev_learn, now=4000.0, check_fn=lambda _c, _t: (False, "blip"), cmd_runner=fake_runner)
        run_cycle(cfg_learn, st_learn, ev_learn, now=4010.0, check_fn=lambda _c, _t: (True, "ok"), cmd_runner=fake_runner)
        run_cycle(cfg_learn, st_learn, ev_learn, now=4100.0, check_fn=lambda _c, _t: (False, "d1"), cmd_runner=fake_runner)
        run_cycle(cfg_learn, st_learn, ev_learn, now=4110.0, check_fn=lambda _c, _t: (False, "d2"), cmd_runner=fake_runner)
        run_cycle(cfg_learn, st_learn, ev_learn, now=4120.0, check_fn=lambda _c, _t: (True, "healed"), cmd_runner=fake_runner)
        assert not learn_sig.exists(), "transient blip or single successful heal must not emit learn signals"

        # 18b. Repeat self-heal within 24h emits 1 redacted repeat_failure signal and respects cooldown
        run_cycle(cfg_learn, st_learn, ev_learn, now=4500.0, check_fn=lambda _c, _t: (False, "f1"), cmd_runner=fake_runner)
        st_l1 = run_cycle(
            cfg_learn,
            st_learn,
            ev_learn,
            now=4510.0,
            check_fn=lambda _c, _t: (False, f"flap webhook={fake_wh} key={fake_sk}"),
            cmd_runner=fake_runner,
        )
        assert st_l1["targets"]["flaky-svc"]["learn_signal_count"] == 1, st_l1
        assert learn_sig.exists(), "repeat heal must emit learn signal"
        _assert_mode_0600(learn_sig)
        raw_sig_txt = learn_sig.read_text(encoding="utf-8")
        assert "SyntheticWebhookSecretABC" not in raw_sig_txt and fake_sk not in raw_sig_txt
        assert "[REDACTED:" in raw_sig_txt
        sig_rec = json.loads(raw_sig_txt.splitlines()[0])
        assert sig_rec["kind"] == "repeat_failure" and sig_rec["source"] == "pure-watchdog"
        assert sig_rec["target"] == "insights" and sig_rec["evidence_ref"] == "watchdog:flaky-svc:4510"

        # Still failing -> ALERTING inside learn_signal_cooldown_s (1200s) does NOT emit duplicate
        st_l2 = run_cycle(
            cfg_learn,
            st_learn,
            ev_learn,
            now=4520.0,
            check_fn=lambda _c, _t: (False, "still down"),
            cmd_runner=fake_runner,
        )
        assert st_l2["targets"]["flaky-svc"]["state"] == "ALERTING"
        assert st_l2["targets"]["flaky-svc"]["learn_signal_count"] == 1
        assert len(learn_sig.read_text(encoding="utf-8").splitlines()) == 1

        # After cooldown expires (> 4510 + 1200), unhealed ALERTING emits 2nd signal
        st_l3 = run_cycle(
            cfg_learn,
            st_learn,
            ev_learn,
            now=5800.0,
            check_fn=lambda _c, _t: (False, "still down after cooldown"),
            cmd_runner=fake_runner,
        )
        assert st_l3["targets"]["flaky-svc"]["learn_signal_count"] == 2
        assert len(learn_sig.read_text(encoding="utf-8").splitlines()) == 2

        # End-to-end check: pure-reflect.py process consumes emitted signals cleanly into temp INSIGHTS.local.md
        rc_pr, out_pr, err_pr = run_cmd(
            [
                sys.executable,
                str(Path(__file__).resolve().parent / "pure-reflect.py"),
                "process",
                "--signals",
                str(learn_sig),
                "--cursor",
                str(learn_cur),
                "--insights",
                str(learn_ins),
                "--proposals",
                str(learn_prop),
                "--chief-events",
                str(learn_chief),
            ],
            timeout_s=10.0,
        )
        assert rc_pr == 0, (rc_pr, out_pr, err_pr)
        pr_res = json.loads(out_pr)
        assert pr_res["written"] == 1 and pr_res["deduped"] == 1 and pr_res["rejected"] == 0, pr_res
        assert learn_ins.exists() and "flaky-svc" in learn_ins.read_text(encoding="utf-8")

        # 18c. Negative + Mutation Sanity: failing pure-reflect emitter never blocks/crashes watchdog or alerts
        cfg_fail = root / "learn-fail.json"
        st_fail = root / "learn-fail-state.json"
        ev_fail = root / "learn-fail-events.jsonl"
        chief_fail = root / "learn-fail-chief.jsonl"
        atomic_write_json(
            cfg_fail,
            {
                "version": 1,
                "defaults": {
                    "debounce": 1,
                    "alert_cooldown_s": 600,
                    "chief_events_path": str(chief_fail),
                    "learn_signals_path": str(root / "fail-learn-signals.jsonl"),
                },
                "targets": [
                    {
                        "name": "broken-hook-svc",
                        "enabled": True,
                        "checks": [{"type": "probe", "cmd": "printf ok"}],
                        "heal_cmd": "",
                        "alert_cmd": "echo alert",
                    }
                ],
            },
        )
        fault_hits = 0

        def _broken_emitter(**_kw: Any) -> dict[str, Any]:
            nonlocal fault_hits
            fault_hits += 1
            raise RuntimeError("pure-reflect exploded")

        calls.clear()
        st_f = run_cycle(
            cfg_fail,
            st_fail,
            ev_fail,
            now=6000.0,
            check_fn=lambda _c, _t: (False, "hard down"),
            cmd_runner=fake_runner,
            learn_emitter=_broken_emitter,
        )
        assert fault_hits == 1, "mutation sanity failed: injected emitter fault did not trigger"
        assert st_f["targets"]["broken-hook-svc"]["state"] == "ALERTING"
        assert st_f["targets"]["broken-hook-svc"]["alert_count"] == 1
        assert st_f["targets"]["broken-hook-svc"]["chief_alert_count"] == 1
        assert st_f["targets"]["broken-hook-svc"]["learn_signal_count"] == 0
        assert st_f["targets"]["broken-hook-svc"]["last_learn_signal_ts"] == 0.0
        assert chief_fail.exists()
        fail_evs = [json.loads(x) for x in ev_fail.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert any(e.get("action") == "learn_signal" and e.get("rc") == -1 for e in fail_evs), fail_evs

        # Missing pure-reflect script path raises cleanly in loader
        try:
            _load_pure_reflect_emitter(root / "does-not-exist-reflect.py")
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("missing pure-reflect script must raise FileNotFoundError")

        # 19. Positive + Negative: enabled=false targets skip cleanly (including previously ALERTING)
        dis_chief = root / "disabled-chief.jsonl"
        dis_learn = root / "disabled-learn.jsonl"
        cfg_dis = root / "disabled.json"
        st_dis = root / "disabled-state.json"
        ev_dis = root / "disabled-events.jsonl"
        atomic_write_json(
            cfg_dis,
            {
                "version": 1,
                "defaults": {
                    "debounce": 1,
                    "alert_cooldown_s": 0,
                    "chief_events_path": str(dis_chief),
                    "learn_signals_path": str(dis_learn),
                },
                "targets": [
                    {
                        "name": "off-new",
                        "enabled": False,
                        "checks": [{"type": "probe", "cmd": "exit 1"}],
                        "heal_cmd": "echo heal",
                        "alert_cmd": "echo alert",
                    },
                    {
                        "name": "off-was-alerting",
                        "enabled": False,
                        "checks": [{"type": "probe", "cmd": "exit 1"}],
                        "heal_cmd": "",
                        "alert_cmd": "echo alert",
                    },
                    {
                        "name": "on-failing",
                        "enabled": True,
                        "checks": [{"type": "probe", "cmd": "printf down; exit 1"}],
                        "heal_cmd": "",
                        "alert_cmd": "echo alert",
                    },
                ],
            },
        )
        atomic_write_json(
            st_dis,
            {
                "version": 1,
                "updated_at": "",
                "targets": {
                    "off-was-alerting": {
                        **default_target_state(),
                        "state": "ALERTING",
                        "consecutive_failures": 5,
                        "last_reason": "old failure",
                    }
                },
                "bridges": {},
            },
        )
        checked_cmds: list[str] = []
        calls.clear()

        def _track_check(chk: dict[str, Any], _ts: float) -> tuple[bool, str]:
            checked_cmds.append(str(chk.get("cmd", "")))
            return False, "real failure"

        st_d = run_cycle(
            cfg_dis,
            st_dis,
            ev_dis,
            now=7000.0,
            check_fn=_track_check,
            cmd_runner=fake_runner,
        )
        assert checked_cmds == ["printf down; exit 1"], checked_cmds
        assert "off-new" not in st_d["targets"]
        assert st_d["targets"]["off-was-alerting"]["consecutive_failures"] == 5
        assert st_d["targets"]["off-was-alerting"]["alert_count"] == 0
        assert st_d["targets"]["on-failing"]["state"] == "ALERTING"
        assert len(calls) == 1 and "on-failing" in calls[0], calls
        dis_chief_lines = [json.loads(x) for x in dis_chief.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert [x["key"] for x in dis_chief_lines] == ["on-failing"], dis_chief_lines

        # 20. Positive + Negative: SSH ControlMaster stale_socket guard without suppressing real failures
        assert _parse_ssh_control_socket('ssh -o ConnectTimeout=5 -S /tmp/a.sock root@host1 "docker ps"') == (
            "/tmp/a.sock",
            "host1",
        )
        assert _parse_ssh_control_socket("/usr/bin/ssh -S/tmp/b.sock host2 true") == ("/tmp/b.sock", "host2")
        assert _parse_ssh_control_socket("ssh -S none root@host3 true") is None
        assert _parse_ssh_control_socket("ssh -S ~/.ssh/%C root@host4 true") is None
        assert _parse_ssh_control_socket('ssh root@host5 "grep -S /nope /etc/hosts"') is None
        assert _parse_ssh_control_socket('echo "ssh -S /nope.sock root@host6"') is None

        missing_sock = root / "missing.sock"
        existing_sock = root / "existing.sock"
        existing_sock.write_text("", encoding="utf-8")
        orig_run_shell = globals()["_run_shell"]
        shell_calls: list[str] = []
        try:
            # 20a. optional_socket=true + missing socket skips before invoking shell
            def _shell_unresolvable(cmd: str, timeout_s: int = 10, env: dict[str, str] | None = None) -> tuple[int, str, str]:
                shell_calls.append(cmd)
                return 255, "", "ssh: Could not resolve hostname unresolvable.invalid: Temporary failure in name resolution"

            globals()["_run_shell"] = _shell_unresolvable
            ok_opt, det_opt = run_check(
                {
                    "type": "probe",
                    "cmd": f"ssh -S {shlex.quote(str(missing_sock))} root@unresolvable.invalid true",
                    "optional_socket": True,
                },
                now=7100.0,
            )
            assert ok_opt and det_opt.startswith(STALE_SOCKET_PREFIX), (ok_opt, det_opt)
            assert shell_calls == [], f"optional missing socket should skip shell: {shell_calls}"

            # 20b. Default (no optional_socket) + missing socket + unresolvable host -> stale_socket, single info log, zero alerts
            sock_chief = root / "sock-chief.jsonl"
            cfg_sock = root / "sock.json"
            st_sock = root / "sock-state.json"
            ev_sock = root / "sock-events.jsonl"
            atomic_write_json(
                cfg_sock,
                {
                    "version": 1,
                    "defaults": {"debounce": 1, "alert_cooldown_s": 0, "chief_events_path": str(sock_chief)},
                    "targets": [
                        {
                            "name": "stale-target",
                            "enabled": True,
                            "checks": [
                                {
                                    "type": "probe",
                                    "cmd": f"ssh -S {shlex.quote(str(missing_sock))} root@unresolvable.invalid true",
                                }
                            ],
                            "heal_cmd": "echo heal",
                            "alert_cmd": "echo alert",
                        }
                    ],
                },
            )
            calls.clear()
            st_s1 = run_cycle(cfg_sock, st_sock, ev_sock, now=7110.0, cmd_runner=fake_runner)
            st_s2 = run_cycle(cfg_sock, st_sock, ev_sock, now=7140.0, cmd_runner=fake_runner)
            assert st_s1["targets"]["stale-target"]["state"] == "HEALTHY"
            assert st_s1["targets"]["stale-target"]["stale_socket"] is True
            assert st_s2["targets"]["stale-target"]["stale_socket"] is True
            assert st_s2["targets"]["stale-target"]["consecutive_failures"] == 0
            assert calls == [], calls
            assert not sock_chief.exists(), "stale_socket must not emit chief_alert"
            s_evs = [json.loads(x) for x in ev_sock.read_text(encoding="utf-8").splitlines() if x.strip()]
            stale_evs = [e for e in s_evs if e.get("action") == "stale_socket"]
            assert len(stale_evs) == 1 and stale_evs[0]["level"] == "info", s_evs

            # 20c. Multi-check target: stale_socket + failing real check still triggers ALERTING
            cfg_mix = root / "mix.json"
            st_mix = root / "mix-state.json"
            ev_mix = root / "mix-events.jsonl"
            atomic_write_json(
                cfg_mix,
                {
                    "version": 1,
                    "defaults": {"debounce": 1, "alert_cooldown_s": 0},
                    "targets": [
                        {
                            "name": "mixed",
                            "enabled": True,
                            "checks": [
                                {
                                    "type": "probe",
                                    "cmd": f"ssh -S {shlex.quote(str(missing_sock))} root@unresolvable.invalid true",
                                    "optional_socket": True,
                                },
                                {"type": "probe", "cmd": "printf boom; exit 1"},
                            ],
                            "heal_cmd": "",
                            "alert_cmd": "echo alert",
                        }
                    ],
                },
            )
            calls.clear()
            globals()["_run_shell"] = lambda _c, timeout_s=10, env=None: (1, "boom", "")
            st_m = run_cycle(cfg_mix, st_mix, ev_mix, now=7150.0, cmd_runner=fake_runner)
            assert st_m["targets"]["mixed"]["state"] == "ALERTING", st_m
            assert len(calls) == 1 and "mixed" in calls[0], calls

            # 20d. Negative: missing socket + resolvable host timeout MUST still fail
            globals()["_run_shell"] = lambda _c, timeout_s=10, env=None: (255, "", "ssh: connect to host db.internal port 22: Connection timed out")
            ok_to, det_to = run_check(
                {
                    "type": "probe",
                    "cmd": f"ssh -S {shlex.quote(str(missing_sock))} root@db.internal true",
                },
                now=7160.0,
            )
            assert not ok_to and not det_to.startswith(STALE_SOCKET_PREFIX), (ok_to, det_to)

            # 20e. Negative: existing socket (even with optional_socket=true and DNS error) MUST still fail
            shell_calls.clear()
            globals()["_run_shell"] = _shell_unresolvable
            ok_ex, det_ex = run_check(
                {
                    "type": "probe",
                    "cmd": f"ssh -S {shlex.quote(str(existing_sock))} root@unresolvable.invalid true",
                    "optional_socket": True,
                },
                now=7170.0,
            )
            assert len(shell_calls) == 1, "existing socket must still run shell probe"
            assert not ok_ex and not det_ex.startswith(STALE_SOCKET_PREFIX), (ok_ex, det_ex)

            # 20f. Negative: real failing probe without -S still triggers ALERTING
            globals()["_run_shell"] = lambda _c, timeout_s=10, env=None: (255, "", "ssh: Could not resolve hostname unresolvable.invalid: Name or service not known")
            ok_nosock, det_nosock = run_check(
                {"type": "probe", "cmd": "ssh root@unresolvable.invalid true"},
                now=7180.0,
            )
            assert not ok_nosock and not det_nosock.startswith(STALE_SOCKET_PREFIX), (ok_nosock, det_nosock)

            # 20g. Positive: stale_socket clears once probe recovers
            globals()["_run_shell"] = lambda _c, timeout_s=10, env=None: (0, "ok", "")
            st_s3 = run_cycle(cfg_sock, st_sock, ev_sock, now=7190.0, cmd_runner=fake_runner)
            assert st_s3["targets"]["stale-target"]["stale_socket"] is False
            assert st_s3["targets"]["stale-target"]["state"] == "HEALTHY"
        finally:
            globals()["_run_shell"] = orig_run_shell

        _assert_mode_0600(state_path)
        _assert_mode_0600(events_path)

    print("SELFTEST_OK: 20/20 checks passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-token 3-layer FSM watchdog")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Run one watchdog cycle")
    group.add_argument("--status", action="store_true", help="Show current FSM state per target")
    group.add_argument("--init", action="store_true", help="Create template config file")
    group.add_argument("--selftest", action="store_true", help="Run offline positive+negative selftest")

    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE_PATH)
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS_PATH)
    parser.add_argument("--force", action="store_true", help="Overwrite existing config on --init")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.init:
        return cmd_init(args.config, force=args.force)
    if args.status:
        return cmd_status(args.state)
    if args.check:
        run_cycle(args.config, args.state, args.events)
        return cmd_status(args.state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
