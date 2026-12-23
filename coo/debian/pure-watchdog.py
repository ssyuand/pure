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

from pure_lib import atomic_write_0600, flock_guard, rotate_jsonl, run_cmd  # noqa: E402

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "pure" / "watchdog.json"
DEFAULT_STATE_PATH = Path.home() / ".local" / "state" / "pure" / "watchdog-state.json"
DEFAULT_EVENTS_PATH = Path.home() / ".local" / "state" / "pure" / "watchdog-events.jsonl"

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

TEMPLATE_CONFIG: dict[str, Any] = {
    "version": 1,
    "defaults": {
        "debounce": 2,
        "heal_cooldown_s": 300,
        "alert_cooldown_s": 900,
        "alert_cmd": "",
    },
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
        "last_reason": "init",
        "heal_attempts": 0,
        "alert_count": 0,
    }


def _run_shell(cmd: str, timeout_s: int = 10, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    return run_cmd(cmd, timeout_s=timeout_s, shell=True, env=env)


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
        timeout_s = int(check.get("timeout_s", 10))
        expect_contains = check.get("expect_contains")
        expect_equals = check.get("expect_equals")
        try:
            rc, out, err = _run_shell(cmd, timeout_s=timeout_s)
        except subprocess.TimeoutExpired:
            return False, f"probe timeout after {timeout_s}s"
        except OSError as exc:
            return False, f"probe exec error: {exc}"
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
) -> None:
    if not heal_cmd:
        return
    last_heal_ts = float(tstate.get("last_heal_ts", 0.0))
    if last_heal_ts > 0 and now - last_heal_ts < cooldown_s:
        return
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


def _maybe_run_alert(
    target_name: str,
    tstate: dict[str, Any],
    alert_cmd: str,
    cooldown_s: float,
    reason: str,
    now: float,
    events_path: Path,
    runner: Callable[[str, int], tuple[int, str, str]],
) -> None:
    if not alert_cmd:
        return
    last_alert_ts = float(tstate.get("last_alert_ts", 0.0))
    if last_alert_ts > 0 and now - last_alert_ts < cooldown_s:
        return
    msg = f"[pure-watchdog] {target_name} ALERTING: {reason}"
    try:
        if runner is _run_shell:
            argv = shlex.split(alert_cmd) + [msg]
            rc, out, err = run_cmd(argv, timeout_s=20, shell=False)
        else:
            cmd = f"{alert_cmd} {shlex.quote(msg)}"
            rc, out, err = runner(cmd, 20)
        detail = f"alert rc={rc}" + (f" err={err[:80]}" if err else "")
    except Exception as exc:
        rc = -1
        detail = f"alert error={exc}"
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


def run_cycle(
    config_path: Path,
    state_path: Path,
    events_path: Path,
    now: float | None = None,
    check_fn: Callable[[dict[str, Any], float], tuple[bool, str]] = run_check,
    cmd_runner: Callable[[str, int], tuple[int, str, str]] = _run_shell,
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

        state = load_json(state_path, {"version": 1, "updated_at": "", "targets": {}}, allow_corrupt=True)
        targets_state = state.setdefault("targets", {})
        if not isinstance(targets_state, dict):
            targets_state = {}
            state["targets"] = targets_state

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

            tstate = targets_state.setdefault(name, default_target_state())
            tstate["last_check_ts"] = ts

            all_ok = True
            reasons: list[str] = []
            for chk in target.get("checks", []):
                ok, detail = check_fn(chk, ts)
                reasons.append(detail)
                if not ok:
                    all_ok = False
                    break
            summary = "; ".join(reasons) if reasons else "no checks configured"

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
                            _maybe_run_heal(name, tstate, heal_cmd, heal_cd, ts, events_path, cmd_runner)
                        else:
                            _transition(name, tstate, "ALERTING", f"unhealed_failure: {summary}", ts, events_path)
                            _maybe_run_alert(name, tstate, alert_cmd, alert_cd, summary, ts, events_path, cmd_runner)
                elif cur == "SUSPECT":
                    if fails >= debounce:
                        if heal_cmd:
                            _transition(name, tstate, "HEALING", summary, ts, events_path)
                            _maybe_run_heal(name, tstate, heal_cmd, heal_cd, ts, events_path, cmd_runner)
                        else:
                            _transition(name, tstate, "ALERTING", f"unhealed_failure: {summary}", ts, events_path)
                            _maybe_run_alert(name, tstate, alert_cmd, alert_cd, summary, ts, events_path, cmd_runner)
                    else:
                        _transition(name, tstate, "SUSPECT", summary, ts, events_path)
                elif cur == "HEALING":
                    _transition(name, tstate, "ALERTING", f"still_failing_after_heal: {summary}", ts, events_path)
                    _maybe_run_alert(name, tstate, alert_cmd, alert_cd, summary, ts, events_path, cmd_runner)
                elif cur == "ALERTING":
                    _transition(name, tstate, "ALERTING", summary, ts, events_path)
                    if ts - float(tstate.get("last_heal_ts", 0.0)) >= heal_cd and heal_cmd:
                        _transition(name, tstate, "HEALING", f"retry_heal: {summary}", ts, events_path)
                        _maybe_run_heal(name, tstate, heal_cmd, heal_cd, ts, events_path, cmd_runner)
                    else:
                        _maybe_run_alert(name, tstate, alert_cmd, alert_cd, summary, ts, events_path, cmd_runner)
                elif cur == "RECOVERED":
                    _transition(name, tstate, "SUSPECT", summary, ts, events_path)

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
    state = load_json(state_path, {"targets": {}})
    targets = state.get("targets", {})
    if not targets:
        print("No tracked targets.")
        return 0
    print(f"updated_at={state.get('updated_at', '')}")
    for name in sorted(targets):
        t = targets[name]
        print(
            f"{name}: state={t.get('state')} fails={t.get('consecutive_failures', 0)} "
            f"heals={t.get('heal_attempts', 0)} alerts={t.get('alert_count', 0)} "
            f"reason={t.get('last_reason', '')}"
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

        _assert_mode_0600(state_path)
        _assert_mode_0600(events_path)

    print("SELFTEST_OK: 15/15 checks passed")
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
