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
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "pure" / "watchdog.json"
DEFAULT_STATE_PATH = Path.home() / ".local" / "state" / "pure" / "watchdog-state.json"
DEFAULT_EVENTS_PATH = Path.home() / ".local" / "state" / "pure" / "watchdog-events.jsonl"

STATES = ("HEALTHY", "SUSPECT", "HEALING", "ALERTING", "RECOVERED")

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "HEALTHY": frozenset({"HEALTHY", "SUSPECT"}),
    "SUSPECT": frozenset({"HEALTHY", "SUSPECT", "HEALING"}),
    "HEALING": frozenset({"HEALING", "RECOVERED", "ALERTING"}),
    "ALERTING": frozenset({"ALERTING", "HEALING", "RECOVERED"}),
    "RECOVERED": frozenset({"HEALTHY", "SUSPECT"}),
}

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
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def append_event(path: Path, event: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, sort_keys=True) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def load_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        return json.loads(json.dumps(default))
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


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
    proc = subprocess.run(
        ["/bin/sh", "-c", cmd],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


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
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        except OSError as exc:
            return False, f"systemd exec error: {exc}"
        out = (proc.stdout or "").strip()
        if proc.returncode == 0 and out == "active":
            return True, f"systemd {unit}=active"
        return False, f"systemd {unit}={out or f'rc={proc.returncode}'}"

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
        target_path = Path(os.path.expanduser(str(check.get("path", ""))))
        max_age_s = float(check.get("max_age_s", 300.0))
        if not str(target_path):
            return False, "file_freshness missing 'path'"
        if not target_path.exists():
            return False, f"file missing: {target_path}"
        age_s = now - target_path.stat().st_mtime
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
        if rc != 0:
            return False, f"probe rc={rc} err={err[:120]}"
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
    tstate["last_alert_ts"] = now
    tstate["alert_count"] = int(tstate.get("alert_count", 0)) + 1
    msg = f"[pure-watchdog] {target_name} ALERTING: {reason}"
    cmd = f"{alert_cmd} {json.dumps(msg)}"
    try:
        rc, out, err = runner(cmd, 20)
        detail = f"alert rc={rc}" + (f" err={err[:80]}" if err else "")
    except Exception as exc:
        rc = -1
        detail = f"alert error={exc}"
    append_event(
        events_path,
        {
            "ts": utc_now_iso(now),
            "target": target_name,
            "action": "alert",
            "rc": rc,
            "reason": detail,
            "alert_count": tstate["alert_count"],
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
    ts = time.time() if now is None else now
    cfg = load_json(config_path, {"version": 1, "defaults": {}, "targets": []})
    defaults = cfg.get("defaults", {})
    default_debounce = max(1, int(defaults.get("debounce", 2)))
    default_heal_cd = float(defaults.get("heal_cooldown_s", 300.0))
    default_alert_cd = float(defaults.get("alert_cooldown_s", 900.0))
    default_alert_cmd = str(defaults.get("alert_cmd", "")).strip()

    state = load_json(state_path, {"version": 1, "updated_at": "", "targets": {}})
    targets_state = state.setdefault("targets", {})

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
                    _transition(name, tstate, "HEALING", summary, ts, events_path)
                    _maybe_run_heal(name, tstate, heal_cmd, heal_cd, ts, events_path, cmd_runner)
            elif cur == "SUSPECT":
                if fails >= debounce:
                    _transition(name, tstate, "HEALING", summary, ts, events_path)
                    _maybe_run_heal(name, tstate, heal_cmd, heal_cd, ts, events_path, cmd_runner)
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

        # 7. Real probe check rejects empty output even with exit code 0
        ok, _ = run_check({"type": "probe", "cmd": "true"}, now=700.0)
        assert not ok, "probe must reject empty stdout"
        ok, _ = run_check({"type": "probe", "cmd": "printf alive", "expect_contains": "alive"}, now=700.0)
        assert ok

        _assert_mode_0600(state_path)
        _assert_mode_0600(events_path)

    print("SELFTEST_OK: 7/7 checks passed")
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
