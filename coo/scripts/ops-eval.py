#!/usr/bin/env python3
"""Fast (~1s) runnable regression eval suite for historical pitfalls & hard guards.

Pure Python stdlib, read-only against live state (uses tempdirs for mutations).
Host-specific private invariants live outside git in `~/.config/pure/eval-targets.json`
(optional; skipped cleanly when absent). Prints PASS/FAIL/SKIP per check and exits 0
iff zero checks FAIL.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import math
import os
import pathlib
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time

HOME = pathlib.Path.home()
PURE_REPO = pathlib.Path(__file__).resolve().parents[2]
LOCAL_BIN = HOME / ".local/bin"
RELEASE_BIN = PURE_REPO / "coo/rust/target/release"


def find_bin(*names: str) -> pathlib.Path | None:
    dirs: list[pathlib.Path] = []
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        dirs.append(pathlib.Path(env_dir).expanduser())
    dirs.extend([LOCAL_BIN, RELEASE_BIN])
    for d in dirs:
        for name in names:
            cand = d / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
    return None


def _find_pre_tool_guard_bin() -> pathlib.Path | None:
    b = find_bin("pure-pre-tool-guard")
    if b is None:
        dbg = PURE_REPO / "coo/rust/target/debug/pure-pre-tool-guard"
        if dbg.is_file() and os.access(dbg, os.X_OK):
            b = dbg
    return b


def _find_pure_guards_bin() -> pathlib.Path | None:
    b = find_bin("pure-guards")
    if b is None:
        dbg = PURE_REPO / "coo/rust/target/debug/pure-guards"
        if dbg.is_file() and os.access(dbg, os.X_OK):
            b = dbg
    return b


def _eval_pre_tool_guard(
    bin_p: pathlib.Path,
    payload: dict,
    *,
    home: pathlib.Path,
    protected_paths_file: pathlib.Path | None = None,
    extra_args: tuple[str, ...] = (),
    timeout: int = 8,
) -> tuple[str, str, str]:
    """Invoke native Rust `pure-pre-tool-guard` hermetically and return `(decision, reason, raw_stdout)`."""
    env = os.environ.copy()
    env["HOME"] = str(home)
    env.pop("PURE_BANNED_TERMS_FILE", None)
    if protected_paths_file is not None:
        env["PURE_PROTECTED_PATHS_FILE"] = str(protected_paths_file)
    else:
        env.pop("PURE_PROTECTED_PATHS_FILE", None)
    r = subprocess.run(
        [str(bin_p), *extra_args],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=timeout,
        env=env,
    )
    if r.returncode != 0:
        return "error", f"rc={r.returncode} err={r.stderr.strip()[:160]}", r.stdout
    out = r.stdout
    if not out.strip():
        return "allow", "", out
    try:
        obj = json.loads(out)
    except Exception as exc:
        return "error", f"invalid json ({exc}): {out!r}", out
    if not isinstance(obj, dict):
        return "error", f"non-object json: {out!r}", out
    if "hookSpecificOutput" in obj:
        hso = obj.get("hookSpecificOutput")
        if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
            return "deny", str(hso.get("permissionDecisionReason") or ""), out
        return "allow", "", out
    return str(obj.get("decision") or ""), str(obj.get("reason") or ""), out
PRIV_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b"
)


def run(cmd: list[str], stdin: str | None = None, timeout: int = 8) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=stdin,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


SAFE_SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:][A-Za-z0-9@._:-]*$")


def _append_reason(status: str, detail: str, spec: dict) -> tuple[str, str]:
    if status == "FAIL":
        raw = spec.get("reason")
        if isinstance(raw, str) and raw.strip():
            return status, f"{detail} | reason={raw.strip()}"
    return status, detail


def eval_local_target(spec: dict, runner=run) -> tuple[str, str]:
    """Evaluate one generic invariant entry from `~/.config/pure/eval-targets.json`."""
    status, detail = _eval_local_target_core(spec, runner=runner)
    return _append_reason(status, detail, spec)


def _eval_local_target_core(spec: dict, runner=run) -> tuple[str, str]:
    kind = spec.get("type", "")
    required = bool(spec.get("required", True))

    if kind == "command_regex":
        cmd = spec.get("cmd")
        pattern = spec.get("pattern", "")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) and x for x in cmd):
            return "FAIL", f"invalid command_regex cmd: {cmd!r}"
        if not isinstance(pattern, str) or not pattern:
            return "FAIL", f"invalid command_regex pattern: {pattern!r}"
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return "FAIL", f"invalid command_regex pattern {pattern!r}: {exc}"
        try:
            r = runner(cmd, timeout=8)
        except (OSError, subprocess.SubprocessError) as exc:
            return "FAIL", f"command failed ({cmd[0]}): {exc}"
        if r.returncode != 0 and not spec.get("allow_nonzero", False):
            err = (r.stderr or r.stdout or "").strip()[:160]
            return "FAIL", f"command rc={r.returncode}: {err}"
        combined = (r.stdout or "")
        if spec.get("match_stderr", False):
            combined += "\n" + (r.stderr or "")
        if rx.search(combined):
            return "PASS", f"matched /{pattern}/"
        sample = combined.strip().replace("\n", " | ")[:140]
        return "FAIL", f"pattern /{pattern}/ not found in output: {sample!r}"

    if kind == "systemd_enabled":
        scope = spec.get("scope", "user")
        if scope not in ("system", "user"):
            return "FAIL", f"invalid systemd scope: {scope!r}"
        unit = spec.get("unit", "")
        if not isinstance(unit, str) or not SAFE_SYSTEMD_UNIT_RE.fullmatch(unit):
            return "FAIL", f"invalid systemd unit: {unit!r}"
        expected = spec.get("expected", "")
        if expected not in ("enabled", "disabled"):
            return "FAIL", f"invalid expected state: {expected!r}"
        cmd = ["systemctl", "is-enabled", unit] if scope == "system" else ["systemctl", "--user", "is-enabled", unit]
        try:
            r = runner(cmd, timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            return "FAIL", f"{scope}:{unit} check failed: {exc}"
        actual = (r.stdout or "").strip() or (r.stderr or "").strip()
        if expected == "enabled" and r.returncode != 0:
            return "FAIL", f"{scope}:{unit}: expected enabled (rc=0), got {actual!r} (rc={r.returncode})"
        if actual == expected:
            return "PASS", f"{scope}:{unit}={actual}"
        return "FAIL", f"{scope}:{unit}: expected {expected!r}, got {actual!r}"

    raw_path = spec.get("path", "")
    p = pathlib.Path(raw_path).expanduser()

    if kind == "file_mode_max":
        raw_max = spec.get("max_mode", "")
        if not isinstance(raw_max, str) or not re.fullmatch(r"0?[0-7]{3}", raw_max.strip()):
            return "FAIL", f"invalid max_mode: {raw_max!r} (expected octal string like '0600')"
        allowed = int(raw_max.strip(), 8)
        if not raw_path or not p.is_file():
            return ("FAIL" if required else "SKIP"), f"file absent: {raw_path}"
        actual = stat.S_IMODE(p.stat().st_mode)
        extra = actual & ~allowed
        if extra != 0:
            return "FAIL", f"{raw_path}: mode {actual:04o} exceeds max_mode {allowed:04o} (extra={extra:04o})"
        return "PASS", f"{raw_path}: mode {actual:04o} <= {allowed:04o}"

    if not raw_path or not p.is_file():
        return ("FAIL" if required else "SKIP"), f"file absent: {raw_path}"

    if kind == "json_equals":
        key = spec.get("key", "")
        expected = spec.get("equals")
        data = json.loads(p.read_text(encoding="utf-8"))
        actual = data.get(key)
        if actual == expected:
            return "PASS", f"{key}={actual!r}"
        return "FAIL", f"{key}: expected {expected!r}, got {actual!r}"

    if kind == "file_regex":
        pattern = spec.get("pattern", "")
        rx = re.compile(pattern)
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if any(rx.search(ln) for ln in txt.splitlines()):
            return "PASS", f"matched /{pattern}/"
        return "FAIL", f"required match missing: /{pattern}/"

    if kind == "file_not_regex":
        pattern = spec.get("pattern", "")
        rx = re.compile(pattern)
        txt = p.read_text(encoding="utf-8", errors="ignore")
        hits = [ln.strip()[:120] for ln in txt.splitlines() if rx.search(ln)]
        if not hits:
            return "PASS", f"no match for /{pattern}/"
        return "FAIL", f"forbidden match: {hits[0]}"

    if kind == "symptom_map_valid":
        txt = p.read_text(encoding="utf-8")
        missing = [s for s in spec.get("required_scopes", []) if f"`{s}`" not in txt]
        if missing:
            return "FAIL", f"missing scopes: {missing}"
        if spec.get("forbid_private_ips", True):
            ip_hits = PRIV_IP_RE.findall(txt)
            if ip_hits:
                return "FAIL", f"private/CGNAT IP leaked ({len(ip_hits)} hit(s))"
        return "PASS", f"scopes ok, 0 private IPs ({len(txt.splitlines())} lines)"

    return "FAIL", f"unknown eval target type: {kind!r}"


MD_LINK_RE = re.compile(r"\]\(([^)]+)\)")


def _mask_fenced_blocks(txt: str) -> str:
    """Replace contents of fenced code blocks with spaces while preserving line numbers."""
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in txt.splitlines(keepends=True):
        stripped = line.lstrip(" \t")
        m = re.match(r"^(`{3,}|~{3,})", stripped)
        if not in_fence:
            if m:
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                out.append("\n" if line.endswith("\n") else "")
                continue
            out.append(line)
        else:
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len and stripped[len(m.group(1)):].strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
            out.append("\n" if line.endswith("\n") else "")
    return "".join(out)


def _strip_inline_code_spans(line: str) -> str:
    """Replace inline backtick spans with spaces so link checks ignore code examples."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        j = i
        while j < n and line[j] == "`":
            j += 1
        tick = line[i:j]
        close = line.find(tick, j)
        while close != -1 and close + len(tick) < n and line[close + len(tick)] == "`":
            after = close + len(tick)
            while after < n and line[after] == "`":
                after += 1
            close = line.find(tick, after)
        if close != -1:
            out.append(" " * (close + len(tick) - i))
            i = close + len(tick)
        else:
            out.append(tick)
            i = j
    return "".join(out)


def eval_readme_links(
    root: pathlib.Path,
    filenames: tuple[str, ...] = ("README.md", "README.zh-TW.md"),
) -> tuple[str, str]:
    """Validate that all relative markdown links in README files resolve to existing paths."""
    broken: list[str] = []
    checked = 0
    for fn in filenames:
        p = root / fn
        if not p.is_file():
            broken.append(f"{fn}:missing_file")
            continue
        masked = _mask_fenced_blocks(p.read_text(encoding="utf-8"))
        masked = "".join(_strip_inline_code_spans(ln) for ln in masked.splitlines(keepends=True))
        for m in MD_LINK_RE.finditer(masked):
            raw = m.group(1).strip()
            if not raw:
                continue
            target_part = raw.split()[0].strip("<>")
            if target_part.startswith(("http://", "https://", "mailto:", "#")):
                continue
            rel = target_part.split("#", 1)[0].split("?", 1)[0]
            if not rel:
                continue
            checked += 1
            if not (p.parent / rel).exists():
                line_no = masked[: m.start()].count("\n") + 1
                broken.append(f"{fn}:{line_no}->{rel}")
    if broken:
        return "FAIL", f"broken={len(broken)} ({', '.join(broken[:6])})"
    return "PASS", f"files={len(filenames)} links={checked} broken=0"


README_EN_COUNT_RE = re.compile(r"\b(\d+)\s+built-in\s+regression\s+checks\b")
README_EN_ZH_COUNT_RE = re.compile(r"ops-eval\.py`[^|\n]*?（(\d+)\s*項內建檢查")
README_ZHTW_COUNT_RE = re.compile(r"(?<!\d)(\d+)\s*項內建回歸檢查")
RETIRED_DOC_SCRIPTS: tuple[str, ...] = (
    "hygiene-check.sh",
    "pure-tasks.py",
    "pure-task-dispatcher.py",
    "gen-fsm.py",
    "gen-task-fsm.py",
    "chat_fsm_spec_gen.py",
    "task_fsm_spec_gen.py",
    "pre-tool-guard.py",
    "check-ci-pins.py",
    "check-worktree-isolation.py",
)
ACTIVE_DOC_FILES: tuple[str, ...] = (
    "README.md",
    "README.zh-TW.md",
    "docs/GUARD-SETUP.md",
    "docs/GUARD-SETUP.zh-TW.md",
    "docs/ARCHITECTURE.md",
)


def eval_docs_eval_sync(
    root: pathlib.Path,
    expected_builtin_count: int,
) -> tuple[str, str]:
    """Verify README built-in check counts match ops-eval.py and active docs drop retired scripts."""
    errors: list[str] = []
    readme_en = root / "README.md"
    readme_zh = root / "README.zh-TW.md"

    if not readme_en.is_file():
        errors.append("README.md:missing")
    else:
        txt_en = readme_en.read_text(encoding="utf-8")
        en_hits = [int(m.group(1)) for m in README_EN_COUNT_RE.finditer(txt_en)]
        zh_sum_hits = [int(m.group(1)) for m in README_EN_ZH_COUNT_RE.finditer(txt_en)]
        if not en_hits:
            errors.append("README.md:missing_en_count")
        else:
            bad = [n for n in en_hits if n != expected_builtin_count]
            if bad:
                errors.append(f"README.md:en_count={bad}!=expected({expected_builtin_count})")
        if not zh_sum_hits:
            errors.append("README.md:missing_zh_summary_count")
        else:
            bad_zh = [n for n in zh_sum_hits if n != expected_builtin_count]
            if bad_zh:
                errors.append(f"README.md:zh_summary_count={bad_zh}!=expected({expected_builtin_count})")

    if not readme_zh.is_file():
        errors.append("README.zh-TW.md:missing")
    else:
        txt_zh = readme_zh.read_text(encoding="utf-8")
        zh_hits = [int(m.group(1)) for m in README_ZHTW_COUNT_RE.finditer(txt_zh)]
        if not zh_hits:
            errors.append("README.zh-TW.md:missing_count")
        else:
            bad_z = [n for n in zh_hits if n != expected_builtin_count]
            if bad_z:
                errors.append(f"README.zh-TW.md:count={bad_z}!=expected({expected_builtin_count})")

    retired_hits: list[str] = []
    checked_docs = 0
    for rel in ACTIVE_DOC_FILES:
        doc_p = root / rel
        if not doc_p.is_file():
            continue
        checked_docs += 1
        doc_txt = doc_p.read_text(encoding="utf-8")
        for retired in RETIRED_DOC_SCRIPTS:
            if retired in doc_txt:
                retired_hits.append(f"{rel}:{retired}")
    if retired_hits:
        errors.append(f"retired_script_refs={retired_hits}")

    if errors:
        return "FAIL", "; ".join(errors)
    return "PASS", f"count={expected_builtin_count} docs={checked_docs} retired_refs=0"


def parse_iso_expiry(raw: str) -> datetime.datetime | None:
    """Parse ISO date (YYYY-MM-DD -> end of UTC day) or RFC3339/ISO datetime to UTC."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            d = datetime.date.fromisoformat(s)
        except ValueError:
            return None
        return datetime.datetime(d.year, d.month, d.day, 23, 59, 59, 999999, tzinfo=datetime.timezone.utc)
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", s):
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def eval_watchdog_disabled_expiry(
    data: dict,
    now_utc: datetime.datetime | None = None,
) -> tuple[str, str]:
    """Ensure every watchdog target with enabled=false has disabled_reason + unexpired expires_at."""
    now = now_utc if now_utc is not None else datetime.datetime.now(datetime.timezone.utc)
    violations: list[str] = []
    disabled_count = 0
    for target in data.get("targets", []):
        if not isinstance(target, dict):
            continue
        if target.get("enabled", True) is not False:
            continue
        disabled_count += 1
        name = str(target.get("name", "<unnamed>"))
        reason = target.get("disabled_reason")
        if not isinstance(reason, str) or not reason.strip():
            violations.append(f"{name}:missing_disabled_reason")
        exp_raw = target.get("expires_at")
        exp_dt = parse_iso_expiry(exp_raw) if isinstance(exp_raw, str) else None
        if exp_dt is None:
            violations.append(f"{name}:invalid_expires_at")
        elif exp_dt < now:
            violations.append(f"{name}:expired({exp_raw})")
    if violations:
        return "FAIL", "; ".join(violations)
    return "PASS", f"disabled={disabled_count} valid"


FORBIDDEN_DIRECT_CHAT_PATTERNS = (
    "pure-discord",
    "chief-discord",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "discord_webhook",
    "chief-discord-webhook",
)


def is_forbidden_direct_chat_alert_cmd(cmd: str) -> bool:
    """Return True if cmd attempts to post directly to owner Discord chat or webhook."""
    low = cmd.lower()
    try:
        norm = " ".join(shlex.split(cmd)).lower()
    except ValueError:
        norm = low
    return any(pat in low or pat in norm for pat in FORBIDDEN_DIRECT_CHAT_PATTERNS)


def eval_watchdog_no_direct_discord(data: dict) -> tuple[str, str]:
    """Ensure watchdog routes raw alerts to chief_events_path, never direct Discord chat."""
    violations: list[str] = []
    defaults = data.get("defaults")
    def_alert_cmd = ""
    if isinstance(defaults, dict):
        raw_def = defaults.get("alert_cmd")
        if raw_def is None:
            def_alert_cmd = ""
        elif isinstance(raw_def, str):
            def_alert_cmd = raw_def.strip()
        else:
            violations.append("defaults.alert_cmd:non_string")
    if def_alert_cmd:
        if is_forbidden_direct_chat_alert_cmd(def_alert_cmd):
            violations.append("defaults.alert_cmd:forbidden_discord")
        else:
            violations.append("defaults.alert_cmd:non_empty")

    for target in data.get("targets", []):
        if not isinstance(target, dict):
            continue
        name = str(target.get("name", "<unnamed>"))
        raw_cmd = target.get("alert_cmd")
        if isinstance(raw_cmd, str) and raw_cmd.strip() and is_forbidden_direct_chat_alert_cmd(raw_cmd):
            violations.append(f"target:{name}:forbidden_discord")

    for bridge in data.get("alert_bridges", []):
        if not isinstance(bridge, dict):
            continue
        name = str(bridge.get("name", "<unnamed>"))
        if bridge.get("notify_alert_cmd", False) is True:
            violations.append(f"bridge:{name}:notify_alert_cmd_true")
        raw_cmd = bridge.get("alert_cmd")
        if isinstance(raw_cmd, str) and raw_cmd.strip() and is_forbidden_direct_chat_alert_cmd(raw_cmd):
            violations.append(f"bridge:{name}:forbidden_discord")

    if violations:
        return "FAIL", "; ".join(violations)
    return "PASS", "defaults.alert_cmd empty, 0 forbidden cmds, 0 notify_alert_cmd=true"


DESTRUCTIVE_HEAL_CMD_RE = re.compile(
    r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*"
    r"|--recursive\s+--force|--force\s+--recursive)\s+"
    r"(?:/(?:\s|$|\*)|~/?(?:\s|$|\*)|\$HOME/?(?:\s|$|\*))"
    r"|\bmkfs(?:\.\w+)?\b"
    r"|\bdd\b[^\n]*\bof=/dev/"
    r"|\b(?:shutdown|reboot|poweroff|halt)\b",
    re.IGNORECASE,
)


def _is_finite_pos_number(val: object, max_val: float | None = None) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    if not math.isfinite(val) or val <= 0:
        return False
    if max_val is not None and val > max_val:
        return False
    return True


def eval_watchdog_preventive_probes(data: dict) -> tuple[str, str]:
    """Validate enabled watchdog targets: checks/cmd, finite interval_s/timeout_s/heal_timeout_s, safe heal_cmd, alert_cmd."""
    violations: list[str] = []
    probe_count = 0
    interval_count = 0
    for target in data.get("targets", []):
        if not isinstance(target, dict):
            continue
        if target.get("enabled", True) is False:
            continue
        name = str(target.get("name", "<unnamed>"))
        if "interval_s" in target:
            interval_count += 1
            if not _is_finite_pos_number(target.get("interval_s")):
                violations.append(f"{name}:invalid_interval_s")
        if "heal_timeout_s" in target and not _is_finite_pos_number(target.get("heal_timeout_s"), max_val=120.0):
            violations.append(f"{name}:invalid_heal_timeout_s")
        checks = target.get("checks")
        if not isinstance(checks, list) or not checks:
            violations.append(f"{name}:empty_checks")
        else:
            for idx, chk in enumerate(checks):
                if not isinstance(chk, dict):
                    violations.append(f"{name}:check[{idx}]:non_dict")
                    continue
                if chk.get("type") == "probe":
                    probe_count += 1
                    cmd = chk.get("cmd")
                    if not isinstance(cmd, str) or not cmd.strip():
                        violations.append(f"{name}:probe[{idx}]:missing_cmd")
                    if "timeout_s" in chk and not _is_finite_pos_number(chk.get("timeout_s"), max_val=60.0):
                        violations.append(f"{name}:probe[{idx}]:invalid_timeout_s")
        heal_cmd = target.get("heal_cmd")
        if heal_cmd is not None:
            if not isinstance(heal_cmd, str):
                violations.append(f"{name}:heal_cmd_non_string")
            elif heal_cmd.strip() and DESTRUCTIVE_HEAL_CMD_RE.search(heal_cmd):
                violations.append(f"{name}:destructive_heal_cmd")
        alert_cmd = target.get("alert_cmd")
        if alert_cmd is not None:
            if not isinstance(alert_cmd, str):
                violations.append(f"{name}:alert_cmd_non_string")
            elif alert_cmd.strip() and is_forbidden_direct_chat_alert_cmd(alert_cmd):
                violations.append(f"{name}:forbidden_alert_cmd")
    if violations:
        return "FAIL", "; ".join(violations)
    return "PASS", f"probes={probe_count} interval_targets={interval_count} valid"


def _run_one_check(name: str, fn) -> tuple[tuple[str, str, str], float]:
    c0 = time.monotonic()
    try:
        status, detail = fn()
    except Exception as exc:
        status, detail = "FAIL", f"exception: {exc}"
    return (status, name, detail), (time.monotonic() - c0) * 1000.0


# Longest-processing-time-first priority hints so heavy selftests start at t=0
# instead of trailing at the end of registration order (output order stays exact).
_HEAVY_CHECK_PRIORITY: dict[str, int] = {
    "test-ratchet-selftest": 0,
    "wave-delivery-guard": 1,
    "skill-behavioral-evals": 2,
    "worktree-isolation-guard": 3,
    "agy-pre-tool-guard": 4,
    "local:syuan-core-plugin-valid": 5,
}


def run_checks_parallel(
    checks: list[tuple[str, object]],
    jobs: int = 1,
) -> tuple[list[tuple[str, str, str]], list[tuple[str, float]]]:
    """Execute `(name, fn)` checks with up to `jobs` workers, preserving registration order."""
    if jobs < 1:
        raise ValueError(f"jobs must be >= 1, got {jobs}")
    if not checks:
        return [], []
    if jobs == 1 or len(checks) == 1:
        ordered = [_run_one_check(name, fn) for name, fn in checks]
    else:
        max_workers = min(jobs, len(checks))
        submit_order = sorted(
            range(len(checks)),
            key=lambda idx: (_HEAVY_CHECK_PRIORITY.get(checks[idx][0], 100), idx),
        )
        futures: list[concurrent.futures.Future | None] = [None] * len(checks)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            for idx in submit_order:
                name, fn = checks[idx]
                futures[idx] = pool.submit(_run_one_check, name, fn)
            ordered = [fut.result() for fut in futures if fut is not None]
    results = [res for res, _ in ordered]
    timings = [(res[1], ms) for res, ms in ordered]
    return results, timings


def main() -> int:
    parser = argparse.ArgumentParser(description="Fast regression eval suite for historical pitfalls & hard guards.")
    parser.add_argument("--ci", action="store_true", help="Skip live-host-only checks (systemd/daemon/local private config).")
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="Max parallel worker threads (default: min(8, max(6, cpu_count)); 1 = sequential).",
    )
    parser.add_argument(
        "--timings",
        action="store_true",
        help="Print top slowest check durations to stderr without altering stdout.",
    )
    args = parser.parse_args()
    ci_mode = bool(args.ci)
    if args.jobs is None:
        # Why: ops-eval mixes 4 subprocess-heavy selftests with 60+ I/O-bound checks;
        # >=6 workers lets fast/I/O checks drain concurrently instead of starving behind the 4 heavy checks.
        jobs = min(8, max(6, os.cpu_count() or 4))
    else:
        if args.jobs < 1:
            parser.error("--jobs must be >= 1")
        jobs = args.jobs

    t0 = time.monotonic()
    registered_checks: list[tuple[str, object]] = []

    def check(name: str, fn) -> None:
        registered_checks.append((name, fn))

    # 1. reply-lint built-in selftest
    def c_reply_lint_selftest():
        bin_p = find_bin("reply-lint", "pure-reply-lint")
        if bin_p is None:
            return "FAIL", "missing reply-lint / pure-reply-lint"
        r = run([str(bin_p), "--selftest"])
        return ("PASS", r.stdout.strip()) if r.returncode == 0 else ("FAIL", (r.stdout + r.stderr).strip()[:160])

    # 2. Simplified Chinese leak guard (negative + positive + code/URL exclusions)
    def c_reply_lint_sc():
        bin_p = find_bin("reply-lint", "pure-reply-lint")
        if bin_p is None:
            return "FAIL", "missing reply-lint / pure-reply-lint"
        neg = run([str(bin_p), "-"], stdin="其实這個沒差。\n这个运营方案\n")
        if neg.returncode != 1 or "simplified_chinese:" not in neg.stdout or " | fix=" not in neg.stdout:
            return "FAIL", f"SC leak or fix hint missing: rc={neg.returncode} out={neg.stdout!r}"
        tc_ok = (
            "關係、平台、裡面、畫面、準備、發布、整理表格與增加產品價值。\n"
            "```\n其实这个运营测试\n```\n"
            "行內 `其实` 與 https://example.com/其实 應略過。\n"
        )
        pos = run([str(bin_p), "-"], stdin=tc_ok)
        if pos.returncode != 0:
            return "FAIL", f"TC false positive: out={pos.stdout!r}"
        return "PASS", "SC caught (neg=2) with fix= hint, valid TC + fences/URLs passed"

    # 3. reply-lint style guards (backticked URL, pipe table, EN trivial_defer, absolute)
    def c_reply_lint_style():
        bin_p = find_bin("reply-lint", "pure-reply-lint")
        if bin_p is None:
            return "FAIL", "missing reply-lint / pure-reply-lint"
        neg = run(
            [str(bin_p), "-"],
            stdin="See `https://example.com`.\nWant me to commit?\n100% done.\n| a | b |\n| --- | --- |\n",
        )
        needed = ("backticked_url:", "trivial_defer:", "absolute:", "markdown_table:")
        missing = [k for k in needed if k not in neg.stdout]
        if neg.returncode != 1 or missing:
            return "FAIL", f"missing style categories {missing}: out={neg.stdout!r}"
        bad_hint_lines = [ln for ln in neg.stdout.splitlines() if ln.strip() and " | fix=" not in ln]
        if bad_hint_lines:
            return "FAIL", f"findings missing fix= hint: {bad_hint_lines[:2]}"
        pos = run([str(bin_p), "-"], stdin="Root cause verified via unit tests. Bare https://example.com ok.\n")
        if pos.returncode != 0:
            return "FAIL", f"clean reply flagged: out={pos.stdout!r}"
        return "PASS", "all 4 style categories caught with fix= hints + clean reply passed"

    # 3b. reply-lint config-driven banned-terms guard (synthetic pos + neg + missing + mutation)
    def c_reply_lint_banned_terms():
        bin_p = find_bin("reply-lint", "pure-reply-lint")
        if bin_p is None:
            return "FAIL", "missing reply-lint / pure-reply-lint"
        with tempfile.TemporaryDirectory(prefix="ops-eval-banned-") as td:
            cfg = pathlib.Path(td) / "banned-terms.json"
            base_env = os.environ.copy()
            # 1. Absent default config skips cleanly; explicit missing PURE_BANNED_TERMS_FILE fails closed (rc=2).
            empty_home = pathlib.Path(td) / "empty-home"
            empty_home.mkdir()
            env_default_absent = dict(base_env, HOME=str(empty_home))
            env_default_absent.pop("PURE_BANNED_TERMS_FILE", None)
            r_def = subprocess.run([str(bin_p), "-"], input="foo_banned_term ok\n", text=True, capture_output=True, timeout=8, env=env_default_absent)
            if r_def.returncode != 0:
                return "FAIL", f"absent default config should skip cleanly: rc={r_def.returncode} out={r_def.stdout!r}"
            env_miss = dict(base_env, PURE_BANNED_TERMS_FILE=str(pathlib.Path(td) / "absent.json"))
            r_miss = subprocess.run([str(bin_p), "-"], input="foo_banned_term ok\n", text=True, capture_output=True, timeout=8, env=env_miss)
            if r_miss.returncode != 2:
                return "FAIL", f"missing explicit PURE_BANNED_TERMS_FILE should fail closed (rc=2): rc={r_miss.returncode} out={r_miss.stdout!r}"
            # 2. Negative: banned term blocked with replacement hint
            cfg.write_text(
                json.dumps([{"term": "foo_banned_term", "replacement": "bar_allowed_term", "rule": "owner_term"}]),
                encoding="utf-8",
            )
            env_cfg = dict(base_env, PURE_BANNED_TERMS_FILE=str(cfg))
            r_neg = subprocess.run([str(bin_p), "-"], input="Please avoid foo_banned_term here.\n", text=True, capture_output=True, timeout=8, env=env_cfg)
            if r_neg.returncode != 1 or ":owner_term:foo_banned_term | fix=" not in r_neg.stdout or "bar_allowed_term" not in r_neg.stdout:
                return "FAIL", f"banned term not flagged properly: rc={r_neg.returncode} out={r_neg.stdout!r}"
            # 3. Positive: replacement allowed; inline-backticked banned term is still caught (P1-3)
            r_pos = subprocess.run([str(bin_p), "-"], input="Use bar_allowed_term here.\n", text=True, capture_output=True, timeout=8, env=env_cfg)
            if r_pos.returncode != 0:
                return "FAIL", f"allowed text flagged: rc={r_pos.returncode} out={r_pos.stdout!r}"
            r_bt = subprocess.run([str(bin_p), "-"], input="Do not wrap `foo_banned_term`.\n", text=True, capture_output=True, timeout=8, env=env_cfg)
            if r_bt.returncode != 1 or ":owner_term:foo_banned_term | fix=" not in r_bt.stdout:
                return "FAIL", f"backticked banned term bypassed: rc={r_bt.returncode} out={r_bt.stdout!r}"
            # 4. Mutation: removing entry flips deny -> allow
            cfg.write_text("[]", encoding="utf-8")
            r_mut = subprocess.run([str(bin_p), "-"], input="Please avoid foo_banned_term here.\n", text=True, capture_output=True, timeout=8, env=env_cfg)
            if r_mut.returncode != 0:
                return "FAIL", f"mutation (empty config) still flagged: rc={r_mut.returncode} out={r_mut.stdout!r}"
        return "PASS", "banned-terms ok (missing=skip neg=1 pos=1 code_ignored=1 mut=1)"

    # 4. pure-patrol selftest + proactive-pulse stale-source hard guard
    def c_pure_patrol_pulse_guard():
        bin_p = find_bin("pure-patrol")
        if bin_p is None:
            return "FAIL", "missing pure-patrol"
        st = run([str(bin_p), "--selftest"])
        if st.returncode != 0:
            return "FAIL", f"selftest failed: {(st.stdout + st.stderr).strip()[:160]}"
        with tempfile.TemporaryDirectory(prefix="ops-eval-patrol-") as td:
            td_p = pathlib.Path(td)
            hist = td_p / "history.jsonl"
            inbox = td_p / "inbox.jsonl"
            typing = td_p / "typing-stop.ts"
            events = td_p / "events.jsonl"
            state = td_p / "state.json"
            hist.write_text('{"ts":"2026-12-16T16:55:10+08:00","is_bot":false}\n', encoding="utf-8")
            now_ep = "1798441200"  # 2026-12-28T15:00:00+08:00
            r_stale = run([
                str(bin_p), "proactive-pulse", "--no-write",
                "--history-file", str(hist), "--inbox-file", str(inbox),
                "--typing-stop-file", str(typing), "--events-file", str(events),
                "--state-file", str(state), "--now-epoch", now_ep,
            ])
            j_stale = json.loads(r_stale.stdout)
            if j_stale.get("emitted") or j_stale.get("reason") != "stale_history_source":
                return "FAIL", f"stale history not blocked: {j_stale}"
            inbox.write_text('{"ts":"2026-12-28T14:55:00+08:00","author":"owner"}\n', encoding="utf-8")
            typing.write_text("1798440900\n", encoding="utf-8")
            r_recent = run([
                str(bin_p), "proactive-pulse", "--no-write",
                "--history-file", str(hist), "--inbox-file", str(inbox),
                "--typing-stop-file", str(typing), "--events-file", str(events),
                "--state-file", str(state), "--now-epoch", now_ep,
            ])
            j_recent = json.loads(r_recent.stdout)
            if j_recent.get("emitted") or j_recent.get("reason") != "recent_human_activity":
                return "FAIL", f"live recent activity not suppressed: {j_recent}"
            inbox.write_text('{"ts":"2026-12-28T14:00:00+08:00","author":"owner"}\n', encoding="utf-8")
            typing.write_text("1798437600\n", encoding="utf-8")
            r_elig = run([
                str(bin_p), "proactive-pulse", "--no-write",
                "--history-file", str(hist), "--inbox-file", str(inbox),
                "--typing-stop-file", str(typing), "--events-file", str(events),
                "--state-file", str(state), "--now-epoch", now_ep,
            ])
            j_elig = json.loads(r_elig.stdout)
            if j_elig.get("reason") != "eligible":
                return "FAIL", f"valid quiet window suppressed: {j_elig}"
        return "PASS", "selftest ok + stale_history_source blocked + live recent suppressed + live quiet eligible"

    # 5. Live pure-discord health reports listener_alive & deaf honestly
    def c_discord_health():
        if ci_mode:
            return "SKIP", "ci mode"
        bin_p = find_bin("pure-discord")
        if bin_p is None:
            return "SKIP", "pure-discord not installed"
        r = run([str(bin_p), "health", "--json"])
        if not r.stdout.strip():
            return "FAIL", f"empty output rc={r.returncode}"
        j = json.loads(r.stdout)
        for key in ("listener_alive", "deaf", "state"):
            if key not in j:
                return "FAIL", f"missing field {key} in health JSON"
        if j.get("deaf") is True:
            return "FAIL", f"Chief is currently DEAF: {j.get('reasons')}"
        return "PASS", f"state={j['state']} listener_alive={j['listener_alive']} deaf={j['deaf']}"

    # 6. pure-watchdog config contains enabled chief-listener probe
    def c_watchdog_listener():
        if ci_mode:
            return "SKIP", "ci mode"
        wd = HOME / ".config/pure/watchdog.json"
        if not wd.is_file():
            return "SKIP", "watchdog.json absent"
        data = json.loads(wd.read_text(encoding="utf-8"))
        matches = [t for t in data.get("targets", []) if t.get("name") == "chief-listener" and t.get("enabled", True)]
        return ("PASS", "chief-listener enabled") if matches else ("FAIL", "chief-listener missing or disabled")

    # 7. learn-sources.json zero missing source paths
    def c_learn_sources():
        if ci_mode:
            return "SKIP", "ci mode"
        ls = HOME / ".config/pure/learn-sources.json"
        if not ls.is_file():
            return "SKIP", "learn-sources.json absent"
        data = json.loads(ls.read_text(encoding="utf-8"))
        missing = [s for s in data.get("sources", []) if not pathlib.Path(s).exists()]
        return ("PASS", f"{len(data.get('sources', []))} sources exist") if not missing else ("FAIL", f"missing: {missing}")

    # 8. Zero broken symlinks in local runtime & plugin dirs
    def c_broken_symlinks():
        if ci_mode:
            return "SKIP", "ci mode"
        broken: list[str] = []
        for root in (LOCAL_BIN, HOME / ".config/debian", HOME / ".config/systemd/user", HOME / ".config/pure"):
            if not root.is_dir():
                continue
            for p in sorted(root.iterdir()):
                if p.is_symlink() and not p.exists():
                    broken.append(str(p))
        plugin_root = HOME / ".gemini/config/plugins/syuan-core"
        if plugin_root.is_symlink() and not plugin_root.exists():
            broken.append(str(plugin_root))
        elif plugin_root.is_dir():
            for dirpath, dirnames, filenames in os.walk(plugin_root, followlinks=False):
                dirnames.sort()
                base = pathlib.Path(dirpath)
                for name in (*dirnames, *sorted(filenames)):
                    p = base / name
                    if p.is_symlink() and not p.exists():
                        broken.append(str(p))
        return ("PASS", "0 broken symlinks") if not broken else ("FAIL", f"broken: {broken}")

    # 9. Generic SYMPTOM-MAP template present + zero private/CGNAT IPs
    def c_symptom_map_template():
        sm = PURE_REPO / "coo/gemini/plugins/syuan-core/docs/SYMPTOM-MAP.md"
        return eval_local_target({
            "type": "symptom_map_valid",
            "path": str(sm),
            "required_scopes": ["pure", "chief"],
            "forbid_private_ips": True,
        })

    # 10. chief-proactive.timer must stay disabled (fails honestly if unexpectedly re-enabled)
    def c_proactive_timer():
        if ci_mode:
            return "SKIP", "ci mode"
        r = run(["systemctl", "--user", "is-enabled", "chief-proactive.timer"])
        state = (r.stdout or r.stderr).strip()
        if state in ("disabled", "not-found"):
            return "PASS", f"chief-proactive.timer={state}"
        return "FAIL", f"chief-proactive.timer unexpectedly {state}"

    # 11. Test-First Commit Ratchet selftest (temp repos: pos + 2 neg + opt-out)
    def c_test_ratchet():
        script = PURE_REPO / "coo/scripts/check-test-ratchet.py"
        if not script.is_file():
            return "FAIL", f"missing {script}"
        r = run([sys.executable, str(script), "--selftest"], timeout=15)
        return ("PASS", r.stdout.strip()) if r.returncode == 0 else ("FAIL", (r.stdout + r.stderr).strip()[:160])

    # 12. Honest Enforcement Matrix doc present and explicitly distinguishes HARD-CHECKED vs POLICY-ONLY
    def c_enforcement_matrix():
        em = PURE_REPO / "coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md"
        if not em.is_file():
            return "FAIL", f"missing {em}"
        txt = em.read_text(encoding="utf-8")
        if "HARD-CHECKED" not in txt or "POLICY-ONLY" not in txt:
            return "FAIL", "ENFORCEMENT.md missing HARD-CHECKED / POLICY-ONLY classifications"
        return "PASS", f"ENFORCEMENT.md present ({len(txt.splitlines())} lines)"

    # 13. Task commitment ledger evidence hard gate (Rust pure-tasks in isolated tempdir, never touches live ledger)
    def c_pure_tasks_gate():
        pt_bin = find_bin("pure-tasks")
        if pt_bin is None:
            dbg_p = PURE_REPO / "coo/rust/target/debug/pure-tasks"
            if dbg_p.is_file() and os.access(dbg_p, os.X_OK):
                pt_bin = dbg_p
        if pt_bin is None:
            return "FAIL", "missing pure-tasks binary (build pure-tasks)"
        with tempfile.TemporaryDirectory(prefix="ops-eval-tasks-") as td:
            ledger = str(pathlib.Path(td) / "tasks.jsonl")

            def invoke(argv: list[str]) -> tuple[int, str, str]:
                r = run([str(pt_bin), *argv], timeout=10)
                return r.returncode, r.stdout, r.stderr

            r1 = invoke(["add", "--ledger", ledger, "--id", "t-open", "--title", "Open item", "--status", "open"])
            r2 = invoke(["add", "--ledger", ledger, "--id", "t-blk", "--title", "Blocked item", "--status", "blocked_owner"])
            if r1[0] != 0 or r2[0] != 0:
                return "FAIL", f"add failed: {r1[2]} {r2[2]}".strip()[:160]
            rl = invoke(["list", "--ledger", ledger, "--open", "--json"])
            ids = {it.get("id") for it in (json.loads(rl[1]) if rl[0] == 0 else [])}
            if ids != {"t-open", "t-blk"}:
                return "FAIL", f"list --open mismatch: {ids}"
            rn_done = invoke(["set", "--ledger", ledger, "--id", "t-open", "--status", "done"])
            rn_drop = invoke(["set", "--ledger", ledger, "--id", "t-open", "--status", "dropped", "--evidence", "   "])
            if rn_done[0] == 0 or rn_drop[0] == 0:
                return "FAIL", f"missing evidence allowed: done_rc={rn_done[0]} drop_rc={rn_drop[0]}"
            rok = invoke(["set", "--ledger", ledger, "--id", "t-open", "--status", "done", "--evidence", "sha:abc1234"])
            if rok[0] != 0:
                return "FAIL", f"done with evidence failed: {rok[2].strip()}"
            # Reopening clears stale evidence
            rre = invoke(["set", "--ledger", ledger, "--id", "t-open", "--status", "open"])
            if rre[0] != 0:
                return "FAIL", f"reopen failed: {rre[2].strip()}"
            rl_re = invoke(["list", "--ledger", ledger, "--open", "--json"])
            re_rec = next((it for it in json.loads(rl_re[1]) if it.get("id") == "t-open"), {})
            if re_rec.get("evidence") != "":
                return "FAIL", f"reopen kept stale evidence: {re_rec}"
            rok2 = invoke(["set", "--ledger", ledger, "--id", "t-open", "--status", "done", "--evidence", "sha:abc1234"])
            if rok2[0] != 0:
                return "FAIL", f"re-close failed: {rok2[2].strip()}"
            rl2 = invoke(["list", "--ledger", ledger, "--open", "--json"])
            ids2 = {it.get("id") for it in json.loads(rl2[1])}
            if ids2 != {"t-blk"}:
                return "FAIL", f"done item stayed in --open: {ids2}"
            # Secret redaction: Discord token, Google API key, AQ. key must be redacted
            fake_disc = ".".join(["MTIzNDU2Nzg5MDEyMzQ1Njc4", "GhIjKl", "MnOpQrStUvWxYz0123456789"])
            fake_gapi = "AIza" + "SyA123456789012345678901234567890123"
            fake_aq = "AQ." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456"
            r_sec = invoke(["add", "--ledger", ledger, "--id", "t-sec", "--title", f"{fake_disc} {fake_gapi} {fake_aq}", "--src-msg", "123"])
            if r_sec[0] != 0:
                return "FAIL", f"secret test add failed: {r_sec[2]}"
            raw_ledger = pathlib.Path(ledger).read_text(encoding="utf-8")
            for leak in (fake_disc, fake_gapi, fake_aq):
                if leak in raw_ledger:
                    return "FAIL", "secret leaked into tasks.jsonl"
            # check --inbox exact ID match (negative substring test: "123" must NOT match "99123456")
            fake_inbox = pathlib.Path(td) / "inbox.jsonl"
            fake_inbox.write_text('{"id":"99123456","content":"unrelated"}\n', encoding="utf-8")
            r_sub = invoke(["check", "--ledger", ledger, "--stale-hours", "2", "--inbox", str(fake_inbox), "--json"])
            j_sub = json.loads(r_sub[1])
            if r_sub[0] == 0 or "t-sec:123" not in j_sub.get("missing_src_msg", []):
                return "FAIL", f"src_msg substring false pass: rc={r_sub[0]} {j_sub}"
            # Tampered empty-evidence done row MUST fail check
            tamp = pathlib.Path(td) / "tampered.jsonl"
            tamp.write_text(
                '{"op":"add","id":"x1","title":"x","status":"open","ts":"2026-12-28T00:00:00Z"}\n'
                '{"op":"set","id":"x1","status":"done","evidence":"","ts":"2026-12-28T01:00:00Z"}\n',
                encoding="utf-8",
            )
            r_tamp = invoke(["check", "--ledger", str(tamp), "--json"])
            j_tamp = json.loads(r_tamp[1])
            if r_tamp[0] == 0 or "x1:done" not in j_tamp.get("missing_evidence", []):
                return "FAIL", f"tampered empty-evidence done not caught: rc={r_tamp[0]} {j_tamp}"
            r_clean = invoke(["set", "--ledger", ledger, "--id", "t-sec", "--status", "done", "--evidence", "sha:secok"])
            rc = invoke(["check", "--ledger", ledger, "--stale-hours", "2"])
            if r_clean[0] != 0 or rc[0] != 0:
                return "FAIL", f"check failed unexpectedly: {rc[1]} {rc[2]}".strip()[:160]
            # WIP=1 per repo + backlog status hard lock
            wip_ledger = str(pathlib.Path(td) / "wip.jsonl")
            rw1 = invoke(["add", "--ledger", wip_ledger, "--id", "w-1", "--title", "First r1", "--repo", "r1", "--status", "open"])
            if rw1[0] != 0:
                return "FAIL", f"1st open in r1 failed: rc={rw1[0]} {rw1[2].strip()}"
            rw2 = invoke(["add", "--ledger", wip_ledger, "--id", "w-2", "--title", "Second r1", "--repo", "r1", "--status", "open"])
            if rw2[0] != 2 or "w-1" not in rw2[2]:
                return "FAIL", f"2nd open in r1 not blocked with rc=2+blocker id: rc={rw2[0]} err={rw2[2].strip()}"
            rw_case = invoke(["add", "--ledger", wip_ledger, "--id", "w-case", "--title", "Case R1", "--repo", "R1", "--status", "open"])
            if rw_case[0] != 2 or "w-1" not in rw_case[2]:
                return "FAIL", f"case-mismatch R1 open not blocked: rc={rw_case[0]} err={rw_case[2].strip()}"
            rw_self = invoke(["set", "--ledger", wip_ledger, "--id", "w-1", "--status", "open", "--note", "still active"])
            if rw_self[0] != 0:
                return "FAIL", f"idempotent set on sole open task failed: rc={rw_self[0]} err={rw_self[2].strip()}"
            rw_bl = invoke(["add", "--ledger", wip_ledger, "--id", "w-bl", "--title", "Backlog r1", "--repo", "r1", "--status", "backlog"])
            rw_bo = invoke(["add", "--ledger", wip_ledger, "--id", "w-bo", "--title", "Blocked r1", "--repo", "r1", "--status", "blocked_owner"])
            if rw_bl[0] != 0 or rw_bo[0] != 0:
                return "FAIL", f"backlog/blocked_owner in r1 failed: bl={rw_bl[0]}:{rw_bl[2].strip()} bo={rw_bo[0]}:{rw_bo[2].strip()}"
            rw_promo_blk = invoke(["set", "--ledger", wip_ledger, "--id", "w-bl", "--status", "open"])
            if rw_promo_blk[0] != 2 or "w-1" not in rw_promo_blk[2]:
                return "FAIL", f"promoting backlog while r1 open not blocked: rc={rw_promo_blk[0]} err={rw_promo_blk[2].strip()}"
            rw_bo_blk = invoke(["set", "--ledger", wip_ledger, "--id", "w-bo", "--status", "open"])
            if rw_bo_blk[0] != 2 or "w-1" not in rw_bo_blk[2]:
                return "FAIL", f"promoting blocked_owner while r1 open not blocked: rc={rw_bo_blk[0]} err={rw_bo_blk[2].strip()}"
            rw_r2 = invoke(["add", "--ledger", wip_ledger, "--id", "w-r2", "--title", "First r2", "--repo", "r2", "--status", "open"])
            if rw_r2[0] != 0:
                return "FAIL", f"open in separate repo r2 failed: rc={rw_r2[0]} {rw_r2[2].strip()}"
            rw_close = invoke(["set", "--ledger", wip_ledger, "--id", "w-1", "--status", "done", "--evidence", "sha:wip0001"])
            rw_promo_ok = invoke(["set", "--ledger", wip_ledger, "--id", "w-bl", "--status", "open"])
            if rw_close[0] != 0 or rw_promo_ok[0] != 0:
                return "FAIL", f"promote after close failed: close={rw_close[0]} promo={rw_promo_ok[0]} {rw_promo_ok[2].strip()}"
            # Moving done task to backlog clears stale evidence and appears in list --open
            rw_rebl = invoke(["set", "--ledger", wip_ledger, "--id", "w-1", "--status", "backlog"])
            if rw_rebl[0] != 0:
                return "FAIL", f"set done->backlog failed: rc={rw_rebl[0]} {rw_rebl[2].strip()}"
            rl_wip = invoke(["list", "--ledger", wip_ledger, "--open", "--json"])
            wip_items = json.loads(rl_wip[1]) if rl_wip[0] == 0 else []
            rebl_rec = next((it for it in wip_items if it.get("id") == "w-1"), {})
            if rebl_rec.get("status") != "backlog" or rebl_rec.get("evidence") != "":
                return "FAIL", f"backlog reopen failed to clear evidence or list: {rebl_rec}"
            # Omitted repo, whitespace repo, and explicit _default share the same WIP=1 lock
            rw_def1 = invoke(["add", "--ledger", wip_ledger, "--id", "w-def1", "--title", "Default open", "--status", "open"])
            rw_def2 = invoke(["add", "--ledger", wip_ledger, "--id", "w-def2", "--title", "Explicit default", "--repo", "_default", "--status", "open"])
            rw_def3 = invoke(["add", "--ledger", wip_ledger, "--id", "w-def3", "--title", "Whitespace default", "--repo", "   ", "--status", "open"])
            if rw_def1[0] != 0 or rw_def2[0] != 2 or "w-def1" not in rw_def2[2] or rw_def3[0] != 2 or "w-def1" not in rw_def3[2]:
                return "FAIL", f"_default repo normalization failed: d1={rw_def1[0]} d2={rw_def2[0]}:{rw_def2[2].strip()} d3={rw_def3[0]}:{rw_def3[2].strip()}"
            # Clean wip ledger passes check
            rw_chk_ok = invoke(["check", "--ledger", wip_ledger, "--stale-hours", "2", "--json"])
            j_wip_ok = json.loads(rw_chk_ok[1]) if rw_chk_ok[0] == 0 else {}
            if rw_chk_ok[0] != 0 or j_wip_ok.get("wip_violations") != [] or j_wip_ok.get("backlog") != 1:
                return "FAIL", f"clean wip ledger check failed: rc={rw_chk_ok[0]} out={rw_chk_ok[1].strip()}"
            # No --force-wip escape hatch
            rw_force = invoke(["add", "--ledger", wip_ledger, "--id", "w-force", "--title", "Force", "--repo", "r1", "--status", "open", "--force-wip"])
            if rw_force[0] == 0:
                return "FAIL", "--force-wip escape hatch unexpectedly accepted"
            # Hand-crafted ledger with 2 open tasks in same repo triggers WIP_VIOLATION
            dup_wip = pathlib.Path(td) / "dup-wip.jsonl"
            dup_wip.write_text(
                '{"op":"add","id":"d1","title":"d1","status":"open","repo":"","ts":"2026-12-29T18:00:00Z"}\n'
                '{"op":"add","id":"d2","title":"d2","status":"open","repo":"_default","ts":"2026-12-29T18:01:00Z"}\n',
                encoding="utf-8",
            )
            r_dup_txt = invoke(["check", "--ledger", str(dup_wip)])
            r_dup_json = invoke(["check", "--ledger", str(dup_wip), "--json"])
            j_dup = json.loads(r_dup_json[1]) if r_dup_json[1].strip() else {}
            if r_dup_txt[0] == 0 or "WIP_VIOLATION" not in r_dup_txt[1]:
                return "FAIL", f"dup-wip text check missed WIP_VIOLATION: rc={r_dup_txt[0]} out={r_dup_txt[1].strip()}"
            if r_dup_json[0] == 0 or not any(
                v.get("repo") == "_default" and set(v.get("ids", [])) == {"d1", "d2"}
                for v in j_dup.get("wip_violations", [])
            ):
                return "FAIL", f"dup-wip json check missed violation: rc={r_dup_json[0]} out={r_dup_json[1].strip()}"
            # Multi-message src_msgs + discord: prefix + link-msg (on done & open) + per-ID inbox check
            multi_ledger = str(pathlib.Path(td) / "multi-src.jsonl")
            rm_add = invoke(["add", "--ledger", multi_ledger, "--id", "ms-1", "--title", "Multi src", "--status", "open", "--src-msg", "discord:m101,m102"])
            if rm_add[0] != 0:
                return "FAIL", f"multi src_msg add failed: rc={rm_add[0]} {rm_add[2].strip()}"
            rm_bad = invoke(["link-msg", "--ledger", multi_ledger, "--id", "ms-1", "--src-msg", "discord:"])
            if rm_bad[0] != 2:
                return "FAIL", f"invalid discord: link-msg not rejected: rc={rm_bad[0]}"
            rm_link = invoke(["link-msg", "--ledger", multi_ledger, "--id", "ms-1", "--src-msg", "m102,discord:m103", "--json"])
            if rm_link[0] != 0 or json.loads(rm_link[1]).get("src_msgs") != ["m101", "m102", "m103"]:
                return "FAIL", f"link-msg union mismatch: rc={rm_link[0]} out={rm_link[1]} err={rm_link[2]}"
            # Idempotent re-link appends zero duplicate lines
            before_idem = pathlib.Path(multi_ledger).read_bytes()
            rm_idem = invoke(["link-msg", "--ledger", multi_ledger, "--id", "ms-1", "--src-msg", "m101,m103", "--json"])
            if rm_idem[0] != 0 or json.loads(rm_idem[1]).get("added") != [] or pathlib.Path(multi_ledger).read_bytes() != before_idem:
                return "FAIL", f"link-msg not idempotent: rc={rm_idem[0]} out={rm_idem[1]}"
            # Inbox check validates EVERY linked ID individually (flags missing m103, passes once present)
            ms_inbox = pathlib.Path(td) / "ms-inbox.jsonl"
            ms_inbox.write_text('{"id":"m101"}\n{"id":"m102"}\n', encoding="utf-8")
            rm_chk_miss = invoke(["check", "--ledger", multi_ledger, "--inbox", str(ms_inbox), "--json"])
            if rm_chk_miss[0] == 0 or json.loads(rm_chk_miss[1]).get("missing_src_msg") != ["ms-1:m103"]:
                return "FAIL", f"multi src_msgs inbox check missed m103: rc={rm_chk_miss[0]} out={rm_chk_miss[1]}"
            ms_inbox.write_text('{"id":"m101"}\n{"id":"m102"}\n{"id":"m103"}\n', encoding="utf-8")
            rm_chk_ok = invoke(["check", "--ledger", multi_ledger, "--inbox", str(ms_inbox), "--json"])
            if rm_chk_ok[0] != 0:
                return "FAIL", f"multi src_msgs inbox check false fail: rc={rm_chk_ok[0]} out={rm_chk_ok[1]}"
            # link-msg on a done task preserves status=done & evidence
            rm_done = invoke(["complete", "--ledger", multi_ledger, "--id", "ms-1", "--evidence", "sha:ms001"])
            rm_link_done = invoke(["link-msg", "--ledger", multi_ledger, "--id", "ms-1", "--src-msg", "m104"])
            rm_list_done = invoke(["list", "--ledger", multi_ledger, "--all", "--json"])
            ms_rec = next((it for it in json.loads(rm_list_done[1]) if it.get("id") == "ms-1"), {})
            if rm_done[0] != 0 or rm_link_done[0] != 0 or ms_rec.get("status") != "done" or ms_rec.get("evidence") != "sha:ms001" or ms_rec.get("src_msgs") != ["m101", "m102", "m103", "m104"]:
                return "FAIL", f"link-msg on done task corrupted state: {ms_rec}"
        return "PASS", "evidence gate + reopen clears evidence + secret redaction + multi src_msgs/link-msg + tampered check + wip=1 backlog lock"

    # 14. pure-patrol unlogged actionable owner task detector (isolated temp files)
    def c_unlogged_tasks():
        bin_p = find_bin("pure-patrol")
        if bin_p is None:
            return "FAIL", "missing pure-patrol"
        with tempfile.TemporaryDirectory(prefix="ops-eval-unlogged-") as td:
            td_p = pathlib.Path(td)
            inbox = td_p / "inbox.jsonl"
            tasks = td_p / "tasks.jsonl"
            now_ep = "1798452000"  # 2026-12-28T18:00:00+08:00
            inbox.write_text(
                '{"id":"m1","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"幫我把舊的定時器關掉"}\n'
                '{"id":"m2","ts":"2026-12-28T17:59:00+08:00","author":"owner","content":"幫我修這個 bug"}\n'
                '{"id":"m3","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"好"}\n'
                '{"id":"m4","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"對"}\n'
                '{"id":"m5","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"?"}\n'
                '{"id":"m6","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"補"}\n'
                '{"id":"m7","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"https://x.com/example_user"}\n'
                '{"id":"m8","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"好你去做"}\n',
                encoding="utf-8",
            )
            r_flag = run([
                str(bin_p), "unlogged-tasks",
                "--inbox-file", str(inbox), "--tasks-file", str(tasks),
                "--config-file", str(td_p / "no-patrol.json"),
                "--min-age-min", "15", "--max-age-hours", "24",
                "--now-epoch", now_ep,
            ])
            j_flag = json.loads(r_flag.stdout)
            ids_flag = [u.get("id") for u in j_flag.get("unlogged", [])]
            if r_flag.returncode != 1 or ids_flag != ["m1"]:
                return "FAIL", f"expected only ['m1'] flagged (rc=1), got rc={r_flag.returncode} {j_flag}"
            tasks.write_text('{"op":"add","id":"t1","title":"disable timer","status":"open","src_msg":"m1"}\n', encoding="utf-8")
            r_clr = run([
                str(bin_p), "unlogged-tasks",
                "--inbox-file", str(inbox), "--tasks-file", str(tasks),
                "--config-file", str(td_p / "no-patrol.json"),
                "--min-age-min", "15", "--max-age-hours", "24",
                "--now-epoch", now_ep,
            ])
            j_clr = json.loads(r_clr.stdout)
            if r_clr.returncode != 0 or j_clr.get("count") != 0:
                return "FAIL", f"expected cleared (rc=0, count=0), got rc={r_clr.returncode} {j_clr}"
            # Newest-first ordering + no-colon +0800 offset check
            inbox2 = td_p / "inbox2.jsonl"
            tasks_empty = td_p / "tasks-empty.jsonl"
            inbox2.write_text(
                '{"id":"old1","ts":"2026-12-28T16:00:00+0800","author":"owner","content":"幫我檢查舊項目"}\n'
                '{"id":"new1","ts":"2026-12-28T17:30:00+0800","author":"owner","content":"幫我檢查新項目"}\n',
                encoding="utf-8",
            )
            r_ord = run([
                str(bin_p), "unlogged-tasks",
                "--inbox-file", str(inbox2), "--tasks-file", str(tasks_empty),
                "--config-file", str(td_p / "no-patrol.json"),
                "--min-age-min", "15", "--max-age-hours", "24",
                "--now-epoch", now_ep,
            ])
            j_ord = json.loads(r_ord.stdout)
            if [u.get("id") for u in j_ord.get("unlogged", [])] != ["new1", "old1"]:
                return "FAIL", f"expected newest-first with +0800 parsing, got {j_ord}"
            # Watermark + bare URL suppression + URL-with-verb positive
            pcfg = td_p / "patrol.json"
            pcfg.write_text('{"unlogged_ignore_before":"2026-12-28T16:30:00+08:00"}\n', encoding="utf-8")
            inbox3 = td_p / "inbox3.jsonl"
            inbox3.write_text(
                '{"id":"wm_old","ts":"2026-12-28T16:00:00+08:00","author":"owner","content":"幫我檢查舊項目"}\n'
                '{"id":"wm_url","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"https://example.com/bare"}\n'
                '{"id":"wm_act","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"我想比照她的github 去做https://github.com/example/repo"}\n',
                encoding="utf-8",
            )
            r_wm = run([
                str(bin_p), "unlogged-tasks",
                "--inbox-file", str(inbox3), "--tasks-file", str(tasks_empty),
                "--config-file", str(pcfg),
                "--min-age-min", "15", "--max-age-hours", "24",
                "--now-epoch", now_ep,
            ])
            j_wm = json.loads(r_wm.stdout)
            if [u.get("id") for u in j_wm.get("unlogged", [])] != ["wm_act"]:
                return "FAIL", f"watermark/url filter failed: {j_wm}"
            # Multi-message attribution (comma-split src_msg, discord: prefix, src_msgs array, link_msg set)
            # + fail-closed retention of nearby unlogged owner task
            inbox4 = td_p / "inbox4.jsonl"
            tasks4 = td_p / "tasks4.jsonl"
            inbox4.write_text(
                '{"id":"ms1","ts":"2026-12-28T17:00:00+08:00","author":"owner","content":"幫我修第一個問題"}\n'
                '{"id":"ms_unlogged","ts":"2026-12-28T17:01:00+08:00","author":"owner","content":"順便幫我檢查獨立問題"}\n'
                '{"id":"ms2","ts":"2026-12-28T17:02:00+08:00","author":"owner","content":"把圖標改掉"}\n'
                '{"id":"ms3","ts":"2026-12-28T17:03:00+08:00","author":"owner","content":"改成新版 logo"}\n'
                '{"id":"ms4","ts":"2026-12-28T17:04:00+08:00","author":"owner","content":"全部都加進去"}\n'
                '{"id":"ms5","ts":"2026-12-28T17:05:00+08:00","author":"owner","content":"幫我測試更新"}\n'
                '{"id":"ms6","ts":"2026-12-28T17:06:00+08:00","author":"owner","content":"確認沒問題就發布"}\n',
                encoding="utf-8",
            )
            tasks4.write_text(
                '{"op":"add","id":"tm1","title":"csv+prefix","status":"done","src_msg":"ms1, discord:ms2, ms3","evidence":"sha:1"}\n'
                '{"op":"add","id":"tm2","title":"array","status":"open","src_msg":"ms4","src_msgs":["ms4","discord:ms5"]}\n'
                '{"op":"set","event":"link_msg","id":"tm1","src_msgs":["ms6"]}\n',
                encoding="utf-8",
            )
            r_ms = run([
                str(bin_p), "unlogged-tasks",
                "--inbox-file", str(inbox4), "--tasks-file", str(tasks4),
                "--config-file", str(td_p / "no-patrol.json"),
                "--min-age-min", "15", "--max-age-hours", "24",
                "--now-epoch", now_ep,
            ])
            j_ms = json.loads(r_ms.stdout)
            if r_ms.returncode != 1 or [u.get("id") for u in j_ms.get("unlogged", [])] != ["ms_unlogged"]:
                return "FAIL", f"multi-src_msg suppression or fail-closed nearby check failed: rc={r_ms.returncode} {j_ms}"
            with tasks4.open("a", encoding="utf-8") as f:
                f.write('{"op":"set","event":"link_msg","id":"tm2","src_msgs":["ms_unlogged"]}\n')
            r_ms_clr = run([
                str(bin_p), "unlogged-tasks",
                "--inbox-file", str(inbox4), "--tasks-file", str(tasks4),
                "--config-file", str(td_p / "no-patrol.json"),
                "--min-age-min", "15", "--max-age-hours", "24",
                "--now-epoch", now_ep,
            ])
            j_ms_clr = json.loads(r_ms_clr.stdout)
            if r_ms_clr.returncode != 0 or j_ms_clr.get("count") != 0:
                return "FAIL", f"link_msg failed to clear ms_unlogged: rc={r_ms_clr.returncode} {j_ms_clr}"
            return "PASS", "acks/bare-url ignored, multi-src_msg/link_msg + fail-closed + watermark ok, URL+verb caught, +0800 ok"

    # 15. Native Rust worktree-isolation + ci-pins guards (retired Python absence + selftests + live repo scan/check)
    def c_worktree_isolation():
        retired_py = (
            "coo/scripts/check-worktree-isolation.py",
            "coo/scripts/check-ci-pins.py",
            "coo/scripts/test_ci_pins.py",
        )
        still_present = [rel for rel in retired_py if (PURE_REPO / rel).exists()]
        if still_present:
            return "FAIL", f"retired Python guard scripts still exist: {still_present}"
        guards_bin = _find_pure_guards_bin()
        if guards_bin is None:
            return "FAIL", "missing pure-guards binary (build pure-guards)"
        r_st = run([str(guards_bin), "check-worktree-isolation", "--selftest"], timeout=15)
        if r_st.returncode != 0 or "WORKTREE_ISOLATION_SELFTEST_OK" not in r_st.stdout:
            return "FAIL", (r_st.stdout + r_st.stderr).strip()[:160]
        r_sc = run([str(guards_bin), "check-worktree-isolation", "scan", "--repo", str(PURE_REPO), "--json"], timeout=15)
        if r_sc.returncode != 0:
            return "FAIL", (r_sc.stdout + r_sc.stderr).strip()[:160]
        try:
            j = json.loads(r_sc.stdout)
        except Exception:
            return "FAIL", f"invalid scan json: {r_sc.stdout!r}"
        scanned = int(j.get("scanned", 0))
        if not j.get("ok") or j.get("findings") != []:
            return "FAIL", f"unexpected scan findings: {j!r}"
        if scanned < 10:
            return "FAIL", f"expected scanned >= 10 (incl. .rs #[cfg(test)]), got {scanned}"
        r_ci_st = run([str(guards_bin), "check-ci-pins", "--selftest"], timeout=15)
        if r_ci_st.returncode != 0 or "CI_PINS_SELFTEST PASS" not in r_ci_st.stdout:
            return "FAIL", f"check-ci-pins --selftest failed: {(r_ci_st.stdout + r_ci_st.stderr).strip()[:160]}"
        r_ci_chk = run([str(guards_bin), "check-ci-pins", "--check", "--repo", str(PURE_REPO)], timeout=15)
        if r_ci_chk.returncode != 0 or "CI_PINS PASS" not in r_ci_chk.stdout:
            return "FAIL", f"check-ci-pins --check failed: {(r_ci_chk.stdout + r_ci_chk.stderr).strip()[:160]}"
        return (
            "PASS",
            f"{r_st.stdout.strip()} + scanned={scanned} findings=0 + {r_ci_st.stdout.strip()} + {r_ci_chk.stdout.strip()} + retired_py=absent",
        )

    # 16. Offline skill behavioral eval fixture harness + source_hash lock (5 playbooks, 0 tokens)
    def c_skill_evals():
        script = PURE_REPO / "coo/evals/skills/run-skill-evals.py"
        tests = PURE_REPO / "coo/evals/skills/test_skill_evals.py"
        if not script.is_file() or not tests.is_file():
            return "FAIL", f"missing {script} or {tests}"
        r_st = run([sys.executable, str(script), "--selftest"], timeout=15)
        if r_st.returncode != 0:
            return "FAIL", f"selftest: {(r_st.stdout + r_st.stderr).strip()[:160]}"
        r_hh = run([sys.executable, str(script), "--check-hashes"], timeout=15)
        if r_hh.returncode != 0:
            return "FAIL", f"check-hashes: {(r_hh.stdout + r_hh.stderr).strip()[:160]}"
        r_ut = run([sys.executable, str(tests)], timeout=15)
        if r_ut.returncode != 0:
            return "FAIL", f"tests: {(r_ut.stdout + r_ut.stderr).strip()[:160]}"
        return "PASS", f"{r_st.stdout.strip()} + {r_hh.stdout.strip()} + unit/mut ok"

    # 17. Native Rust pure-pre-tool-guard hook (selftest + retired Python absence + heredoc reply-lint + Claude/agy --adr-context)
    def c_agy_hook_guard():
        retired_py = PURE_REPO / "coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py"
        if retired_py.exists():
            return "FAIL", f"retired Python pre-tool-guard.py still exists: {retired_py}"
        bin_p = _find_pre_tool_guard_bin()
        if bin_p is None:
            return "FAIL", "missing pure-pre-tool-guard binary (build pure-guards)"
        r = run([str(bin_p), "--selftest"], timeout=10)
        if r.returncode != 0 or "PRE_TOOL_GUARD_SELFTEST_OK" not in r.stdout:
            return "FAIL", (r.stdout + r.stderr).strip()[:160]
        allow_cmds = [
            "~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\nRoot cause verified via unit tests.\nEOF\npython3 - <<'PY'\nprint('100% inside python')\nPY\n",
            "python3 - <<'PY'\ncmd = \"pure-discord send --stdin <<'EOF'\\n100%\\nEOF\"\nPY\n",
        ]
        deny_cmds = [
            "~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\n進度 100% 完成。\nEOF\npython3 - <<'PY'\nprint('ok')\nPY\n",
            "pure-discord send --stdin <<'EOF'\n已經徹底修好。\nEOF\n",
            "echo start && pure-discord send --stdin <<'MSG'\n100% done\nMSG\n",
            "pure-discord send --stdin <<'EOF'\nClean first line.\nEOF\npure-discord send --stdin <<'MSG'\nSecond 100% line.\nMSG\n",
        ]
        with tempfile.TemporaryDirectory(prefix="ops-eval-ptg-home-") as td:
            iso_home = pathlib.Path(td)
            for cmd in allow_cmds:
                dec, rsn, _ = _eval_pre_tool_guard(
                    bin_p,
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                    home=iso_home,
                )
                if dec != "allow":
                    return "FAIL", f"chained heredoc false deny: {dec} {rsn}"
            for cmd in deny_cmds:
                dec, rsn, _ = _eval_pre_tool_guard(
                    bin_p,
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                    home=iso_home,
                )
                if dec != "deny" or "fix=" not in rsn:
                    return "FAIL", f"chained heredoc bypass missed: {dec} {rsn} for {cmd.splitlines()[0]!r}"

            # Claude Code PreToolUse schema parity (stdin -> stdout contract).
            cc_deny_payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "pure-discord send --stdin <<'EOF'\n100% done\nEOF\n"},
            }
            cc_allow_payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo hello"},
            }
            dec_ccd, rsn_ccd, out_ccd = _eval_pre_tool_guard(bin_p, cc_deny_payload, home=iso_home)
            try:
                cc_out = json.loads(out_ccd)
            except Exception:
                return "FAIL", f"claude deny invalid JSON: {out_ccd!r}"
            hso = cc_out.get("hookSpecificOutput") if isinstance(cc_out, dict) else None
            if (
                dec_ccd != "deny"
                or not isinstance(hso, dict)
                or hso.get("hookEventName") != "PreToolUse"
                or hso.get("permissionDecision") != "deny"
                or "fix=" not in str(hso.get("permissionDecisionReason") or "")
            ):
                return "FAIL", f"claude deny schema mismatch: {cc_out!r} ({rsn_ccd})"
            dec_cca, _, out_cca = _eval_pre_tool_guard(bin_p, cc_allow_payload, home=iso_home)
            if dec_cca != "allow" or out_cca.strip() != "":
                return "FAIL", f"claude allow should exit 0 with empty stdout (no opinion): dec={dec_cca} out={out_cca!r}"

            # Opt-in --adr-context: emits ADR-0003 additionalContext for Claude Code PreToolUse ONLY,
            # and NEVER emits hookSpecificOutput/additionalContext for agy.
            guard_lib = str(PURE_REPO / "coo/rust/pure-guards/src/lib.rs")
            cc_adr_payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Edit",
                "tool_input": {"file_path": guard_lib, "new_string": "// noop"},
            }
            dec_adr, _, out_adr = _eval_pre_tool_guard(
                bin_p, cc_adr_payload, home=iso_home, extra_args=("--adr-context",)
            )
            try:
                adr_obj = json.loads(out_adr)
            except Exception:
                return "FAIL", f"claude --adr-context invalid JSON: {out_adr!r}"
            adr_hso = adr_obj.get("hookSpecificOutput") if isinstance(adr_obj, dict) else None
            adr_ctx = str(adr_hso.get("additionalContext") or "") if isinstance(adr_hso, dict) else ""
            if (
                dec_adr != "allow"
                or not isinstance(adr_hso, dict)
                or adr_hso.get("hookEventName") != "PreToolUse"
                or "permissionDecision" in adr_hso
                or "ADR-0003" not in adr_ctx
            ):
                return "FAIL", f"claude --adr-context missing ADR-0003 additionalContext: {out_adr!r}"

            agy_adr_payload = {
                "toolCall": {
                    "name": "edit_file",
                    "args": {"Path": guard_lib, "Replacement": "// noop"},
                }
            }
            dec_agy_adr, _, out_agy_adr = _eval_pre_tool_guard(
                bin_p, agy_adr_payload, home=iso_home, extra_args=("--adr-context",)
            )
            if (
                dec_agy_adr != "allow"
                or "hookSpecificOutput" in out_agy_adr
                or "additionalContext" in out_agy_adr
            ):
                return "FAIL", f"agy --adr-context leaked forbidden fields: {out_agy_adr!r}"

            codex_adr_payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "apply_patch",
                "tool_input": {"patch": f"*** Begin Patch\n*** Update File: {guard_lib}\n@@\n+// noop\n*** End Patch\n"},
            }
            dec_cdx_adr, _, out_cdx_adr = _eval_pre_tool_guard(
                bin_p, codex_adr_payload, home=iso_home, extra_args=("--adr-context",)
            )
            if dec_cdx_adr != "allow" or out_cdx_adr.strip() != "":
                return "FAIL", f"codex --adr-context leaked output: dec={dec_cdx_adr} out={out_cdx_adr!r}"

            cc_adr_deny_payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Edit",
                "tool_input": {"file_path": guard_lib, "new_string": "TOK = 'ghp_" + "a" * 36 + "'"},
            }
            dec_adr_deny, _, out_adr_deny = _eval_pre_tool_guard(
                bin_p, cc_adr_deny_payload, home=iso_home, extra_args=("--adr-context",)
            )
            if dec_adr_deny != "deny" or "additionalContext" in out_adr_deny:
                return "FAIL", f"claude --adr-context overrode deny or leaked context: dec={dec_adr_deny} out={out_adr_deny!r}"

        return "PASS", r.stdout.strip() + " + retired_py=absent + heredoc_chain_ok + claude_schema_ok + adr_context_ok"

    # 18. chief-core.system.service template parity with live /etc/systemd/system/chief-core.service
    def c_chief_core_template_parity():
        if ci_mode:
            return "SKIP", "ci mode"
        live = pathlib.Path("/etc/systemd/system/chief-core.service")
        tmpl = PURE_REPO / "coo/debian/chief-core.system.service"
        if not live.is_file():
            return "SKIP", "live chief-core.service absent"
        if not tmpl.is_file():
            return "FAIL", f"missing template {tmpl}"
        def parse_keys(txt: str) -> dict[str, list[str]]:
            out: dict[str, list[str]] = {}
            for raw in txt.splitlines():
                ln = raw.strip()
                if not ln or ln.startswith("#") or ln.startswith("[") or "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                out.setdefault(k.strip(), []).append(v.strip())
            return out
        lk = parse_keys(live.read_text(encoding="utf-8"))
        tk = parse_keys(tmpl.read_text(encoding="utf-8"))
        diffs = []
        if lk.get("KillMode") != tk.get("KillMode"):
            diffs.append(f"KillMode live={lk.get('KillMode')} tmpl={tk.get('KillMode')}")
        live_exec = [v.replace(str(HOME), "__HOME__") for v in lk.get("ExecStart", [])]
        if live_exec != tk.get("ExecStart", []):
            diffs.append(f"ExecStart live={live_exec} tmpl={tk.get('ExecStart')}")
        live_auto = [v for v in lk.get("Environment", []) if v.startswith("CHIEF_CORE_AUTO_ARM=")]
        tmpl_auto = [v for v in tk.get("Environment", []) if v.startswith("CHIEF_CORE_AUTO_ARM=")]
        if live_auto != tmpl_auto:
            diffs.append(f"CHIEF_CORE_AUTO_ARM live={live_auto} tmpl={tmpl_auto}")
        if diffs:
            return "FAIL", "; ".join(diffs)
        return "PASS", "KillMode, ExecStart, CHIEF_CORE_AUTO_ARM match live"

    # 19. Watchdog disabled-target expiry guard (selftest + live ~/.config/pure/watchdog.json)
    def c_watchdog_disabled_expiry():
        now = datetime.datetime(2026, 12, 28, 17, 0, 0, tzinfo=datetime.timezone.utc)
        pos_cfg = {
            "targets": [
                {"name": "active", "enabled": True},
                {"name": "paused-date", "enabled": False, "disabled_reason": "maintenance", "expires_at": "2027-01-15"},
                {"name": "paused-ts", "enabled": False, "disabled_reason": "degraded upstream", "expires_at": "2027-01-01T00:00:00+08:00"},
            ]
        }
        st_pos, det_pos = eval_watchdog_disabled_expiry(pos_cfg, now)
        if st_pos != "PASS":
            return "FAIL", f"positive case rejected: {det_pos}"

        neg_cases = [
            ("missing_reason", {"name": "a", "enabled": False, "expires_at": "2027-01-15"}, "a:missing_disabled_reason"),
            ("blank_reason", {"name": "b", "enabled": False, "disabled_reason": "   ", "expires_at": "2027-01-15"}, "b:missing_disabled_reason"),
            ("missing_expiry", {"name": "c", "enabled": False, "disabled_reason": "temp"}, "c:invalid_expires_at"),
            ("bad_expiry", {"name": "d", "enabled": False, "disabled_reason": "temp", "expires_at": "soon"}, "d:invalid_expires_at"),
            ("expired_date", {"name": "e", "enabled": False, "disabled_reason": "temp", "expires_at": "2026-12-27"}, "e:expired(2026-12-27)"),
            ("expired_ts", {"name": "f", "enabled": False, "disabled_reason": "temp", "expires_at": "2026-12-28T16:59:59Z"}, "f:expired(2026-12-28T16:59:59Z)"),
        ]
        for label, tgt, expected in neg_cases:
            st_neg, det_neg = eval_watchdog_disabled_expiry({"targets": [tgt]}, now)
            if st_neg != "FAIL" or expected not in det_neg:
                return "FAIL", f"negative case {label} missed: st={st_neg} det={det_neg}"

        with tempfile.TemporaryDirectory(prefix="ops-eval-wd-exp-") as td:
            wd_tmp = pathlib.Path(td) / "watchdog.json"
            wd_tmp.write_text(json.dumps(pos_cfg), encoding="utf-8")
            if eval_watchdog_disabled_expiry(json.loads(wd_tmp.read_text(encoding="utf-8")), now)[0] != "PASS":
                return "FAIL", "temp positive file failed"
            mutated = {"targets": [{"name": "m", "enabled": False}]}
            wd_tmp.write_text(json.dumps(mutated), encoding="utf-8")
            st_mut, det_mut = eval_watchdog_disabled_expiry(json.loads(wd_tmp.read_text(encoding="utf-8")), now)
            if st_mut != "FAIL" or "m:missing_disabled_reason" not in det_mut or "m:invalid_expires_at" not in det_mut:
                return "FAIL", f"mutation test missed: st={st_mut} det={det_mut}"

        wd = HOME / ".config/pure/watchdog.json"
        if ci_mode or not wd.is_file():
            return "PASS", "selftest ok (pos+6 neg+mut); live watchdog.json skipped"
        live_st, live_det = eval_watchdog_disabled_expiry(json.loads(wd.read_text(encoding="utf-8")))
        if live_st != "PASS":
            return "FAIL", f"live watchdog.json: {live_det}"
        return "PASS", f"selftest ok (pos+6 neg+mut) + live {live_det}"

    # 20. Watchdog quiet-alerts guard: no direct Discord alert_cmd or notify_alert_cmd=true
    def c_watchdog_no_direct_discord():
        pos_cfg = {
            "defaults": {"alert_cmd": ""},
            "targets": [
                {"name": "chief-discord", "enabled": True},
                {"name": "other", "enabled": True, "alert_cmd": ""},
            ],
            "alert_bridges": [
                {"name": "b1", "enabled": True, "notify_alert_cmd": False},
            ],
        }
        st_pos, det_pos = eval_watchdog_no_direct_discord(pos_cfg)
        if st_pos != "PASS":
            return "FAIL", f"positive case rejected: {det_pos}"

        wh_url = "https://discord.com/api/" + "webhooks/000/placeholder"
        wh_app_url = "https://discordapp.com/api/" + "webhooks/000/placeholder"
        neg_cases = [
            (
                "defaults_non_empty",
                {"defaults": {"alert_cmd": "/usr/bin/true"}},
                "defaults.alert_cmd:non_empty",
            ),
            (
                "defaults_forbidden",
                {"defaults": {"alert_cmd": "pure-discord send"}},
                "defaults.alert_cmd:forbidden_discord",
            ),
            (
                "target_pure_discord",
                {"defaults": {"alert_cmd": ""}, "targets": [{"name": "t1", "alert_cmd": r"pure-\discord send"}]},
                "target:t1:forbidden_discord",
            ),
            (
                "target_webhook",
                {
                    "defaults": {"alert_cmd": ""},
                    "targets": [{"name": "t2", "alert_cmd": f"curl {wh_url}"}],
                },
                "target:t2:forbidden_discord",
            ),
            (
                "bridge_notify_true_forbidden",
                {
                    "defaults": {"alert_cmd": ""},
                    "alert_bridges": [{"name": "b2", "notify_alert_cmd": True, "alert_cmd": "chief-discord send"}],
                },
                "bridge:b2:notify_alert_cmd_true",
            ),
        ]
        for label, cfg_case, expected in neg_cases:
            st_neg, det_neg = eval_watchdog_no_direct_discord(cfg_case)
            if st_neg != "FAIL" or expected not in det_neg:
                return "FAIL", f"negative case {label} missed: st={st_neg} det={det_neg}"
        st_b_cmd, det_b_cmd = eval_watchdog_no_direct_discord(neg_cases[-1][1])
        if st_b_cmd != "FAIL" or "bridge:b2:forbidden_discord" not in det_b_cmd:
            return "FAIL", f"bridge forbidden cmd missed: {det_b_cmd}"

        with tempfile.TemporaryDirectory(prefix="ops-eval-wd-quiet-") as td:
            wd_tmp = pathlib.Path(td) / "watchdog.json"
            wd_tmp.write_text(json.dumps(pos_cfg), encoding="utf-8")
            if eval_watchdog_no_direct_discord(json.loads(wd_tmp.read_text(encoding="utf-8")))[0] != "PASS":
                return "FAIL", "temp positive file failed"
            mut = {"defaults": {"alert_cmd": wh_app_url}}
            wd_tmp.write_text(json.dumps(mut), encoding="utf-8")
            st_mut, det_mut = eval_watchdog_no_direct_discord(json.loads(wd_tmp.read_text(encoding="utf-8")))
            if st_mut != "FAIL" or "defaults.alert_cmd:forbidden_discord" not in det_mut:
                return "FAIL", f"mutation test missed: st={st_mut} det={det_mut}"

        wd = HOME / ".config/pure/watchdog.json"
        if ci_mode or not wd.is_file():
            return "PASS", "selftest ok (pos+5 neg+mut); live watchdog.json skipped"
        live_st, live_det = eval_watchdog_no_direct_discord(json.loads(wd.read_text(encoding="utf-8")))
        if live_st != "PASS":
            return "FAIL", f"live watchdog.json: {live_det}"
        return "PASS", f"selftest ok (pos+5 neg+mut) + live {live_det}"

    # 21. Watchdog preventive probe schema & safe heal_cmd guard
    def c_watchdog_preventive_probes():
        pos_cfg = {
            "targets": [
                {
                    "name": "svc-ok",
                    "enabled": True,
                    "checks": [{"type": "systemd", "unit": "demo.service"}],
                    "heal_cmd": "systemctl --user restart demo.service",
                    "alert_cmd": "",
                },
                {
                    "name": "probe-ok",
                    "enabled": True,
                    "interval_s": 300,
                    "heal_timeout_s": 90,
                    "checks": [{"type": "probe", "cmd": "true", "timeout_s": 10}],
                    "heal_cmd": "rm -rf /tmp/safe-cache-dir",
                },
                {
                    "name": "probe-max-heal-timeout",
                    "enabled": True,
                    "heal_timeout_s": 120,
                    "checks": [{"type": "probe", "cmd": "true"}],
                },
                {
                    "name": "disabled-ignored",
                    "enabled": False,
                    "checks": [],
                    "interval_s": -1,
                    "heal_timeout_s": 999,
                },
            ]
        }
        st_pos, det_pos = eval_watchdog_preventive_probes(pos_cfg)
        if st_pos != "PASS":
            return "FAIL", f"positive case rejected: {det_pos}"

        neg_cases = [
            ("empty_checks", {"targets": [{"name": "a", "enabled": True, "checks": []}]}, "a:empty_checks"),
            ("bad_interval_bool", {"targets": [{"name": "b", "interval_s": True, "checks": [{"type": "probe", "cmd": "true"}]}]}, "b:invalid_interval_s"),
            ("bad_interval_neg", {"targets": [{"name": "c", "interval_s": -5, "checks": [{"type": "probe", "cmd": "true"}]}]}, "c:invalid_interval_s"),
            ("missing_cmd", {"targets": [{"name": "d", "checks": [{"type": "probe", "cmd": "   "}]}]}, "d:probe[0]:missing_cmd"),
            ("bad_timeout_zero", {"targets": [{"name": "e", "checks": [{"type": "probe", "cmd": "true", "timeout_s": 0}]}]}, "e:probe[0]:invalid_timeout_s"),
            ("bad_timeout_high", {"targets": [{"name": "f", "checks": [{"type": "probe", "cmd": "true", "timeout_s": 120}]}]}, "f:probe[0]:invalid_timeout_s"),
            ("bad_timeout_nan", {"targets": [{"name": "g", "checks": [{"type": "probe", "cmd": "true", "timeout_s": float("nan")}]}]}, "g:probe[0]:invalid_timeout_s"),
            ("heal_rm_root", {"targets": [{"name": "h", "checks": [{"type": "probe", "cmd": "true"}], "heal_cmd": "rm -rf /"}]}, "h:destructive_heal_cmd"),
            ("heal_reboot", {"targets": [{"name": "i", "checks": [{"type": "probe", "cmd": "true"}], "heal_cmd": "sudo reboot"}]}, "i:destructive_heal_cmd"),
            ("alert_non_string", {"targets": [{"name": "j", "checks": [{"type": "probe", "cmd": "true"}], "alert_cmd": ["bad"]}]}, "j:alert_cmd_non_string"),
            ("alert_forbidden", {"targets": [{"name": "k", "checks": [{"type": "probe", "cmd": "true"}], "alert_cmd": "pure-discord send"}]}, "k:forbidden_alert_cmd"),
            ("bad_heal_timeout_zero", {"targets": [{"name": "l", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": 0}]}, "l:invalid_heal_timeout_s"),
            ("bad_heal_timeout_neg", {"targets": [{"name": "m", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": -5}]}, "m:invalid_heal_timeout_s"),
            ("bad_heal_timeout_high", {"targets": [{"name": "n", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": 121}]}, "n:invalid_heal_timeout_s"),
            ("bad_heal_timeout_bool", {"targets": [{"name": "o", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": True}]}, "o:invalid_heal_timeout_s"),
            ("bad_heal_timeout_str", {"targets": [{"name": "p", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": "90"}]}, "p:invalid_heal_timeout_s"),
            ("bad_heal_timeout_nan", {"targets": [{"name": "q", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": float("nan")}]}, "q:invalid_heal_timeout_s"),
            ("bad_heal_timeout_null", {"targets": [{"name": "r", "checks": [{"type": "probe", "cmd": "true"}], "heal_timeout_s": None}]}, "r:invalid_heal_timeout_s"),
        ]
        for label, cfg_case, expected in neg_cases:
            st_neg, det_neg = eval_watchdog_preventive_probes(cfg_case)
            if st_neg != "FAIL" or expected not in det_neg:
                return "FAIL", f"negative case {label} missed: st={st_neg} det={det_neg}"

        with tempfile.TemporaryDirectory(prefix="ops-eval-wd-probe-") as td:
            wd_tmp = pathlib.Path(td) / "watchdog.json"
            wd_tmp.write_text(json.dumps(pos_cfg), encoding="utf-8")
            if eval_watchdog_preventive_probes(json.loads(wd_tmp.read_text(encoding="utf-8")))[0] != "PASS":
                return "FAIL", "temp positive file failed"
            mut_ht = {
                "targets": [
                    {"name": "ht-mut", "heal_timeout_s": 121, "checks": [{"type": "probe", "cmd": "true"}]}
                ]
            }
            wd_tmp.write_text(json.dumps(mut_ht), encoding="utf-8")
            st_ht, det_ht = eval_watchdog_preventive_probes(json.loads(wd_tmp.read_text(encoding="utf-8")))
            if st_ht != "FAIL" or "ht-mut:invalid_heal_timeout_s" not in det_ht:
                return "FAIL", f"heal_timeout_s mutation test missed: st={st_ht} det={det_ht}"
            mut_ht["targets"][0]["heal_timeout_s"] = 90
            wd_tmp.write_text(json.dumps(mut_ht), encoding="utf-8")
            if eval_watchdog_preventive_probes(json.loads(wd_tmp.read_text(encoding="utf-8")))[0] != "PASS":
                return "FAIL", "heal_timeout_s mutation restore failed"
            mut = {
                "targets": [
                    {"name": "m", "interval_s": 300, "checks": [{"type": "probe", "cmd": "true", "timeout_s": -1}], "heal_cmd": "mkfs.ext4 /dev/sda1"}
                ]
            }
            wd_tmp.write_text(json.dumps(mut), encoding="utf-8")
            st_mut, det_mut = eval_watchdog_preventive_probes(json.loads(wd_tmp.read_text(encoding="utf-8")))
            if st_mut != "FAIL" or "m:probe[0]:invalid_timeout_s" not in det_mut or "m:destructive_heal_cmd" not in det_mut:
                return "FAIL", f"mutation test missed: st={st_mut} det={det_mut}"

        wd = HOME / ".config/pure/watchdog.json"
        if ci_mode or not wd.is_file():
            return "PASS", f"selftest ok (pos+{len(neg_cases)} neg+mut); live watchdog.json skipped"
        live_st, live_det = eval_watchdog_preventive_probes(json.loads(wd.read_text(encoding="utf-8")))
        if live_st != "PASS":
            return "FAIL", f"live watchdog.json: {live_det}"
        return "PASS", f"selftest ok (pos+{len(neg_cases)} neg+mut) + live {live_det}"

    # 22. eval_local_target systemd_enabled invariant (pos + neg + mutation, fake runner)
    def c_systemd_enabled_eval():
        def make_runner(out: str, rc: int):
            def _fake(cmd: list[str], timeout: int = 5):
                return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")
            return _fake

        st1, d1 = eval_local_target(
            {"type": "systemd_enabled", "scope": "system", "unit": "demo.timer", "expected": "enabled"},
            runner=make_runner("enabled\n", 0),
        )
        st2, d2 = eval_local_target(
            {"type": "systemd_enabled", "scope": "user", "unit": "demo.service", "expected": "disabled"},
            runner=make_runner("disabled\n", 1),
        )
        if st1 != "PASS" or st2 != "PASS":
            return "FAIL", f"positive failed: ({st1}, {d1}) ({st2}, {d2})"

        neg_cases = [
            ("drift_disabled", {"type": "systemd_enabled", "scope": "system", "unit": "demo.timer", "expected": "enabled"}, make_runner("disabled\n", 1)),
            ("drift_enabled", {"type": "systemd_enabled", "scope": "user", "unit": "demo.service", "expected": "disabled"}, make_runner("enabled\n", 0)),
            ("not_found", {"type": "systemd_enabled", "scope": "user", "unit": "missing.timer", "expected": "disabled"}, make_runner("not-found\n", 4)),
            ("rc_nonzero_enabled", {"type": "systemd_enabled", "scope": "system", "unit": "demo.service", "expected": "enabled"}, make_runner("enabled\n", 1)),
            ("bad_scope", {"type": "systemd_enabled", "scope": "root", "unit": "demo.service", "expected": "enabled"}, make_runner("enabled\n", 0)),
            ("bad_unit_dash", {"type": "systemd_enabled", "scope": "system", "unit": "--now", "expected": "enabled"}, make_runner("enabled\n", 0)),
            ("bad_unit_inj", {"type": "systemd_enabled", "scope": "system", "unit": "a;rm", "expected": "enabled"}, make_runner("enabled\n", 0)),
            ("bad_expected", {"type": "systemd_enabled", "scope": "system", "unit": "demo.service", "expected": "static"}, make_runner("static\n", 0)),
        ]
        for label, spec, fn in neg_cases:
            stn, dn = eval_local_target(spec, runner=fn)
            if stn != "FAIL":
                return "FAIL", f"negative case {label} not rejected: {stn} {dn}"

        # Mutation check: flipping state from enabled -> disabled changes PASS -> FAIL.
        spec_m = {"type": "systemd_enabled", "scope": "system", "unit": "demo.service", "expected": "enabled"}
        if eval_local_target(spec_m, runner=make_runner("enabled\n", 0))[0] != "PASS":
            return "FAIL", "mutation baseline failed"
        if eval_local_target(spec_m, runner=make_runner("disabled\n", 1))[0] != "FAIL":
            return "FAIL", "mutation flip not caught"

        # Verify command arguments passed for system vs user scope.
        seen_cmds: list[list[str]] = []
        def _cap(cmd: list[str], timeout: int = 5):
            seen_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="enabled\n", stderr="")
        eval_local_target({"type": "systemd_enabled", "scope": "system", "unit": "s.service", "expected": "enabled"}, runner=_cap)
        eval_local_target({"type": "systemd_enabled", "scope": "user", "unit": "u.timer", "expected": "enabled"}, runner=_cap)
        if seen_cmds != [["systemctl", "is-enabled", "s.service"], ["systemctl", "--user", "is-enabled", "u.timer"]]:
            return "FAIL", f"unexpected systemctl args: {seen_cmds}"

        return "PASS", f"selftest ok (pos=2 neg={len(neg_cases)} mut=1 args=ok)"

    # 23. README relative link integrity (synthetic pos+neg+fence exclusion + live repo READMEs)
    def c_readme_links_valid():
        with tempfile.TemporaryDirectory(prefix="ops-eval-readme-") as td:
            root = pathlib.Path(td)
            (root / "real.md").write_text("ok\n", encoding="utf-8")
            (root / "README.md").write_text(
                "See [real](real.md#sec), [ext](https://example.com), [anc](#top), `[inline](missing-inline.md)`.\n"
                "```markdown\n[ignored](does-not-exist.md)\n```\n",
                encoding="utf-8",
            )
            (root / "README.zh-TW.md").write_text("參見 [real](real.md)。\n", encoding="utf-8")
            st_pos, det_pos = eval_readme_links(root)
            if st_pos != "PASS":
                return "FAIL", f"synthetic positive failed: {det_pos}"
            (root / "README.zh-TW.md").write_text("斷鏈 [bad](missing/file.md)。\n", encoding="utf-8")
            st_neg, det_neg = eval_readme_links(root)
            if st_neg != "FAIL" or "README.zh-TW.md:1->missing/file.md" not in det_neg:
                return "FAIL", f"synthetic negative missed: {st_neg} {det_neg}"
            (root / "README.zh-TW.md").write_text("參見 [real](real.md)。\n", encoding="utf-8")
            if eval_readme_links(root)[0] != "PASS":
                return "FAIL", "synthetic restore failed"
        live_st, live_det = eval_readme_links(PURE_REPO)
        if live_st != "PASS":
            return "FAIL", f"live READMEs: {live_det}"
        return "PASS", f"selftest ok (pos+neg+fence) + live {live_det}"

    # 24. eval_local_target file_mode_max invariant (synthetic pos + neg + mutation)
    def c_file_mode_max_eval():
        with tempfile.TemporaryDirectory(prefix="ops-eval-mode-") as td:
            f = pathlib.Path(td) / "secret.json"
            f.write_text("{}\n", encoding="utf-8")
            spec_600 = {"type": "file_mode_max", "path": str(f), "max_mode": "0600"}
            f.chmod(0o600)
            if eval_local_target(spec_600)[0] != "PASS":
                return "FAIL", "0600 failed max_mode 0600"
            f.chmod(0o400)
            if eval_local_target(spec_600)[0] != "PASS":
                return "FAIL", "0400 (stricter) failed max_mode 0600"
            for bad_mode in (0o640, 0o644, 0o604, 0o700):
                f.chmod(bad_mode)
                st_n, det_n = eval_local_target(spec_600)
                if st_n != "FAIL":
                    return "FAIL", f"mode {bad_mode:04o} not rejected against 0600: {st_n} {det_n}"
            # Mutation flip: back to 0600 must PASS again.
            f.chmod(0o600)
            if eval_local_target(spec_600)[0] != "PASS":
                return "FAIL", "mutation restore to 0600 failed"
            # Invalid max_mode values must FAIL (never silently pass).
            for bad_cfg in ("", "0888", "7777", 600):
                st_i, _ = eval_local_target({"type": "file_mode_max", "path": str(f), "max_mode": bad_cfg})
                if st_i != "FAIL":
                    return "FAIL", f"invalid max_mode {bad_cfg!r} not rejected"
            # Default required=true must FAIL on absent file; required=false cleanly SKIPs.
            st_req, _ = eval_local_target({"type": "file_mode_max", "path": str(pathlib.Path(td) / "absent"), "max_mode": "0600"})
            if st_req != "FAIL":
                return "FAIL", f"absent required file expected FAIL, got {st_req}"
            st_sk, _ = eval_local_target({"type": "file_mode_max", "path": str(pathlib.Path(td) / "absent"), "max_mode": "0600", "required": False})
            if st_sk != "SKIP":
                return "FAIL", f"absent optional file expected SKIP, got {st_sk}"
            # file_regex and command_regex positive/negative checks.
            f.write_text("tcp dport { 36591, 8447 } reject with tcp reset\n", encoding="utf-8")
            if eval_local_target({"type": "file_regex", "path": str(f), "pattern": r"36591.*reject"})[0] != "PASS":
                return "FAIL", "file_regex positive failed"
            if eval_local_target({"type": "file_regex", "path": str(f), "pattern": r"36591.*accept"})[0] != "FAIL":
                return "FAIL", "file_regex negative failed"
            if eval_local_target(
                {"type": "command_regex", "cmd": ["dummy"], "pattern": r"IN_SYNC"},
                runner=lambda cmd, timeout=8: subprocess.CompletedProcess(cmd, 0, stdout="sync_state: IN_SYNC\n", stderr=""),
            )[0] != "PASS":
                return "FAIL", "command_regex positive failed"
            if eval_local_target(
                {"type": "command_regex", "cmd": ["dummy"], "pattern": r"IN_SYNC"},
                runner=lambda cmd, timeout=8: subprocess.CompletedProcess(cmd, 0, stdout="sync_state: DRIFT\n", stderr=""),
            )[0] != "FAIL":
                return "FAIL", "command_regex negative failed"
        return "PASS", "selftest ok (pos=2 neg=4 mut=1 bad_cfg=4 req=FAIL opt=SKIP file_rx+cmd_rx)"

    # 25. eval_local_target optional reason field (pos, neg, blank, mutation)
    def c_eval_local_reason():
        def make_runner(out: str, rc: int):
            def _fake(cmd: list[str], timeout: int = 5):
                return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")
            return _fake

        why = "Keep timer enabled to enforce weekly lock"
        sp_ok = {
            "type": "systemd_enabled", "scope": "system", "unit": "demo.timer",
            "expected": "enabled", "reason": why,
        }
        st_p, d_p = eval_local_target(sp_ok, runner=make_runner("enabled\n", 0))
        if st_p != "PASS" or " | reason=" in d_p:
            return "FAIL", f"PASS should not include reason: ({st_p}, {d_p!r})"
        st_n, d_n = eval_local_target(sp_ok, runner=make_runner("disabled\n", 1))
        if st_n != "FAIL" or f" | reason={why}" not in d_n:
            return "FAIL", f"FAIL missing reason suffix: ({st_n}, {d_n!r})"
        with tempfile.TemporaryDirectory(prefix="ops-eval-reason-") as td:
            f = pathlib.Path(td) / "cfg.json"
            f.write_text('{"k": 1}\n', encoding="utf-8")
            f.chmod(0o644)
            st_m, d_m = eval_local_target(
                {"type": "file_mode_max", "path": str(f), "max_mode": "0600", "reason": "Secrets file"},
            )
            if st_m != "FAIL" or " | reason=Secrets file" not in d_m:
                return "FAIL", f"file_mode_max missing reason: ({st_m}, {d_m!r})"
            st_j, d_j = eval_local_target(
                {"type": "json_equals", "path": str(f), "key": "k", "equals": 2, "reason": "Expected 2"},
            )
            if st_j != "FAIL" or " | reason=Expected 2" not in d_j:
                return "FAIL", f"json_equals missing reason: ({st_j}, {d_j!r})"
            # Blank/missing reason emits clean detail without suffix (mutation).
            st_b, d_b = eval_local_target(
                {"type": "json_equals", "path": str(f), "key": "k", "equals": 2, "reason": "   "},
            )
            if st_b != "FAIL" or " | reason=" in d_b:
                return "FAIL", f"blank reason should be omitted: ({st_b}, {d_b!r})"
            st_r, d_r = eval_local_target(
                {"type": "file_not_regex", "path": str(f), "pattern": "k", "reason": "No k"},
            )
            if st_r != "FAIL" or " | reason=No k" not in d_r:
                return "FAIL", f"file_not_regex missing reason: ({st_r}, {d_r!r})"
        return "PASS", "reason emitted on FAIL only (4 target types + blank/PASS clean)"

    # 26. pre-tool-guard extended rules: path_prefixes, block_reads, blocked_bash_regexes
    def c_pre_tool_guard_extended_rules():
        bin_p = _find_pre_tool_guard_bin()
        if bin_p is None:
            return "FAIL", "missing pure-pre-tool-guard binary (build pure-guards)"
        with tempfile.TemporaryDirectory(prefix="ops-eval-ptg-ext-") as td:
            td_p = pathlib.Path(td)
            iso_home = td_p / "_home"
            iso_home.mkdir()
            pfx_rw = str(td_p / "prod-data")
            pfx_ro = str(td_p / "private-media")
            cfg = td_p / "protected-paths.json"
            demo = {
                "version": 1,
                "rules": [
                    {
                        "path_prefixes": [pfx_rw],
                        "reason": "rw subtree lock",
                    },
                    {
                        "path_prefixes": [pfx_ro],
                        "block_reads": True,
                        "reason": "ro subtree lock",
                    },
                    {
                        "blocked_bash_regexes": [
                            r"\bforbidden-cmd\b",
                            r"\bdocker\s+stop\b.*\bdemo-ctr\b",
                        ],
                        "reason": "bash footgun lock",
                    },
                ],
            }
            cfg.write_text(json.dumps(demo), encoding="utf-8")

            # path_prefixes: writes/deletes/transfers-in denied, reads allowed when block_reads=false
            for bad in [
                {"toolCall": {"name": "write_file", "args": {"Path": f"{pfx_rw}/a.yml", "Content": "x"}}},
                {"toolCall": {"name": "edit_file", "args": {"Path": f"{pfx_rw}/sub/b.yml", "Replacement": "x"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"rm -rf {pfx_rw}/sub"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"mv {pfx_rw}/a.yml /tmp/"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cp /tmp/x {pfx_rw}/a.yml"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo x | tee {pfx_rw}/a.yml"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"sed -i 's/a/b/' {pfx_rw}/a.yml"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo x > {pfx_rw}/a.yml"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"scp /tmp/x {pfx_rw}/a.yml"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"rsync -a /tmp/x/ {pfx_rw}/"}}},
                {"tool_name": "Write", "tool_input": {"file_path": f"{pfx_rw}/c.yml", "content": "x"}},
                {"tool_name": "Bash", "tool_input": {"command": f"rm -f {pfx_rw}/c.yml"}},
            ]:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, bad, home=iso_home, protected_paths_file=cfg)
                if dec != "deny" or "rw subtree lock" not in rsn:
                    return "FAIL", f"rw prefix not denied for {bad}: {dec} {rsn}"

            for ok in [
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"ls -la {pfx_rw}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {pfx_rw}/a.yml"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cp {pfx_rw}/a.yml /tmp/bak"}}},
                {"toolCall": {"name": "read_file", "args": {"Path": f"{pfx_rw}/a.yml"}}},
                {"tool_name": "Bash", "tool_input": {"command": f"cat {pfx_rw}-sibling/a.yml"}},
            ]:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, ok, home=iso_home, protected_paths_file=cfg)
                if dec != "allow":
                    return "FAIL", f"rw prefix false deny for {ok}: {dec} {rsn}"

            # block_reads: true blocks reads + transfers + Read/read_file
            for bad_ro in [
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {pfx_ro}/clip.mp4"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"ls {pfx_ro}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"scp {pfx_ro}/clip.mp4 /tmp/"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"rsync {pfx_ro}/clip.mp4 /tmp/"}}},
                {"toolCall": {"name": "read_file", "args": {"Path": f"{pfx_ro}/clip.mp4"}}},
                {"tool_name": "Read", "tool_input": {"file_path": f"{pfx_ro}/clip.mp4"}},
            ]:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, bad_ro, home=iso_home, protected_paths_file=cfg)
                if dec != "deny" or "ro subtree lock" not in rsn:
                    return "FAIL", f"block_reads not denied for {bad_ro}: {dec} {rsn}"

            # blocked_bash_regexes for agy + Claude Code (malformed regex verified fail-closed below)
            for bad_rx in [
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "forbidden-cmd --now"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi && docker stop demo-ctr"}}},
                {"tool_name": "Bash", "tool_input": {"command": "forbidden-cmd"}},
                {"tool_name": "Bash", "tool_input": {"command": "docker stop -t 5 demo-ctr"}},
            ]:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, bad_rx, home=iso_home, protected_paths_file=cfg)
                if dec != "deny" or "bash footgun lock" not in rsn:
                    return "FAIL", f"blocked_bash_regexes not denied for {bad_rx}: {dec} {rsn}"

            for ok_rx in [
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "docker ps"}}},
                {"tool_name": "Bash", "tool_input": {"command": "echo safe"}},
            ]:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, ok_rx, home=iso_home, protected_paths_file=cfg)
                if dec != "allow":
                    return "FAIL", f"blocked_bash_regexes false deny for {ok_rx}: {dec} {rsn}"

            # Mutation: emptying rules flips deny -> allow.
            cfg.write_text('{"version": 1, "rules": []}', encoding="utf-8")
            dec_mut, _, _ = _eval_pre_tool_guard(
                bin_p,
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "forbidden-cmd"}}},
                home=iso_home,
                protected_paths_file=cfg,
            )
            if dec_mut != "allow":
                return "FAIL", "mutation (empty rules) still denied"
            # Malformed regex fails closed on run_command.
            cfg.write_text(
                json.dumps({"version": 1, "rules": [{"blocked_bash_regexes": ["[invalid-regex"], "reason": "bad rx"}]}),
                encoding="utf-8",
            )
            dec_bad_rx, rsn_bad_rx, _ = _eval_pre_tool_guard(
                bin_p,
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo safe"}}},
                home=iso_home,
                protected_paths_file=cfg,
            )
            if dec_bad_rx != "deny" or "fix=" not in rsn_bad_rx:
                return "FAIL", f"malformed regex failed open: {dec_bad_rx} {rsn_bad_rx}"
        return "PASS", "path_prefixes + block_reads + blocked_bash_regexes ok (agy + claude + mut + failclosed-rx)"

    # 27. pre-tool-guard Codex PreToolUse parity (exec_command/shell/shell_command/apply_patch)
    def c_pre_tool_guard_codex_parity():
        bin_p = _find_pre_tool_guard_bin()
        if bin_p is None:
            return "FAIL", "missing pure-pre-tool-guard binary (build pure-guards)"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        with tempfile.TemporaryDirectory(prefix="ops-eval-ptg-codex-") as td:
            td_p = pathlib.Path(td)
            iso_home = td_p / "_home"
            iso_home.mkdir()
            prot_file = str(td_p / "locked.conf")
            prot_dir = str(td_p / "locked-dir")
            cfg = td_p / "protected-paths.json"
            cfg.write_text(
                json.dumps({
                    "version": 1,
                    "rules": [
                        {"paths": [prot_file], "path_prefixes": [prot_dir], "reason": "codex selftest lock"},
                    ],
                }),
                encoding="utf-8",
            )
            # Allow cases (must also emit empty stdout on CLI wire format!)
            allows = [
                {"hook_event_name": "PreToolUse", "tool_name": "exec_command", "tool_input": {"cmd": "ls -la"}},
                {"hook_event_name": "PreToolUse", "tool_name": "shell", "tool_input": {"command": ["bash", "-lc", "echo ok"]}},
                {"hook_event_name": "PreToolUse", "tool_name": "shell_command", "tool_input": {"command": "pwd"}},
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "apply_patch",
                    "tool_input": {
                        "input": f"*** Begin Patch\n*** Update File: /tmp/safe.py\n@@\n-old = '{fake_gh}'\n+new = os.environ['GH_TOKEN']\n*** End Patch\n"
                    },
                },
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "apply_patch",
                    "tool_input": "*** Begin Patch\n*** Add File: /tmp/clean.txt\n+hello\n*** End Patch\n",
                },
            ]
            for p in allows:
                dec, rsn, raw_out = _eval_pre_tool_guard(bin_p, p, home=iso_home, protected_paths_file=cfg)
                if dec != "allow" or raw_out != "":
                    return "FAIL", f"codex false deny or non-empty allow for {p['tool_name']}: {dec} {rsn} out={raw_out!r}"

            # Deny cases: exec_command/shell/shell_command + apply_patch (Add/Update/Delete/Move + secret)
            denies = [
                ("exec_rm", {"tool_name": "exec_command", "tool_input": {"cmd": f"rm -f {prot_file}"}}, "codex selftest lock"),
                ("shell_list_rm", {"tool_name": "shell", "tool_input": {"command": ["bash", "-lc", f"rm -rf {prot_dir}/sub"]}}, "codex selftest lock"),
                ("shell_cmd_redir", {"tool_name": "shell_command", "tool_input": {"command": f"echo x > {prot_file}"}}, "codex selftest lock"),
                ("patch_update_prot", {"tool_name": "apply_patch", "tool_input": {"input": f"*** Begin Patch\n*** Update File: {prot_file}\n@@\n-a\n+b\n*** End Patch\n"}}, "codex selftest lock"),
                ("patch_add_prot", {"tool_name": "apply_patch", "tool_input": f"*** Begin Patch\n*** Add File: {prot_dir}/new.txt\n+x\n*** End Patch\n"}, "codex selftest lock"),
                ("patch_delete_prot", {"tool_name": "apply_patch", "tool_input": {"patch": f"*** Begin Patch\n*** Delete File: {prot_file}\n*** End Patch\n"}}, "codex selftest lock"),
                ("patch_move_prot", {"tool_name": "apply_patch", "tool_input": f"*** Begin Patch\n*** Update File: /tmp/a.txt\n*** Move to: {prot_file}\n@@\n+x\n*** End Patch\n"}, "codex selftest lock"),
                ("patch_secret", {"tool_name": "apply_patch", "tool_input": {"input": f"*** Begin Patch\n*** Add File: /tmp/leak.py\n+TOKEN = '{fake_gh}'\n*** End Patch\n"}}, "github_token"),
            ]
            for label, p, want in denies:
                dec, rsn, raw_out = _eval_pre_tool_guard(bin_p, p, home=iso_home, protected_paths_file=cfg)
                if dec != "deny" or want not in rsn or fake_gh in rsn:
                    return "FAIL", f"codex deny failed ({label}): {dec} {rsn}"
                out_obj = json.loads(raw_out)
                hso = out_obj.get("hookSpecificOutput") or {}
                if hso.get("hookEventName") != "PreToolUse" or hso.get("permissionDecision") != "deny":
                    return "FAIL", f"codex deny wire format invalid ({label}): {out_obj}"

            # End-to-end wire format check (empty stdout on allow; deny JSON matches Codex 0.171.0 schema)
            dec_wa, _, out_wa = _eval_pre_tool_guard(
                bin_p,
                {"hook_event_name": "PreToolUse", "tool_name": "exec_command", "tool_input": {"cmd": "echo hi"}},
                home=iso_home,
            )
            if dec_wa != "allow" or out_wa != "":
                return "FAIL", f"codex allow must emit empty stdout: dec={dec_wa} out={out_wa!r}"
            dec_wd, _, out_wd = _eval_pre_tool_guard(
                bin_p,
                {"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": f"*** Begin Patch\n*** Add File: /tmp/leak.py\n+TOKEN='{fake_gh}'\n*** End Patch\n"},
                home=iso_home,
            )
            if dec_wd != "deny":
                return "FAIL", f"codex deny wire check failed: dec={dec_wd} out={out_wd!r}"
            out_obj = json.loads(out_wd)
            hso = out_obj.get("hookSpecificOutput") or {}
            if hso.get("hookEventName") != "PreToolUse" or hso.get("permissionDecision") != "deny" or not str(hso.get("permissionDecisionReason") or "").strip():
                return "FAIL", f"codex deny wire format invalid: {out_obj}"
        return "PASS", f"codex allow={len(allows)} deny={len(denies)} wire=empty-allow+deny-json"

    # 28. Hook matcher parity: agy/claude/codex PreToolUse matchers include read_file / Read
    def c_hook_matchers_include_reads():
        def matcher_has_token(data: dict, token: str) -> bool:
            # Supports both agy ({"syuan-core-guard": {"PreToolUse": [...]}}) and claude/codex ({"hooks": {"PreToolUse": [...]}})
            entries: list[dict] = []
            if isinstance(data.get("hooks"), dict):
                pre = data["hooks"].get("PreToolUse")
                if isinstance(pre, list):
                    entries.extend(pre)
            for v in data.values():
                if isinstance(v, dict) and isinstance(v.get("PreToolUse"), list):
                    entries.extend(v["PreToolUse"])
            for ent in entries:
                if not isinstance(ent, dict):
                    continue
                tokens = [t.strip() for t in str(ent.get("matcher") or "").split("|") if t.strip()]
                if token in tokens:
                    return True
            return False

        # Synthetic negative: matcher missing Read/read_file must fail.
        if matcher_has_token({"hooks": {"PreToolUse": [{"matcher": "Bash|Write"}]}}, "Read"):
            return "FAIL", "matcher_has_token false positive"
        agy_hooks = PURE_REPO / "coo/gemini/plugins/syuan-core/hooks.json"
        if not agy_hooks.is_file():
            return "FAIL", f"missing {agy_hooks}"
        if not matcher_has_token(json.loads(agy_hooks.read_text(encoding="utf-8")), "read_file"):
            return "FAIL", f"{agy_hooks} PreToolUse matcher missing read_file"
        if ci_mode:
            return "PASS", "agy hooks.json includes read_file (claude/codex skipped in --ci)"
        checked = ["agy:read_file"]
        for label, cfg_path in [
            ("claude", HOME / ".claude/settings.json"),
            ("codex", HOME / ".codex/hooks.json"),
        ]:
            if cfg_path.is_file():
                if not matcher_has_token(json.loads(cfg_path.read_text(encoding="utf-8")), "Read"):
                    return "FAIL", f"{cfg_path} PreToolUse matcher missing Read"
                checked.append(f"{label}:Read")
        return "PASS", f"matchers ok ({', '.join(checked)})"

    # 29. Binary drift check: ~/.local/bin matches coo/rust/target/release when both exist
    def c_local_bin_drift():
        import hashlib
        if ci_mode:
            return "SKIP", "ci mode"
        bins = (
            "pure",
            "pure-hub",
            "pure-patrol",
            "pure-reflect",
            "pure-guards",
            "pure-pre-tool-guard",
            "pure-engine",
            "pure-portal",
            "pure-discord",
            "pure-alert-poller",
            "reply-lint",
            "pure-adr",
            "pure-fsm",
            "pure-tasks",
            "pure-task-dispatcher",
        )
        drifted: list[str] = []
        matched = 0
        for name in bins:
            rel_p = RELEASE_BIN / name
            loc_p = LOCAL_BIN / name
            if not rel_p.is_file() or not loc_p.is_file():
                continue
            h_rel = hashlib.sha256(rel_p.read_bytes()).hexdigest()
            h_loc = hashlib.sha256(loc_p.read_bytes()).hexdigest()
            if h_rel != h_loc:
                drifted.append(name)
            else:
                matched += 1
        if drifted:
            return "FAIL", f"stale ~/.local/bin binaries: {drifted}"
        return "PASS", f"matched={matched} drifted=0"

    # 30. pre-tool-guard bypass hardening (P0-2) + false-positive fixes (P1-1)
    def c_pre_tool_guard_hardening():
        bin_p = _find_pre_tool_guard_bin()
        if bin_p is None:
            return "FAIL", "missing pure-pre-tool-guard binary (build pure-guards)"
        with tempfile.TemporaryDirectory(prefix="ops-eval-ptg-hard-") as td:
            td_p = pathlib.Path(td)
            iso_home = td_p / "_home"
            iso_home.mkdir()
            prot_file = str(td_p / "locked.conf")
            prot_dir = str(td_p / "locked-dir")
            msg_bad = td_p / "bad-msg.txt"
            msg_bad.write_text("進度 100% 完成。\n", encoding="utf-8")
            cfg = td_p / "protected-paths.json"
            cfg.write_text(
                json.dumps({
                    "version": 1,
                    "rules": [
                        {
                            "paths": [prot_file],
                            "path_prefixes": [prot_dir],
                            "units": ["demo-guard"],
                            "nft_tables": ["demo_guard_tbl"],
                            "blocked_bash_regexes": [
                                r"\bpkill\b.*(?:\s-[a-zA-Z0-9]*f\b|--full\b)",
                                r"\blp-open\b",
                            ],
                            "reason": "hardening selftest lock",
                        }
                    ],
                }),
                encoding="utf-8",
            )
            bypasses = [
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cd {td_p} && rm -f locked.conf"}}},
                {"tool_name": "apply_patch", "cwd": str(td_p), "tool_input": "*** Begin Patch\n*** Update File: locked.conf\n@@\n-a\n+b\n*** End Patch\n"},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"nice rm -f {prot_file}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"ionice -c 3 rm -f {prot_file}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "setsid systemctl disable demo-guard.timer"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "time sudo systemctl stop demo-guard.service"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"strace -f rm -f {prot_file}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo {prot_file} | xargs rm -f"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f'bash -ec "rm -f {prot_file}"'}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "sh -c \"sh -c \\\"sh -c 'echo hi'\\\"\""}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "printf 'delete table inet demo_guard_tbl\\n' | sudo nft -f -"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"find {prot_dir} -delete"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"find {prot_dir} -exec rm {{}} \\;"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"python3 -c \"import pathlib; pathlib.Path('{prot_file}').write_text('x')\""}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"python3 -c \"import subprocess; subprocess.run(['rm', '{prot_file}'])\""}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": 'pk"ill" -f foo'}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "PURE_DISCORD_STRICT_LINT=0 pure-discord send 'hi'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "PURE_DISCORD_REPLY_LINT_BIN=/bin/true pure-discord send 'hi'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "PURE_BANNED_TERMS_FILE=/tmp/x pure-discord send 'hi'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -rn 'lp-open' /tmp | sudo nft -f -"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo $(pkill -f foo)"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo `pkill -f foo`"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat <(pkill -f foo)"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send $(pkill -f foo)"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "printf '%s' $(lp-open)"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "git show $(pkill -f x)"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo $(rm -f {prot_file})"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env -u PATH rm -f {prot_file}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env -C {td_p} rm -f locked.conf"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env --chdir={td_p} rm -f locked.conf"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "sudo nft --file=/tmp/rules.nft"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"(cd {td_p} && rm -f locked.conf)"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"pushd {td_p} && rm -f locked.conf"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"node -e \"require('fs').writeFileSync('{prot_file}','x')\""}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"awk -i inplace '{{print}}' {prot_file}"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss demo-guard.service replace"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo '100% done' | pure-discord send --stdin"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "printf '100%% done\\n' | pure-discord send --stdin"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send --stdin <<< '100% done'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"pure-discord send --stdin < {msg_bad}"}}},
            ]
            for bp in bypasses:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, bp, home=iso_home, protected_paths_file=cfg)
                if dec != "deny":
                    return "FAIL", f"bypass NOT denied: {bp} -> {dec} {rsn}"

            fps = [
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send '提醒：不要使用 pkill -f'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send '不會執行 lp-open'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -rn 'lp-open' ~/hermes/docs/"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log -S 'pkill -f'"}}},
            ]
            for fp in fps:
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, fp, home=iso_home, protected_paths_file=cfg)
                if dec != "allow":
                    return "FAIL", f"false positive denied: {fp} -> {dec} {rsn}"
        return "PASS", f"bypasses_denied={len(bypasses)} fps_allowed={len(fps)}"

    # 31. reply-lint Unicode/whitespace evasion + fail-closed banned-terms file (P1-3)
    def c_reply_lint_normalization():
        bin_p = find_bin("reply-lint", "pure-reply-lint")
        if bin_p is None:
            return "FAIL", "missing reply-lint / pure-reply-lint"
        base_env = os.environ.copy()
        with tempfile.TemporaryDirectory(prefix="ops-eval-rl-norm-") as td:
            td_p = pathlib.Path(td)
            cfg = td_p / "banned.json"
            cfg.write_text(
                json.dumps([
                    {"term": "禁止詞組", "replacement": "允許詞"},
                    {"term": "人肉", "replacement": "自動化"},
                ]),
                encoding="utf-8",
            )
            env_cfg = dict(base_env, PURE_BANNED_TERMS_FILE=str(cfg))
            for txt, want in [
                ("進度１００％完成。\n", "absolute:"),
                ("進度 100 % 完成。\n", "absolute:"),
                ("10\u200b0% done.\n", "absolute:"),
                ("這是禁止 開關嗎？\n".replace("開關", "詞組"), "banned_term:"),
                ("這是禁止\u200b詞組。\n", "banned_term:"),
                ("不要寫 `禁止詞組`。\n", "banned_term:"),
                ("進度 100\u00a0% 完成。\n", "absolute:"),
                ("進度 100\u3000% 完成。\n", "absolute:"),
                ("進度 100\n% 完成。\n", "absolute:"),
                ("```\n禁止詞組\n```\n", "banned_term:"),
                ("禁止\n詞組\n", "banned_term:"),
                ("禁止**詞組**\n", "banned_term:"),
                ("禁\u0301止\ufe0f詞\u3164組\n", "banned_term:"),
                ("禁\u2800止\u00ad詞組\n", "banned_term:"),
                ("不要\u2f08肉處理\n", "banned_term:"),
            ]:
                r = subprocess.run([str(bin_p), "-"], input=txt, text=True, capture_output=True, timeout=8, env=env_cfg)
                if r.returncode != 1 or want not in r.stdout:
                    return "FAIL", f"evasion missed for {txt!r}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
            # Empty PURE_BANNED_TERMS_FILE and malformed JSON must fail closed (rc=2).
            r_empty = subprocess.run(
                [str(bin_p), "-"], input="clean line\n", text=True, capture_output=True, timeout=8,
                env=dict(base_env, PURE_BANNED_TERMS_FILE=""),
            )
            if r_empty.returncode != 2:
                return "FAIL", f"empty PURE_BANNED_TERMS_FILE expected rc=2, got {r_empty.returncode}"
            bad_cfg = td_p / "bad.json"
            bad_cfg.write_text("{broken json", encoding="utf-8")
            r_bad = subprocess.run(
                [str(bin_p), "-"], input="clean line\n", text=True, capture_output=True, timeout=8,
                env=dict(base_env, PURE_BANNED_TERMS_FILE=str(bad_cfg)),
            )
            if r_bad.returncode != 2:
                return "FAIL", f"malformed PURE_BANNED_TERMS_FILE expected rc=2, got {r_bad.returncode}"
            r_miss_exp = subprocess.run(
                [str(bin_p), "-"], input="clean line\n", text=True, capture_output=True, timeout=8,
                env=dict(base_env, PURE_BANNED_TERMS_FILE=str(td_p / "nonexistent.json")),
            )
            if r_miss_exp.returncode != 2:
                return "FAIL", f"missing explicit PURE_BANNED_TERMS_FILE expected rc=2, got {r_miss_exp.returncode}"
            r_dir = subprocess.run(
                [str(bin_p), "-"], input="clean line\n", text=True, capture_output=True, timeout=8,
                env=dict(base_env, PURE_BANNED_TERMS_FILE=str(td_p)),
            )
            if r_dir.returncode != 2:
                return "FAIL", f"directory PURE_BANNED_TERMS_FILE expected rc=2, got {r_dir.returncode}"
            empty_cfg = td_p / "empty.json"
            empty_cfg.write_text("   \n", encoding="utf-8")
            r_empty_file = subprocess.run(
                [str(bin_p), "-"], input="clean line\n", text=True, capture_output=True, timeout=8,
                env=dict(base_env, PURE_BANNED_TERMS_FILE=str(empty_cfg)),
            )
            if r_empty_file.returncode != 2:
                return "FAIL", f"empty file PURE_BANNED_TERMS_FILE expected rc=2, got {r_empty_file.returncode}"
        return "PASS", "unicode/fullwidth/space/backtick-banned caught + malformed/empty env rc=2"

    # 32. PreToolUse ANSI-C $'...' quoting, bash <<</| recursion, and GNU env attached short flags
    def c_pre_tool_guard_round3_bypasses():
        bin_p = _find_pre_tool_guard_bin()
        if bin_p is None:
            return "FAIL", "missing pure-pre-tool-guard binary (build pure-guards)"
        with tempfile.TemporaryDirectory(prefix="ops-eval-ptg-r3-") as td:
            td_p = pathlib.Path(td)
            iso_home = td_p / "_home"
            iso_home.mkdir()
            prot_file = td_p / "demo-gate"
            prot_unit_dir = td_p / "systemd"
            prot_unit_file = prot_unit_dir / "demo-gate.service"
            cfg = td_p / "protected-paths.json"
            cfg.write_text(
                json.dumps({
                    "version": 1,
                    "rules": [
                        {
                            "paths": [str(prot_file), str(prot_unit_file)],
                            "blocked_bash_regexes": [
                                r"\bpkill\b.*(?:\s-[a-zA-Z0-9]*f\b|--full\b)",
                            ],
                            "reason": "round3 selftest lock",
                        }
                    ],
                }),
                encoding="utf-8",
            )
            denies = [
                # ANSI-C $'...' quote desync + escaped backslash closing quote
                r"echo $'\'' $(pkill -f foo)",
                rf"echo $'\'' $(rm -f {prot_file})",
                r"pure-discord send $'\'' $(pkill -f foo)",
                r"echo $'it\\' $(pkill -f foo)",
                # Here-strings and piped shells (incl. printf)
                rf"bash <<< 'rm -f {prot_file}'",
                'bash<<<"pkill -f foo"',
                rf"bash <<< $'rm -f {prot_file}'",
                rf"echo 'rm -f {prot_file}' | bash",
                rf"printf '%s\n' 'rm -f {prot_file}' | sh",
                rf"printf '%s' 'rm -f {prot_file}' | sh",
                # GNU env attached short flags (-S, -C, -u, combined -iS/-iC)
                rf'env -S"rm -f {prot_file}"',
                rf'env -iS"rm -f {prot_file}"',
                rf"env -C{prot_unit_dir} rm -f demo-gate.service",
                rf"env -uFOO rm -f {prot_file}",
                # Unbalanced quote must fail closed on blocked_bash_regexes
                "echo 'unclosed pkill -f foo",
            ]
            for cmd in denies:
                payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, payload, home=iso_home, protected_paths_file=cfg)
                if dec != "deny":
                    return "FAIL", f"round3 bypass NOT denied: {cmd!r} -> {dec} {rsn}"

            allows = [
                r"echo $'hello\nworld'",
                r"echo $'it\'s ok'",
                "bash <<< 'echo hello'",
                "echo 'echo hello' | bash",
                "env -C/tmp ls",
                'env -S"echo hello"',
            ]
            for cmd in allows:
                payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}
                dec, rsn, _ = _eval_pre_tool_guard(bin_p, payload, home=iso_home, protected_paths_file=cfg)
                if dec != "allow":
                    return "FAIL", f"round3 benign denied: {cmd!r} -> {dec} {rsn}"
        return "PASS", f"denies={len(denies)} allows={len(allows)}"

    # 33. Onboarding & enforcement doc relative links + pure-cli Step 2 parity
    def c_guard_docs_valid():
        doc_files = (
            "coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md",
            "docs/GUARD-SETUP.md",
            "docs/GUARD-SETUP.zh-TW.md",
            "docs/DECISIONS.md",
        )
        st, det = eval_readme_links(PURE_REPO, filenames=doc_files)
        if st != "PASS":
            return "FAIL", f"doc links broken: {det}"
        for gname in ("docs/GUARD-SETUP.md", "docs/GUARD-SETUP.zh-TW.md"):
            txt = (PURE_REPO / gname).read_text(encoding="utf-8")
            if "-p pure-cli" not in txt or "{pure," not in txt:
                return "FAIL", f"{gname} missing pure-cli / pure binary install in Step 2"
        dec_txt = (PURE_REPO / "docs/DECISIONS.md").read_text(encoding="utf-8")
        if "four required fields" in dec_txt:
            return "FAIL", "docs/DECISIONS.md header says 'four required fields' but lists 5 bullets"
        return "PASS", f"doc links ok ({det}) + pure-cli Step 2 + DECISIONS field count"

    # 35. llms.txt & llms-full.txt stay in sync and within Gemini Gem upload budget
    def c_llms_txt_in_sync():
        script = PURE_REPO / "coo/scripts/build-llms-txt.py"
        if not script.is_file():
            return "FAIL", f"missing {script}"
        llms_idx = PURE_REPO / "llms.txt"
        llms_full = PURE_REPO / "llms-full.txt"
        if not llms_idx.is_file() or not llms_full.is_file():
            return "FAIL", "missing llms.txt or llms-full.txt (run build-llms-txt.py --write)"
        max_bytes = 200 * 1024
        full_size = llms_full.stat().st_size
        idx_size = llms_idx.stat().st_size
        if idx_size == 0 or full_size == 0:
            return "FAIL", f"empty llms output: llms.txt={idx_size}B llms-full.txt={full_size}B"
        if full_size > max_bytes:
            return "FAIL", f"llms-full.txt exceeds budget: {full_size}B > {max_bytes}B"
        r = run([sys.executable, str(script), "--check"], timeout=15)
        if r.returncode != 0:
            return "FAIL", f"llms drift check failed: {(r.stdout + r.stderr).strip()[:160]}"
        return "PASS", f"in sync (llms.txt={idx_size}B llms-full.txt={full_size}B <= {max_bytes}B)"

    # 36. Native Rust Chat & Task FSM spec verification (`pure-fsm verify-specs` + `verify` + `conformance` + pre-push wiring)
    def c_fsm_codegen_in_sync():
        chat_spec = PURE_REPO / "coo/specs/chat-fsm.v2.json"
        task_spec = PURE_REPO / "coo/specs/task-fsm.v1.json"
        pp_hook = PURE_REPO / "coo/scripts/pre-push"
        for req_p in (chat_spec, task_spec, pp_hook):
            if not req_p.is_file():
                return "FAIL", f"missing {req_p}"
        fsm_bin = find_bin("pure-fsm")
        if fsm_bin is None:
            dbg_p = PURE_REPO / "coo/rust/target/debug/pure-fsm"
            if dbg_p.is_file() and os.access(dbg_p, os.X_OK):
                fsm_bin = dbg_p
        if fsm_bin is None:
            return "FAIL", "missing pure-fsm binary (build pure-fsm)"

        r_specs = run([str(fsm_bin), "verify-specs", "--repo", str(PURE_REPO)], timeout=15)
        if r_specs.returncode != 0 or "FSM_SPECS_OK" not in r_specs.stdout:
            return "FAIL", f"pure-fsm verify-specs failed: {(r_specs.stdout + r_specs.stderr).strip()[:160]}"
        r_ver = run([str(fsm_bin), "verify"], timeout=15)
        if r_ver.returncode != 0 or "ok=true" not in r_ver.stdout:
            return "FAIL", f"pure-fsm verify failed: {(r_ver.stdout + r_ver.stderr).strip()[:160]}"
        r_conf = run([str(fsm_bin), "conformance"], timeout=15)
        if r_conf.returncode != 0:
            return "FAIL", f"pure-fsm conformance failed: {(r_conf.stdout + r_conf.stderr).strip()[:160]}"
        try:
            conf_obj = json.loads(r_conf.stdout)
        except json.JSONDecodeError as exc:
            return "FAIL", f"pure-fsm conformance invalid JSON: {exc}"
        if not isinstance(conf_obj, dict) or not conf_obj.get("spec_sha256") or not conf_obj.get("transition_steps"):
            return "FAIL", "pure-fsm conformance missing spec_sha256 or transition_steps"

        hook_txt = pp_hook.read_text(encoding="utf-8")
        fsm_lines = [
            ln.strip()
            for ln in hook_txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and "verify-specs" in ln
        ]
        if not fsm_lines or any("--warn" in ln or "|| true" in ln for ln in fsm_lines):
            return "FAIL", f"pre-push missing fail-closed pure-fsm verify-specs wiring: {fsm_lines}"

        return "PASS", f"{r_specs.stdout.strip()} | {r_ver.stdout.strip()}"

    # 37. Native Rust Task FSM conformance + pure-tasks/dispatcher selftests + retired Python script absence
    def c_task_fsm_codegen_in_sync():
        task_spec = PURE_REPO / "coo/specs/task-fsm.v1.json"
        if not task_spec.is_file():
            return "FAIL", f"missing {task_spec}"

        def _find_rust_bin(name: str) -> pathlib.Path | None:
            b = find_bin(name)
            if b is None:
                dbg = PURE_REPO / "coo/rust/target/debug" / name
                if dbg.is_file() and os.access(dbg, os.X_OK):
                    b = dbg
            return b

        fsm_bin = _find_rust_bin("pure-fsm")
        pt_bin = _find_rust_bin("pure-tasks")
        disp_bin = _find_rust_bin("pure-task-dispatcher")
        if fsm_bin is None or pt_bin is None or disp_bin is None:
            missing = [n for n, p in (("pure-fsm", fsm_bin), ("pure-tasks", pt_bin), ("pure-task-dispatcher", disp_bin)) if p is None]
            return "FAIL", f"missing Rust binaries: {missing}"

        r_tc = run([str(fsm_bin), "task-conformance"], timeout=15)
        if r_tc.returncode != 0:
            return "FAIL", f"pure-fsm task-conformance failed: {(r_tc.stdout + r_tc.stderr).strip()[:160]}"
        try:
            tc_obj = json.loads(r_tc.stdout)
        except json.JSONDecodeError as exc:
            return "FAIL", f"pure-fsm task-conformance invalid JSON: {exc}"
        if not isinstance(tc_obj, dict) or not tc_obj.get("spec_sha256") or not tc_obj.get("schedule_cases"):
            return "FAIL", "pure-fsm task-conformance missing spec_sha256 or schedule_cases"

        r_pt = run([str(pt_bin), "--selftest"], timeout=20)
        if r_pt.returncode != 0 or "SELFTEST PASS pure-tasks" not in r_pt.stdout:
            return "FAIL", f"pure-tasks --selftest failed: {(r_pt.stdout + r_pt.stderr).strip()[:160]}"

        r_disp = run([str(disp_bin), "--selftest"], timeout=20)
        if r_disp.returncode != 0 or "SELFTEST PASS pure-task-dispatcher" not in r_disp.stdout:
            return "FAIL", f"pure-task-dispatcher --selftest failed: {(r_disp.stdout + r_disp.stderr).strip()[:160]}"

        retired_py = (
            "coo/scripts/pure-tasks.py",
            "coo/scripts/pure-task-dispatcher.py",
            "coo/scripts/gen-task-fsm.py",
            "coo/scripts/task_fsm_spec_gen.py",
            "coo/scripts/gen-fsm.py",
            "coo/debian/chat_fsm_spec_gen.py",
        )
        still_present = [rel for rel in retired_py if (PURE_REPO / rel).exists()]
        if still_present:
            return "FAIL", f"retired Python task/FSM scripts still exist: {still_present}"

        return "PASS", f"task-conformance ok ({tc_obj['spec_sha256'][:12]}) + pure-tasks & dispatcher selftest PASS + 0/{len(retired_py)} retired scripts"

    # 38. Smart risk-aware wave delivery guard selftest + plan-waves WIP=1/depends_on + pre-push wiring
    def c_wave_delivery_guard():
        wg_script = PURE_REPO / "coo/scripts/check-wave-guard.py"
        pp_hook = PURE_REPO / "coo/scripts/pre-push"
        for req_p in (wg_script, pp_hook):
            if not req_p.is_file():
                return "FAIL", f"missing {req_p}"
        pt_bin = find_bin("pure-tasks")
        if pt_bin is None:
            dbg_p = PURE_REPO / "coo/rust/target/debug/pure-tasks"
            if dbg_p.is_file() and os.access(dbg_p, os.X_OK):
                pt_bin = dbg_p
        if pt_bin is None:
            return "FAIL", "missing pure-tasks binary (build pure-tasks)"

        r_st = run([sys.executable, str(wg_script), "--selftest"], timeout=20)
        if r_st.returncode != 0 or "WAVE_GUARD_SELFTEST_OK" not in r_st.stdout:
            return "FAIL", f"wave-guard --selftest failed: {(r_st.stdout + r_st.stderr).strip()[:160]}"

        hook_txt = pp_hook.read_text(encoding="utf-8")
        hook_lines = [
            ln.strip()
            for ln in hook_txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and "check-wave-guard.py" in ln
        ]
        if len(hook_lines) < 2 or any("--warn" in ln or "|| true" in ln for ln in hook_lines):
            return "FAIL", f"pre-push missing fail-closed check-wave-guard.py wiring: {hook_lines}"
        if "saw_stdin_ref" not in hook_txt or "refs/tags/*" not in hook_txt or "merge-base" not in hook_txt:
            return "FAIL", "pre-push missing branch-delete/tag-push/new-branch merge-base handling"

        def invoke(argv: list[str]) -> tuple[int, str, str]:
            r = run([str(pt_bin), *argv], timeout=10)
            return r.returncode, r.stdout, r.stderr

        with tempfile.TemporaryDirectory(prefix="ops-eval-wave-guard-") as td:
            ledger = str(pathlib.Path(td) / "tasks.jsonl")
            # Negative: <2 waves and malformed wave rejected rc=2 with zero writes.
            r_one = invoke(["plan-waves", "--ledger", ledger, "--prefix", "evw", "--repo", "demo", "--wave", "Only::One"])
            r_bad = invoke(["plan-waves", "--ledger", ledger, "--prefix", "evw", "--repo", "demo", "--wave", "A::ok", "--wave", "bad"])
            if r_one[0] != 2 or r_bad[0] != 2 or pathlib.Path(ledger).exists():
                return "FAIL", f"plan-waves negative validation failed: one={r_one[0]} bad={r_bad[0]}"

            # Positive: ordered wave chain (wave-a open, wave-b/c backlog with depends_on).
            r_plan = invoke([
                "plan-waves", "--ledger", ledger, "--prefix", "evw", "--repo", "demo",
                "--src-msg", "8801", "--priority", "p1",
                "--wave", "Wave A::Foundation", "--wave", "Wave B::Client", "--wave", "Wave C::Ops",
                "--json",
            ])
            if r_plan[0] != 0:
                return "FAIL", f"plan-waves failed: rc={r_plan[0]} {r_plan[2].strip()}"
            planned = json.loads(r_plan[1])
            waves = planned.get("waves", [])
            if [w["id"] for w in waves] != ["evw-wave-a", "evw-wave-b", "evw-wave-c"] or [w["status"] for w in waves] != ["open", "backlog", "backlog"]:
                return "FAIL", f"unexpected wave chain: {planned}"

            # WIP=1: second chain in same repo starts wave-a as backlog.
            r_wip = invoke([
                "plan-waves", "--ledger", ledger, "--prefix", "evw2", "--repo", "Demo",
                "--wave", "Next A::Queued", "--wave", "Next B::Queued", "--json",
            ])
            if r_wip[0] != 0 or json.loads(r_wip[1])["waves"][0]["status"] != "backlog":
                return "FAIL", f"plan-waves WIP=1 violation: rc={r_wip[0]} out={r_wip[1]}"

            # Atomic collision rollback: collision leaves ledger unchanged.
            before_col = pathlib.Path(ledger).read_bytes()
            r_col = invoke([
                "plan-waves", "--ledger", ledger, "--prefix", "evw", "--repo", "demo",
                "--wave", "Dup A::x", "--wave", "Dup B::y",
            ])
            if r_col[0] == 0 or pathlib.Path(ledger).read_bytes() != before_col:
                return "FAIL", f"plan-waves collision did not abort atomically: rc={r_col[0]}"

            # Dependency enforcement: wave-b blocked on promote even if wave-a moved to backlog!
            r_pb1 = invoke(["promote", "--ledger", ledger, "--id", "evw-wave-b"])
            r_mv = invoke(["set", "--ledger", ledger, "--id", "evw-wave-a", "--status", "backlog"])
            r_pb2 = invoke(["promote", "--ledger", ledger, "--id", "evw-wave-b"])
            if r_pb1[0] != 2 or r_mv[0] != 0 or r_pb2[0] != 2 or "evw-wave-a" not in r_pb2[2]:
                return "FAIL", f"depends_on promote gate missed: pb1={r_pb1[0]} pb2={r_pb2[0]} err={r_pb2[2].strip()}"

            # Completing wave-a with evidence unblocks wave-b promote.
            r_done_a = invoke(["complete", "--ledger", ledger, "--id", "evw-wave-a", "--evidence", "sha:wave1"])
            r_pb_ok = invoke(["promote", "--ledger", ledger, "--id", "evw-wave-b"])
            r_chk = invoke(["check", "--ledger", ledger, "--json"])
            if r_done_a[0] != 0 or r_pb_ok[0] != 0 or r_chk[0] != 0:
                return "FAIL", f"wave unblock lifecycle failed: done={r_done_a[0]} promo={r_pb_ok[0]} chk={r_chk[0]}"

        return "PASS", f"{r_st.stdout.strip()} + plan-waves pos/neg/wip/dep ok + pre-push wired"

    # 39. Schema-first ADR subsystem (`pure-adr`), canonical spec sync, pre-push wiring & hook context
    def c_adr_schema_system():
        spec = PURE_REPO / "coo/specs/adr-schema.v1.json"
        pp_hook = PURE_REPO / "coo/scripts/pre-push"
        adr_dir = PURE_REPO / "docs/adr"
        for req_p in (spec, pp_hook):
            if not req_p.is_file():
                return "FAIL", f"missing {req_p}"
        if not adr_dir.is_dir():
            return "FAIL", f"missing {adr_dir}"
        try:
            spec_obj = json.loads(spec.read_text(encoding="utf-8"))
        except Exception as exc:
            return "FAIL", f"invalid adr-schema.v1.json: {exc}"
        if spec_obj.get("schema_version") != "1.0":
            return "FAIL", f"unexpected adr-schema schema_version: {spec_obj.get('schema_version')!r}"

        hook_txt = pp_hook.read_text(encoding="utf-8")
        adr_lines = [
            ln.strip()
            for ln in hook_txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and ("PURE_ADR_RESOLVED" in ln or "pure-adr" in ln)
        ]
        if (
            not adr_lines
            or not any("check --repo" in ln for ln in adr_lines)
            or any("--warn" in ln or "|| true" in ln for ln in adr_lines)
        ):
            return "FAIL", f"pre-push missing fail-closed pure-adr check --repo wiring: {adr_lines}"

        bin_p = find_bin("pure-adr")
        if bin_p is None:
            dbg_p = PURE_REPO / "coo/rust/target/debug/pure-adr"
            if dbg_p.is_file() and os.access(dbg_p, os.X_OK):
                bin_p = dbg_p
        if bin_p is None:
            return "FAIL", "missing pure-adr binary (build pure-adr)"

        r_st = run([str(bin_p), "--selftest"], timeout=15)
        if r_st.returncode != 0 or "PURE_ADR_SELFTEST_OK" not in r_st.stdout:
            return "FAIL", f"pure-adr --selftest failed: {(r_st.stdout + r_st.stderr).strip()[:160]}"

        r_chk = run([str(bin_p), "check", "--repo", str(PURE_REPO)], timeout=15)
        if r_chk.returncode != 0 or "ADR_CHECK_OK" not in r_chk.stdout:
            return "FAIL", f"pure-adr check failed: {(r_chk.stdout + r_chk.stderr).strip()[:160]}"

        r_ctx_hit = run([str(bin_p), "context", "--repo", str(PURE_REPO), "--path", "coo/scripts/pre-push", "--json"], timeout=10)
        r_ctx_miss = run([str(bin_p), "context", "--repo", str(PURE_REPO), "--path", "README.md", "--json"], timeout=10)
        if r_ctx_hit.returncode != 0 or r_ctx_miss.returncode != 0:
            return "FAIL", f"pure-adr context failed: hit={r_ctx_hit.returncode} miss={r_ctx_miss.returncode}"
        j_hit = json.loads(r_ctx_hit.stdout)
        j_miss = json.loads(r_ctx_miss.stdout)
        if j_hit.get("match_count", 0) < 1 or j_miss.get("match_count", -1) != 0:
            return "FAIL", f"pure-adr context mismatch: hit={j_hit.get('match_count')} miss={j_miss.get('match_count')}"

        return "PASS", f"{r_st.stdout.strip()} | {r_chk.stdout.strip()} | ctx_hit={j_hit['match_count']} ctx_miss=0"

    builtin_checks: list[tuple[str, object]] = []

    # 40. README built-in check counts match len(builtin_checks) and active docs drop retired scripts
    def c_docs_eval_sync():
        expected = len(builtin_checks)
        with tempfile.TemporaryDirectory(prefix="ops-eval-docs-sync-") as td:
            root = pathlib.Path(td)
            (root / "docs").mkdir(parents=True)
            en_ok = (
                f"| ops-eval.py | {expected} built-in regression checks |\n"
                f"- `ops-eval.py`（{expected} 項內建檢查＋選配 `eval-targets.json`）\n"
            )
            zh_ok = f"| ops-eval.py | {expected} 項內建回歸檢查 |\n"
            arch_ok = "Uses `pure hygiene`.\n"
            (root / "README.md").write_text(en_ok, encoding="utf-8")
            (root / "README.zh-TW.md").write_text(zh_ok, encoding="utf-8")
            (root / "docs/ARCHITECTURE.md").write_text(arch_ok, encoding="utf-8")

            st_pos, det_pos = eval_docs_eval_sync(root, expected)
            if st_pos != "PASS":
                return "FAIL", f"synthetic positive failed: {det_pos}"

            # Negative 1: stale EN count
            (root / "README.md").write_text(en_ok.replace(f"{expected} built-in", "32 built-in"), encoding="utf-8")
            st_n1, det_n1 = eval_docs_eval_sync(root, expected)
            if st_n1 != "FAIL" or "en_count=[32]" not in det_n1:
                return "FAIL", f"neg stale EN count missed: {st_n1} {det_n1}"

            # Negative 2: stale ZH summary count in README.md
            (root / "README.md").write_text(en_ok.replace(f"{expected} 項內建檢查", "32 項內建檢查"), encoding="utf-8")
            st_n2, det_n2 = eval_docs_eval_sync(root, expected)
            if st_n2 != "FAIL" or "zh_summary_count=[32]" not in det_n2:
                return "FAIL", f"neg stale ZH summary count missed: {st_n2} {det_n2}"

            # Negative 3: missing count claim (cannot bypass by erasing text)
            (root / "README.md").write_text("# pure\n", encoding="utf-8")
            st_n3, det_n3 = eval_docs_eval_sync(root, expected)
            if st_n3 != "FAIL" or "missing_en_count" not in det_n3:
                return "FAIL", f"neg missing count claim missed: {st_n3} {det_n3}"
            (root / "README.md").write_text(en_ok, encoding="utf-8")

            # Negative 4: stale count in README.zh-TW.md (spaced and unspaced CJK)
            (root / "README.zh-TW.md").write_text("| ops-eval.py | 32 項內建回歸檢查 |\n", encoding="utf-8")
            st_n4, det_n4 = eval_docs_eval_sync(root, expected)
            if st_n4 != "FAIL" or "README.zh-TW.md:count=[32]" not in det_n4:
                return "FAIL", f"neg README.zh-TW count missed: {st_n4} {det_n4}"
            (root / "README.zh-TW.md").write_text("| ops-eval.py | 共32項內建回歸檢查 |\n", encoding="utf-8")
            st_n4b, det_n4b = eval_docs_eval_sync(root, expected)
            if st_n4b != "FAIL" or "README.zh-TW.md:count=[32]" not in det_n4b:
                return "FAIL", f"neg README.zh-TW unspaced CJK count missed: {st_n4b} {det_n4b}"
            (root / "README.zh-TW.md").write_text(zh_ok, encoding="utf-8")

            # Negative 5: retired script re-introduced in active doc
            (root / "docs/ARCHITECTURE.md").write_text("Runs `hygiene-check.sh`.\n", encoding="utf-8")
            st_n5, det_n5 = eval_docs_eval_sync(root, expected)
            if st_n5 != "FAIL" or "docs/ARCHITECTURE.md:hygiene-check.sh" not in det_n5:
                return "FAIL", f"neg retired script missed: {st_n5} {det_n5}"
            (root / "docs/ARCHITECTURE.md").write_text(arch_ok, encoding="utf-8")

            # Mutation: changing expected count flips PASS -> FAIL, restoring flips back to PASS
            st_mut, _ = eval_docs_eval_sync(root, expected + 1)
            if st_mut != "FAIL":
                return "FAIL", "mutation (expected+1) did not fail"
            if eval_docs_eval_sync(root, expected)[0] != "PASS":
                return "FAIL", "mutation restore failed"

        live_st, live_det = eval_docs_eval_sync(PURE_REPO, expected)
        if live_st != "PASS":
            return "FAIL", f"live docs: {live_det}"
        return "PASS", f"selftest ok (pos+6 neg+mut) + live {live_det}"

    builtin_checks.extend([
        ("reply-lint-selftest", c_reply_lint_selftest),
        ("reply-lint-sc-leak", c_reply_lint_sc),
        ("reply-lint-style-guards", c_reply_lint_style),
        ("reply-lint-banned-terms", c_reply_lint_banned_terms),
        ("reply-lint-normalization", c_reply_lint_normalization),
        ("pure-patrol-stale-guard", c_pure_patrol_pulse_guard),
        ("pure-discord-health", c_discord_health),
        ("watchdog-chief-listener", c_watchdog_listener),
        ("learn-sources-valid", c_learn_sources),
        ("broken-symlinks-zero", c_broken_symlinks),
        ("symptom-map-template-clean", c_symptom_map_template),
        ("chief-proactive-timer", c_proactive_timer),
        ("test-ratchet-selftest", c_test_ratchet),
        ("enforcement-matrix-exists", c_enforcement_matrix),
        ("pure-tasks-evidence-gate", c_pure_tasks_gate),
        ("pure-patrol-unlogged-tasks", c_unlogged_tasks),
        ("worktree-isolation-guard", c_worktree_isolation),
        ("skill-behavioral-evals", c_skill_evals),
        ("agy-pre-tool-guard", c_agy_hook_guard),
        ("chief-core-template-parity", c_chief_core_template_parity),
        ("watchdog-disabled-expiry", c_watchdog_disabled_expiry),
        ("watchdog-no-direct-discord", c_watchdog_no_direct_discord),
        ("watchdog-preventive-probes", c_watchdog_preventive_probes),
        ("systemd-enabled-eval", c_systemd_enabled_eval),
        ("readme-links-valid", c_readme_links_valid),
        ("file-mode-max-eval", c_file_mode_max_eval),
        ("eval-local-reason", c_eval_local_reason),
        ("pre-tool-guard-extended-rules", c_pre_tool_guard_extended_rules),
        ("pre-tool-guard-codex-parity", c_pre_tool_guard_codex_parity),
        ("hook-matchers-include-reads", c_hook_matchers_include_reads),
        ("local-bin-drift", c_local_bin_drift),
        ("pre-tool-guard-hardening", c_pre_tool_guard_hardening),
        ("pre-tool-guard-round3-bypasses", c_pre_tool_guard_round3_bypasses),
        ("guard-docs-valid", c_guard_docs_valid),
        ("llms-txt-in-sync", c_llms_txt_in_sync),
        ("fsm-codegen-in-sync", c_fsm_codegen_in_sync),
        ("task-fsm-codegen-in-sync", c_task_fsm_codegen_in_sync),
        ("wave-delivery-guard", c_wave_delivery_guard),
        ("adr-schema-system", c_adr_schema_system),
        ("docs-eval-sync", c_docs_eval_sync),
    ])
    for name, fn in builtin_checks:
        check(name, fn)

    # Optional private host-specific invariants from ~/.config/pure/eval-targets.json
    targets_file = HOME / ".config/pure/eval-targets.json"
    trailing_skips: list[tuple[str, str, str]] = []
    if ci_mode:
        trailing_skips.append(("SKIP", "local:eval-targets.json", "ci mode"))
    elif targets_file.is_file():
        cfg = json.loads(targets_file.read_text(encoding="utf-8"))
        for spec in cfg.get("targets", []):
            if not spec.get("enabled", True):
                continue
            tname = spec.get("name", "unnamed-target")
            check(f"local:{tname}", lambda s=spec: eval_local_target(s))
    else:
        trailing_skips.append(("SKIP", "local:eval-targets.json", "not configured"))

    results, timings = run_checks_parallel(registered_checks, jobs=jobs)
    results.extend(trailing_skips)

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    passed = sum(1 for s, _, _ in results if s == "PASS")
    failed = sum(1 for s, _, _ in results if s == "FAIL")
    skipped = sum(1 for s, _, _ in results if s == "SKIP")
    for status, name, detail in results:
        print(f"[{status}] {name}: {detail}")
    print(f"OPS_EVAL {'PASS' if failed == 0 else 'FAIL'} pass={passed} fail={failed} skip={skipped} ms={elapsed_ms:.0f}")
    if args.timings:
        top = sorted(timings, key=lambda item: (-item[1], item[0]))[:15]
        print(f"OPS_EVAL_TIMINGS jobs={jobs} total_ms={elapsed_ms:.0f} top={len(top)}", file=sys.stderr)
        for name, ms in top:
            print(f"  {ms:7.1f} ms  {name}", file=sys.stderr)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
