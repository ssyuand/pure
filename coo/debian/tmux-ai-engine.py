#!/usr/bin/env python3
"""
Lightweight, zero-daemon AI agent engine for tmux (agy / claude / codex).
Features:
  - Accurate state detection: waiting / done (unread) / working / idle
  - Per-state elapsed timer (e.g., 42s, 3m12s)
  - One-shot non-intrusive toast alerts when background AI finishes or waits
  - Syncs @ai_status window option so window tabs show live state icons
  - Remote actions without switching panes: send / approve / cancel / jump
"""

import collections
import concurrent.futures
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import unicodedata

AI_CMDS = {"agy", "agy-safe", "claude", "codex", "gemini", "opencode", "aider"}
STATE_FILE = os.path.join(os.path.expanduser("~"), ".local", "state", "tmux-ai", "state.json")
CHIEF_UNREAD_FILE = os.path.join(os.path.expanduser("~"), ".local", "state", "tmux-ai", "chief-unread.json")
LOG_DIR = os.path.join(os.path.expanduser("~"), ".local", "state", "tmux-ai")
ERROR_LOG = os.path.join(LOG_DIR, "errors.log")
USAGE_LOG = os.path.join(LOG_DIR, "usage.log")
INBOX_LOG = os.path.join(LOG_DIR, "inbox.jsonl")
INBOX_CURSOR = os.path.join(LOG_DIR, "inbox.cursor")
DISCORD_SHARE_DIR = os.path.join(os.path.expanduser("~"), ".local", "share", "chief-discord")
DISCORD_INBOX_LOG = os.path.join(DISCORD_SHARE_DIR, "inbox.jsonl")
DISCORD_INBOX_CURSOR = os.path.join(DISCORD_SHARE_DIR, "inbox.cursor")
DISCORD_HISTORY_LOG = os.path.join(DISCORD_SHARE_DIR, "history.jsonl")
CHIEF_EVENTS_LOG = os.path.join(LOG_DIR, "chief-events.jsonl")
CHIEF_EVENTS_CURSOR = os.path.join(LOG_DIR, "chief-events.cursor")
PROJECT_MAIL_DIR = os.path.join(os.path.expanduser("~"), ".local", "share", "chief", "mail")
PROJECT_MAIL_CURSOR = os.path.join(LOG_DIR, "project-mail.cursor")
PATROL_STATE_FILE = os.path.join(LOG_DIR, "patrol-state.json")
PROACTIVE_STATE_FILE = os.path.join(LOG_DIR, "proactive-state.json")
TAIPEI_TZ = timezone(timedelta(hours=8))
PROACTIVE_PULSE_HINT = (
    "Autonomous Dot-style check-in pulse: review recent #chief history, docs/STATE.md, "
    "content/published.md, and current Taipei time; if genuinely helpful or following up "
    "on an open commitment/KPI/pre-stream check, send 1 natural human message in #chief Discord; "
    "otherwise stay silent."
)
PATROL_REPOS = [
    ("hermes", os.path.join(os.path.expanduser("~"), "hermes")),
    ("pure", os.path.join(os.path.expanduser("~"), "pure")),
    ("Taiwan-proxy", os.path.join(os.path.expanduser("~"), "Taiwan-proxy", "Taiwan-proxy")),
]
REPORT_STATUSES = ("done", "blocked", "need_input", "progress")
REPORT_DONE_DEDUP_SECONDS = 20.0
MAX_LOG_BYTES = 1024 * 1024  # 1 MiB auto-rotation for usage/inbox logs
MAX_ERROR_LOG_BYTES = 262144  # 256 KiB bounded rotation for errors.log


def _reset_patrol_error_state():
    if os.path.isfile(PATROL_STATE_FILE):
        try:
            _atomic_write_json_private(PATROL_STATE_FILE, {"sig": "", "ts": 0}, mode=0o600)
        except OSError:
            pass
    if os.path.isfile(CHIEF_EVENTS_CURSOR):
        try:
            _set_cursor_meta(CHIEF_EVENTS_CURSOR, "last_patrol_fp", "")
        except Exception:
            pass


def rotate_errors_log(path=None, max_bytes=MAX_ERROR_LOG_BYTES, force=False):
    """Rotate errors.log -> errors.log.1 with 0600 perms when size >= max_bytes (or force=True with non-empty file)."""
    target = path or ERROR_LOG
    rot = target + ".1"
    parent = os.path.dirname(os.path.abspath(target))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    bytes_before = 0
    rotated = False
    if os.path.exists(target):
        try:
            bytes_before = os.path.getsize(target)
        except OSError:
            bytes_before = 0
        should_rotate = (force and bytes_before > 0) or (not force and max_bytes > 0 and bytes_before >= max_bytes)
        if should_rotate:
            os.replace(target, rot)
            try:
                os.chmod(rot, 0o600)
            except OSError:
                pass
            rotated = True
    if rotated or not os.path.exists(target):
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC if force else (os.O_WRONLY | os.O_CREAT | os.O_APPEND), 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    elif force and bytes_before == 0:
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    return {
        "ok": True,
        "rotated": rotated,
        "path": target,
        "archive": rot if os.path.exists(rot) else "",
        "bytes_before": bytes_before,
        "max_bytes": int(max_bytes),
    }


def log_error(source, message, detail=""):
    """Append a structured error entry to ~/.local/state/tmux-ai/errors.log."""
    try:
        os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
        rotate_errors_log(ERROR_LOG, max_bytes=MAX_ERROR_LOG_BYTES)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{ts}] [{source}] {message.strip()}\n"
        if detail:
            for ln in detail.rstrip().splitlines():
                entry += f"    {ln}\n"
        fd = os.open(ERROR_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, entry.encode("utf-8", errors="replace"))
        finally:
            os.close(fd)
    except Exception:
        pass


def _excepthook(exc_type, exc_value, exc_tb):
    tb = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
    log_error("tmux-ai-engine", f"Unhandled {exc_type.__name__}: {exc_value}", tb)
    sys.__excepthook__(exc_type, exc_value, exc_tb)


sys.excepthook = _excepthook

SPINNER_RE = re.compile(r"[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏⣷⣯⣟⡿⢿⣻⣽⣾]")
WORKING_RE = re.compile(
    r"(esc to cancel|ctrl\+c to interrupt|Running command\.\.\.|"
    r"Thinking\.\.\.|Working\.\.\.|Generating\.\.\.|Searching\.\.\.|"
    r"Reading\.\.\.|Editing\.\.\.|Planning\.\.\.|"
    r"\b[1-9]\d*\s+task\(s\)\s*·\s*/tasks)",
    re.IGNORECASE,
)
WAITING_RE = re.compile(
    r"(Allow once|Allow always|Do you want to proceed|Approve this|"
    r"Enter to select|↑/↓ to navigate|Select an option|Choose an option|"
    r"Press Enter to confirm|\[Y/n\]|\[y/N\]|\(y/n\))",
    re.IGNORECASE,
)
AI_CHROME_RE = re.compile(
    r"(\? for shortcuts|esc to cancel|Gemini \d|Claude Code|OpenAI Codex|Press Shift\+Tab to switch agent)",
    re.IGNORECASE,
)

SEPARATOR_CHARS = set("─━═-=_~·•╭╮╰╯┌┐└┘├┤┬┴┼│┃║ ")
ERROR_IGNORE_RE = re.compile(
    r"(no errors?|0 errors?|0 failed|0 failures?|without error|error-free|"
    r"errors\.log|clear-errors|cmd_errors|log_error|log_fail|避免誤報|"
    r"Traceback\s*/\s*(?:Permission denied|fatal:)|fatal:\s*/\s*Permission denied)",
    re.IGNORECASE,
)
ERROR_LINE_SKIP_PREFIXES = (
    ">", "❯", "$ ", "# ", "- ", "* ", "• ", "│", "╭", "╰", "┃", "║",
    "+", "def ", "class ", "if ", "elif ", "return ", "print(",
    "grep ", "rg ", "sed ", "awk ", "echo ", "cat ", "【",
)
ERROR_DETECT_RE = re.compile(
    r"(?:^Traceback \(most recent call last\):|"
    r"^fatal:\s+\S|:\s+fatal:\s+\S|"
    r"^npm ERR!|"
    r"^(?:FAIL|FAILED)\b(?:\s+\S|:\s*\S|\s*\()|"
    r"^(?:[A-Za-z_]*Error|Exception):\s+\S|"
    r"(?<![\"'=\w])Error:\s+\S|"
    r"(?<![\"'])\bPermission denied\b(?![\"'])|"
    r"(?<![\"'])\bcommand not found\b(?![\"'])|"
    r"(?<![\"'])\bSegmentation fault\b(?![\"']))"
)
STALLED_SECONDS = 180
ACTIVE_RUNNING_CMD_RE = re.compile(
    r"(Running command\.\.\.|"
    r"Running\s*\([^)]*\)|"
    r"\b[1-9]\d*\s+task\(s\)\s*·\s*/tasks|"
    r"●\s*\[\d{1,2}:\d{2}(?::\d{2})?\][^\n]*\brunning\b|"
    r"\(\s*running\s*\)|"
    r"\brunning in background\b)",
    re.IGNORECASE,
)
RATING_BAR_RE = re.compile(
    r"(How's the CLI experience so far\?|"
    r"\[1\]\s*Good\b[^\n]*\[0\]\s*Skip\b|"
    r"\[1\]\s*Good\s+\[2\]\s*Fine)",
    re.IGNORECASE,
)
DYNAMIC_TIMER_RE = re.compile(r"\b\d+(?:\.\d+)?s\b|\b\d+m\d{2}s\b|\b\d+h\d{2}m\b|\b\d{1,2}:\d{2}(?::\d{2})?\b")
ANSI_STRIP_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

FLEET_REPOS = [
    ("hermes", "~/hermes"),
    ("Taiwan-proxy", "~/Taiwan-proxy/Taiwan-proxy"),
    ("lp-boot-recovery", "~/Taiwan-proxy/lp-boot-recovery"),
    ("janenut", "~/janenut"),
    ("go_straight3", "~/go_straight3"),
    ("pure", "~/pure"),
]

FLEET_SERVICES = [
    "janenut-web",
    "janenut-tunnel",
    "gs3-engine",
    "gs3-web",
    "netlogd-index",
]

# Remote reachability probes for `fleet --remote`.
# Real hosts are machine-local (never committed): one entry per line in
# ~/.config/pure/fleet-hosts.tsv (override with FLEET_HOSTS_FILE):
#   <label>\t<tcp|ssh_alias>\t<host-or-ssh-alias>\t<port>     ('#' starts a comment)
# Prefer ssh_alias entries so IPs stay in ~/.ssh/config.
FLEET_HOSTS_FILE = os.environ.get(
    "FLEET_HOSTS_FILE", os.path.join(os.path.expanduser("~"), ".config", "pure", "fleet-hosts.tsv")
)


def load_fleet_remote_hosts(path=None):
    """Parse the machine-local fleet hosts TSV; invalid lines are skipped. Missing file -> []."""
    path = path or FLEET_HOSTS_FILE
    hosts = []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return hosts
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in raw.split("\t")]
        if len(parts) != 4:
            continue
        label, kind, target, port = parts
        if not label or not target or kind not in ("tcp", "ssh_alias") or not port.isdigit():
            continue
        port_i = int(port)
        if not 1 <= port_i <= 65535:
            continue
        hosts.append((label, kind, target, port_i))
    return hosts

PUBLIC_IPV4_RE = re.compile(
    r"\b(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


AI_ICONS = {
    "agy": "✦",
    "agy-safe": "✦",
    "gemini": "✦",
    "claude": "✻",
    "codex": "◎",
    "opencode": "◈",
    "aider": "◈",
}


def ai_icon_for(cmd):
    return AI_ICONS.get((cmd or "").strip().lower(), "✦")


def run_tmux(*args, log_fail=False, timeout=1.5):
    try:
        r = subprocess.run(
            ["tmux", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if log_fail and r.returncode != 0:
            err = (r.stderr or "").strip()
            if err and "no server running" not in err.lower():
                log_error("tmux-cmd", f"tmux {' '.join(args)} (rc={r.returncode})", err)
        return r.returncode, r.stdout
    except Exception as e:
        log_error("tmux-cmd", f"tmux {' '.join(args)} exception: {e}")
        return 1, ""


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"panes": {}, "windows": {}}


def save_state(state):
    tmp = ""
    try:
        os.makedirs(os.path.dirname(STATE_FILE), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(STATE_FILE), 0o700)
        fd, tmp = tempfile.mkstemp(prefix=".state-", dir=os.path.dirname(STATE_FILE))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False)
        os.replace(tmp, STATE_FILE)
        os.chmod(STATE_FILE, 0o600)
    except Exception:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def fmt_elapsed(seconds):
    s = max(0, int(seconds))
    if s < 60:
        return f"{s}s"
    m, s = divmod(s, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def get_active_pane_ids():
    rc, out = run_tmux("list-clients", "-F", "#{pane_id}")
    if rc != 0:
        return set()
    return {ln.strip() for ln in out.splitlines() if ln.strip()}


def get_current_client_pane():
    rc, out = run_tmux("display-message", "-p", "#{pane_id}")
    return out.strip() if rc == 0 else ""


def resolve_target_label(target):
    if not target:
        return ""
    rc, out = run_tmux("display-message", "-p", "-t", target, "#{session_name}\t#{window_index}\t#{window_name}")
    if rc == 0 and out.strip():
        parts = out.strip().splitlines()[0].split("\t")
        if len(parts) >= 3 and parts[0]:
            return f"{parts[0]}:{parts[2] or parts[1]}"
    return target


def display_width(text):
    w = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return w


def get_client_width(default=120):
    rc, out = run_tmux("list-clients", "-F", "#{client_width}")
    if rc == 0 and out.strip():
        widths = [int(ln.strip()) for ln in out.splitlines() if ln.strip().isdigit()]
        if widths:
            return max(widths)
    return default


def truncate_display_width(text, max_w):
    if max_w <= 0:
        return ""
    if display_width(text) <= max_w:
        return text
    out = []
    cur = 0
    limit = max(1, max_w - 1)
    for ch in text:
        cw = 0 if unicodedata.combining(ch) else (2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1)
        if cur + cw > limit:
            break
        out.append(ch)
        cur += cw
    return "".join(out).rstrip() + "…"


def center_message(msg, width):
    disp_w = display_width(msg)
    pad = max(0, (int(width) - disp_w) // 2)
    return (" " * pad) + msg


_ISLAND_CLEAR_SCRIPT = (
    "import subprocess, sys, time\n"
    "time.sleep(float(sys.argv[1]))\n"
    "seq = sys.argv[2]\n"
    "r = subprocess.run(['tmux', 'show-options', '-gqv', '@island_seq'], capture_output=True, text=True, timeout=2)\n"
    "if r.returncode == 0 and r.stdout.strip() == seq:\n"
    "    subprocess.run([\n"
    "        'tmux',\n"
    "        'set-option', '-gu', '@island_msg', ';',\n"
    "        'set-option', '-gu', '@island_seq', ';',\n"
    "        'set-option', '-gu', '@island_exp', ';',\n"
    "        'set-option', '-gu', '@island_tone', ';',\n"
    "        'set-option', '-gu', '@island_prio',\n"
    "    ], capture_output=True, timeout=2)\n"
    "    subprocess.run(['tmux', 'refresh-client', '-S'], capture_output=True, timeout=2)\n"
)

TOAST_TONE_DEFAULTS = {
    "info": ("info", 1),
    "done": ("done", 2),
    "chief": ("done", 2),
    "warn": ("warn", 3),
    "waiting": ("warn", 3),
    "blocked": ("warn", 3),
    "need_input": ("warn", 3),
    "error": ("warn", 3),
}


def normalize_toast_tone_prio(tone="info", prio=None):
    key = (tone or "info").strip().lower()
    norm_tone, default_prio = TOAST_TONE_DEFAULTS.get(key, ("info", 1))
    if prio is None or str(prio).strip() == "":
        norm_prio = default_prio
    else:
        try:
            norm_prio = max(1, min(9, int(prio)))
        except (TypeError, ValueError):
            norm_prio = default_prio
    return norm_tone, norm_prio


def show_toast(message, duration_ms=4200, tone="info", prio=None):
    """Display a non-blocking, race-free, priority-aware Dynamic Island overlay pill."""
    msg = re.sub(r"[\r\n]+", " ", (message or "").strip()).replace("✓", "✦")
    msg = re.sub(r"^✦\s*", "", msg).strip()
    if not msg:
        return False
    dur = max(500, min(int(duration_ms), 15000))
    tone_norm, prio_val = normalize_toast_tone_prio(tone, prio)
    width = get_client_width()
    max_w = min(82, max(20, width - 18)) if width >= 42 else max(16, width - 10)
    msg = truncate_display_width(msg, max_w)
    # Escape tmux style tags (#[ -> ##[) while status-format[0] uses literal #{@island_msg} (never #{E:...})
    safe_msg = msg.replace("#[", "##[")

    now_ns = time.time_ns()
    now_s = int(time.time())
    # Single round-trip check for priority no-clobber and 400ms identical-toast dedupe
    rc_cur, cur_out = run_tmux(
        "display-message", "-p",
        "#{@island_seq}\t#{@island_msg}\t#{@island_exp}\t#{@island_prio}\t#{@island_tone}",
    )
    if rc_cur == 0 and cur_out:
        c_parts = cur_out.rstrip("\n").split("\t")
        prev_seq_s = c_parts[0].strip() if len(c_parts) > 0 else ""
        prev_msg_s = c_parts[1] if len(c_parts) > 1 else ""
        prev_exp_s = c_parts[2].strip() if len(c_parts) > 2 else ""
        prev_prio_s = c_parts[3].strip() if len(c_parts) > 3 else ""
        prev_tone_s = c_parts[4].strip() if len(c_parts) > 4 else ""

        prev_active = bool(prev_msg_s) and prev_exp_s.isdigit() and (now_s <= int(prev_exp_s))
        prev_prio = int(prev_prio_s) if prev_prio_s.isdigit() else 1

        # Priority no-clobber: never let lower-priority toast overwrite an active higher-priority toast
        if prev_active and prio_val < prev_prio:
            return True

        # Dedupe identical rapid toasts within 400ms (e.g. client-session-changed + after-select-window)
        if (
            prev_msg_s == safe_msg
            and prev_tone_s == tone_norm
            and prev_seq_s.isdigit()
            and (now_ns - int(prev_seq_s)) < 400_000_000
        ):
            return True

    seq = str(now_ns)
    exp = str(int(time.time() + dur / 1000.0) + 1)

    rc, _ = run_tmux(
        "set-option", "-g", "@island_seq", seq, ";",
        "set-option", "-g", "@island_exp", exp, ";",
        "set-option", "-g", "@island_tone", tone_norm, ";",
        "set-option", "-g", "@island_prio", str(prio_val), ";",
        "set-option", "-g", "@island_msg", safe_msg,
    )
    if rc != 0:
        return False
    run_tmux("refresh-client", "-S")

    try:
        subprocess.Popen(
            [sys.executable, "-c", _ISLAND_CLEAR_SCRIPT, f"{dur / 1000.0:.3f}", seq],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except Exception:
        pass
    return True


def _parse_toast_cli_args(args, default_dur=4200, default_tone="info", default_prio=None):
    tone = default_tone
    prio = default_prio
    pos = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--tone" and i + 1 < len(args):
            tone = args[i + 1]
            i += 2
        elif tok.startswith("--tone="):
            tone = tok.split("=", 1)[1]
            i += 1
        elif tok == "--prio" and i + 1 < len(args):
            prio = args[i + 1]
            i += 2
        elif tok.startswith("--prio="):
            prio = tok.split("=", 1)[1]
            i += 1
        else:
            pos.append(tok)
            i += 1

    dur = default_dur
    if len(pos) >= 2 and pos[-1].isdigit():
        dur = int(pos[-1])
        msg = " ".join(pos[:-1])
    else:
        msg = " ".join(pos)
    return msg, dur, tone, prio


def cmd_toast(message, duration_ms=4200, tone="info", prio=None):
    if not (message or "").strip():
        print("Error: message required", file=sys.stderr)
        sys.exit(1)
    if not show_toast(message, duration_ms, tone=tone, prio=prio):
        print("Error: failed to display toast", file=sys.stderr)
        sys.exit(1)


def is_viewing_chief():
    rc, out = run_tmux("list-clients", "-F", "#{client_session}\t#{window_index}")
    if rc != 0 or not out.strip():
        return False
    for ln in out.splitlines():
        parts = ln.split("\t")
        if len(parts) < 2:
            continue
        sess, widx = parts[0].strip(), parts[1].strip()
        if sess == "chief-popup" or (sess == "assistant" and widx == "1"):
            return True
    return False


def cmd_chief_notify(summary, duration_ms=4200, tone="done", prio=None):
    clean = re.sub(r"[\r\n]+", " ", (summary or "").strip()).replace("✓", "✦")
    if not clean:
        print("Error: summary required", file=sys.stderr)
        sys.exit(1)
    toast_text = clean if clean.startswith("✦") else f"✦ {clean}"
    show_toast(toast_text, duration_ms, tone=tone, prio=prio)

    if is_viewing_chief():
        return

    count = 1
    try:
        if os.path.isfile(CHIEF_UNREAD_FILE):
            with open(CHIEF_UNREAD_FILE, "r", encoding="utf-8") as f:
                old = json.load(f)
                if isinstance(old, dict):
                    count = int(old.get("count", 0)) + 1
    except Exception:
        count = 1

    payload = json.dumps(
        {"count": count, "summary": clean, "ts": int(time.time())},
        ensure_ascii=False,
    ).encode("utf-8")
    tmp = ""
    try:
        os.makedirs(os.path.dirname(CHIEF_UNREAD_FILE), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(CHIEF_UNREAD_FILE), 0o700)
        fd, tmp = tempfile.mkstemp(prefix=".chief-unread-", dir=os.path.dirname(CHIEF_UNREAD_FILE))
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
        os.replace(tmp, CHIEF_UNREAD_FILE)
        os.chmod(CHIEF_UNREAD_FILE, 0o600)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
    rc_k, cur_k = run_tmux("show-options", "-gqv", "@island_kind")
    if rc_k == 0 and cur_k.strip() != "waiting":
        run_tmux(
            "set-option", "-g", "@island_kind", "chief", ";",
            "set-option", "-g", "@island_live", "Chief · unread",
        )
    run_tmux("refresh-client", "-S")


def cmd_chief_read():
    try:
        if os.path.exists(CHIEF_UNREAD_FILE):
            os.unlink(CHIEF_UNREAD_FILE)
    except OSError:
        pass
    rc_k, cur_k = run_tmux("show-options", "-gqv", "@island_kind")
    if rc_k == 0 and cur_k.strip() == "chief":
        run_tmux(
            "set-option", "-gu", "@island_kind", ";",
            "set-option", "-gu", "@island_live",
        )
    run_tmux("refresh-client", "-S")


def is_ai_pane_fast(cmd, title, prev_known):
    c = (cmd or "").strip().lower()
    if c in AI_CMDS:
        return True
    t = (title or "").strip().lower()
    for name in ("agy", "antigravity", "claude", "codex"):
        if name in t:
            return True
    return prev_known


def build_descendant_ai_map(pane_pids):
    """Single ps call mapping pane_pid -> detected AI CLI among descendants (catches agy/agy-safe inside bash/python3)."""
    result = {}
    if not pane_pids:
        return result
    try:
        r = subprocess.run(["ps", "-eo", "pid=,ppid=,comm=,args="], capture_output=True, text=True, timeout=1.5)
        if r.returncode != 0:
            return result
    except Exception:
        return result

    children = {}
    detected = {}
    wrapper_comms = {"python", "python3", "node", "bash", "sh", "env"}
    for ln in r.stdout.splitlines():
        parts = ln.strip().split(None, 3)
        if len(parts) < 3:
            continue
        pid, ppid, comm = parts[0], parts[1], parts[2].strip().lower()
        args_str = parts[3].lower() if len(parts) >= 4 else ""
        children.setdefault(ppid, []).append(pid)
        if comm in AI_CMDS:
            detected[pid] = comm
        elif comm in wrapper_comms and args_str:
            for tok in args_str.split()[:4]:
                base = os.path.basename(tok.strip("'\""))
                if base in AI_CMDS:
                    detected[pid] = base
                    break

    for root_pid in pane_pids:
        if not root_pid:
            continue
        stack = [root_pid]
        seen = {root_pid}
        found = ""
        while stack:
            cur = stack.pop()
            c = detected.get(cur, "")
            if c:
                found = c
                if c != "agy-safe":
                    break
            for ch in children.get(cur, ()):
                if ch not in seen:
                    seen.add(ch)
                    stack.append(ch)
        if found:
            result[root_pid] = found
    return result


def compute_output_hash(text):
    """Hash latest 15 substantive lines after stripping spinners & dynamic elapsed timers."""
    norm = []
    for raw in (text or "").splitlines():
        ln = ANSI_STRIP_RE.sub("", raw).strip()
        if not ln or set(ln) <= SEPARATOR_CHARS:
            continue
        low = ln.lower()
        if low.startswith("? for shortcuts") or low.startswith("esc to cancel") or low.startswith("ctrl+c to interrupt"):
            continue
        if "gemini " in low and "·" in ln and len(ln) < 64:
            continue
        ln = SPINNER_RE.sub("", ln)
        ln = DYNAMIC_TIMER_RE.sub("<T>", ln)
        ln = re.sub(r"\s+", " ", ln).strip()
        if ln:
            norm.append(ln)
    payload = "\n".join(norm[-15:])
    return hashlib.sha1(payload.encode("utf-8", errors="replace")).hexdigest()[:16]


def has_active_running_cmd(text):
    """Return True if pane tail shows an active running background command/task (suppresses false STALLED)."""
    lines = [ANSI_STRIP_RE.sub("", ln).strip() for ln in (text or "").splitlines() if ANSI_STRIP_RE.sub("", ln).strip()]
    tail = "\n".join(lines[-20:])
    return bool(ACTIVE_RUNNING_CMD_RE.search(tail))


def has_rating_bar(text):
    """Return True if pane tail shows agy's post-turn rating bar ([1] Good ... [0] Skip)."""
    lines = [ANSI_STRIP_RE.sub("", ln).strip() for ln in (text or "").splitlines() if ANSI_STRIP_RE.sub("", ln).strip()]
    tail = "\n".join(lines[-8:])
    return bool(RATING_BAR_RE.search(tail))


def is_chief_pane(sess, win_idx):
    return sess == "assistant" and str(win_idx) == "1"


def classify_pane_output(text):
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    tail = "\n".join(lines[-8:])
    work_tail = "\n".join(lines[-16:])
    last_few = "\n".join(lines[-6:])

    if SPINNER_RE.search(work_tail) or WORKING_RE.search(last_few):
        return "working"
    if "press up to edit queued message" in tail.lower() and (SPINNER_RE.search(text) or WORKING_RE.search(work_tail)):
        return "working"
    if WAITING_RE.search(tail):
        return "waiting"
    return "idle"


def extract_snippet(text):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    cleaned = []
    for ln in lines:
        if set(ln) <= {"─", "━", "═", "-", "=", " "}:
            continue
        if ln in (">", "❯", "$") or ln.startswith("? for shortcuts") or ln.startswith("esc to cancel"):
            continue
        if "Gemini " in ln and "·" in ln and len(ln) < 60:
            continue
        cleaned.append(ln)
    if not cleaned:
        return ""
    s = cleaned[-1]
    return s[:64] + ("…" if len(s) > 64 else "")


def scan_all(notify=False):
    fmt = (
        "#{pane_id}\t#{window_id}\t#{session_name}\t#{window_index}\t#{window_name}\t"
        "#{pane_index}\t#{pane_current_command}\t#{pane_current_path}\t"
        "#{pane_title}\t#{session_attached}\t#{window_active}\t#{pane_active}\t#{pane_pid}"
    )
    rc, out = run_tmux("list-panes", "-a", "-F", fmt)
    if rc != 0:
        return []

    raw_rows = []
    pane_pids = []
    for ln in out.splitlines():
        parts = ln.split("\t")
        if len(parts) < 12:
            continue
        if parts[2] == "chief-popup":
            continue
        ppid = parts[12] if len(parts) > 12 else ""
        raw_rows.append(parts[:12] + [ppid])
        if ppid:
            pane_pids.append(ppid)

    desc_ai_map = build_descendant_ai_map(pane_pids)

    prev_state = load_state()
    prev_panes = prev_state.get("panes", {})
    prev_windows = prev_state.get("windows", {})
    active_panes = get_active_pane_ids()
    now = time.time()

    new_panes = {}
    win_best = {}  # window_id -> best status
    prio = {"waiting": 0, "done": 1, "working": 2, "idle": 3}
    results = []
    alerts = []

    all_window_ids = set()

    for parts in raw_rows:
        (
            pane_id,
            win_id,
            sess,
            win_idx,
            win_name,
            pane_idx,
            cmd,
            path,
            title,
            sess_att,
            win_act,
            pane_act,
            pane_pid,
        ) = parts

        all_window_ids.add(win_id)
        prev = prev_panes.get(pane_id, {})
        cmd_l = (cmd or "").strip().lower()
        desc_cli = desc_ai_map.get(pane_pid, "")
        if not (cmd_l in AI_CMDS or desc_cli or is_ai_pane_fast(cmd, title, bool(prev))):
            continue

        rc_cap, cap = run_tmux("capture-pane", "-p", "-J", "-t", pane_id, "-S", "-25")
        if rc_cap != 0:
            continue

        # If matched only via prev_known (e.g. AI exited back to bash), verify AI chrome still exists
        if cmd_l not in AI_CMDS and not desc_cli and not AI_CHROME_RE.search(cap):
            continue

        raw_status = classify_pane_output(cap)
        snippet = extract_snippet(cap)
        out_hash = compute_output_hash(cap)

        chief_self = is_chief_pane(sess, win_idx)
        prev_known = bool(prev)
        prev_status = prev.get("status", "idle")
        unread_done = bool(prev.get("unread_done", False))
        notified = bool(prev.get("notified", False))
        since = float(prev.get("since", now))
        last_err = prev.get("last_err", "")
        prev_hash = prev.get("output_hash", "")
        last_change_t = float(prev.get("last_change_t", since))
        if not prev_known or out_hash != prev_hash:
            last_change_t = now
        last_toast_prog_t = float(prev.get("last_toast_prog_t", since))
        last_toast_prog_hash = prev.get("last_toast_prog_hash", "")
        short_snip = (snippet or "").strip().replace("✓", "✦")
        win_label = f"{sess}:{win_name}" if win_name else f"{sess}:{win_idx}"
        is_bg = (pane_id not in active_panes) and (not chief_self)

        if raw_status == "working":
            unread_done = False
            final_status = "working"
            if prev_status != "working":
                since = now
                notified = False
                last_toast_prog_t = now
                last_toast_prog_hash = out_hash
                if notify and is_bg and prev_known and prev_status in ("idle", "done"):
                    alerts.append(("info", 1, f"✦ {win_label} started"))
            elif (
                notify
                and is_bg
                and (now - since) >= 120.0
                and (now - last_toast_prog_t) >= 120.0
                and out_hash
                and out_hash != last_toast_prog_hash
            ):
                last_toast_prog_t = now
                last_toast_prog_hash = out_hash
                el_txt = fmt_elapsed(now - since)
                alerts.append(("info", 1, f"✦ {win_label} running ({el_txt})"))
        elif raw_status == "waiting":
            unread_done = False
            final_status = "waiting"
            if prev_status != "waiting":
                since = now
                notified = False
            if notify and is_bg and not notified:
                alerts.append(("warn", 3, f"✦ {win_label} waiting · Alt+s / Alt+a"))
                notified = True
        else:
            if not is_bg:
                unread_done = False
                notified = False
                final_status = "idle"
                if prev_status != "idle":
                    since = now
            elif prev_status == "working":
                work_dur = now - since
                if work_dur >= 2.0:
                    unread_done = True
                    final_status = "done"
                    since = now
                    if notify and not notified:
                        dur_txt = fmt_elapsed(work_dur)
                        alerts.append(("done", 2, f"✦ {win_label} done ({dur_txt})"))
                        notified = True
                else:
                    unread_done = False
                    notified = False
                    final_status = "idle"
                    since = now
            else:
                final_status = "done" if unread_done else "idle"
                if prev_status != final_status:
                    since = now

        err_line = detect_error_line(cap)
        if err_line:
            if notify and is_bg and err_line != last_err:
                alerts.append(("warn", 3, f"✦ {win_label} error · {err_line[:50]}"))
            last_err = err_line
        else:
            last_err = ""

        elapsed = now - since
        idle_output_sec = max(0, int(now - last_change_t))
        last_progress_t = float(prev.get("last_progress_t", 0.0))
        last_progress_hash = prev.get("last_progress_hash", "")
        last_report_done_t = float(prev.get("last_report_done_t", 0.0))
        new_panes[pane_id] = {
            "status": final_status,
            "raw": raw_status,
            "unread_done": unread_done,
            "notified": notified,
            "since": since,
            "output_hash": out_hash,
            "last_change_t": last_change_t,
            "last_progress_t": last_progress_t,
            "last_progress_hash": last_progress_hash,
            "last_toast_prog_t": last_toast_prog_t,
            "last_toast_prog_hash": last_toast_prog_hash,
            "last_report_done_t": last_report_done_t,
            "last_err": last_err,
            "updated": now,
        }

        if win_id not in win_best or prio[final_status] < prio[win_best[win_id]]:
            win_best[win_id] = final_status

        resolved_cmd = cmd_l if cmd_l in AI_CMDS else (desc_cli or "agy")
        results.append(
            {
                "pane_id": pane_id,
                "window_id": win_id,
                "session": sess,
                "window_index": win_idx,
                "window_name": win_name,
                "pane_index": pane_idx,
                "target": f"{sess}:{win_idx}.{pane_idx}",
                "cmd": resolved_cmd,
                "icon": ai_icon_for(resolved_cmd),
                "path": path,
                "status": final_status,
                "active": pane_id in active_panes,
                "elapsed": int(elapsed),
                "elapsed_str": fmt_elapsed(elapsed),
                "output_hash": out_hash,
                "last_change_t": last_change_t,
                "idle_output_sec": idle_output_sec,
                "last_progress_t": last_progress_t,
                "last_progress_hash": last_progress_hash,
                "last_report_done_t": last_report_done_t,
                "snippet": snippet,
            }
        )

    # Sync @ai_status window option only when changed (keeps status bar zero-overhead)
    new_windows = {}
    for wid in all_window_ids:
        st = win_best.get(wid, "")
        new_windows[wid] = st
        if prev_windows.get(wid, "") != st:
            if st:
                run_tmux("set-window-option", "-q", "-t", wid, "@ai_status", st)
            else:
                run_tmux("set-window-option", "-qu", "-t", wid, "@ai_status")

    save_state(
        {
            "panes": new_panes,
            "windows": new_windows,
            "recent_done_reports": prev_state.get("recent_done_reports", {}),
            "updated": now,
        }
    )

    if notify and alerts and active_panes:
        alerts_sorted = sorted(alerts, key=lambda x: -x[1])
        top_tone, top_prio = alerts_sorted[0][0], alerts_sorted[0][1]
        show_toast("  │  ".join(a[2] for a in alerts_sorted[:2]), 4200, tone=top_tone, prio=top_prio)

    return results


def fmt_compact_elapsed(seconds):
    s = max(0, int(seconds or 0))
    if s < 60:
        return f"{s}s"
    m = s // 60
    if m < 60:
        return f"{m}m"
    h, rm = divmod(m, 60)
    return f"{h}h{rm:02d}m"


def format_status_line(agents, chief_prefix=""):
    """Compact right-side AI fleet count badge (active worker names live in center Dynamic Island)."""
    if not agents:
        return chief_prefix

    total = len(agents)
    waiting = 0
    working = 0
    done = 0
    for a in agents:
        sess = a.get("session", "")
        widx = a.get("window_index", "")
        if sess == "chief-popup" or is_chief_pane(sess, widx):
            continue
        st = a.get("status", "")
        if st == "waiting":
            waiting += 1
        elif st == "working":
            working += 1
        elif st == "done":
            done += 1

    if waiting:
        return (
            f"{chief_prefix}#[range=user|ai_jump]#[fg=#f38ba8,bg=#181825]"
            f"✦ #[fg=#b4befe]{total} AI #[fg=#f38ba8]· {waiting}!#[norange fg=#6c7086,bg=#181825] "
        )
    if working:
        return (
            f"{chief_prefix}#[range=user|ai_jump]#[fg=#89dceb,bg=#181825]"
            f"✦ #[fg=#b4befe]{total} AI #[fg=#89dceb]· {working}#[norange fg=#6c7086,bg=#181825] "
        )
    if done:
        return (
            f"{chief_prefix}#[range=user|ai_jump]#[fg=#cba6f7,bg=#181825]"
            f"✦ #[fg=#b4befe]{total} AI#[fg=#cba6f7]·#[norange fg=#6c7086,bg=#181825] "
        )
    return f"{chief_prefix}#[range=user|ai_hub fg=#b4befe,bg=#181825]✦ {total} AI#[norange fg=#6c7086,bg=#181825] "


def compute_island_live_state(agents, chief_unread=False):
    """Compute Dynamic Island resting live-activity state: waiting > chief > working > '' (idle %H:%M)."""
    def _collect(target_st):
        items = []
        idx_by_lbl = {}
        for a in agents:
            sess = a.get("session", "")
            widx = a.get("window_index", "")
            if sess == "chief-popup" or is_chief_pane(sess, widx):
                continue
            if a.get("status") != target_st:
                continue
            lbl = (a.get("window_name") or sess or str(widx)).strip()
            if not lbl:
                continue
            try:
                el = max(0, int(float(a.get("elapsed", 0) or 0)))
            except (TypeError, ValueError):
                el = 0
            if lbl in idx_by_lbl:
                pos = idx_by_lbl[lbl]
                if el > items[pos][1]:
                    items[pos] = (lbl, el)
            else:
                idx_by_lbl[lbl] = len(items)
                items.append((lbl, el))
        return items

    def _fmt_workers(items):
        shown = " · ".join(f"{lbl} {fmt_compact_elapsed(el)}" for lbl, el in items[:2])
        if len(items) > 2:
            shown += f" +{len(items) - 2}"
        return shown

    waiting = _collect("waiting")
    if waiting:
        return "waiting", f"{_fmt_workers(waiting)} waiting"
    if chief_unread:
        return "chief", "Chief · unread"
    working = _collect("working")
    if working:
        return "working", _fmt_workers(working)
    return "", ""


def sync_island_live_state(kind, live_text):
    """Update @island_kind / @island_live tmux global options ONLY when changed."""
    safe_live = re.sub(r"[\r\n]+", " ", (live_text or "").strip()).replace("✓", "✦").replace("#[", "##[")
    rc_cur, cur_out = run_tmux("display-message", "-p", "#{@island_kind}\t#{@island_live}")
    prev_k, prev_l = "", ""
    if rc_cur == 0 and cur_out:
        parts = cur_out.rstrip("\n").split("\t", 1)
        prev_k = parts[0]
        prev_l = parts[1] if len(parts) > 1 else ""
    if prev_k == kind and prev_l == safe_live:
        return
    if kind:
        run_tmux(
            "set-option", "-g", "@island_kind", kind, ";",
            "set-option", "-g", "@island_live", safe_live,
        )
    else:
        run_tmux(
            "set-option", "-gu", "@island_kind", ";",
            "set-option", "-gu", "@island_live",
        )


def cmd_status():
    agents = scan_all(notify=True)

    chief_prefix = ""
    chief_unread = False
    if os.path.isfile(CHIEF_UNREAD_FILE):
        if is_viewing_chief():
            try:
                os.unlink(CHIEF_UNREAD_FILE)
            except OSError:
                pass
        else:
            chief_unread = True
            chief_prefix = "#[range=user|chief_open fg=#f38ba8,bg=#181825]● #[fg=#cba6f7]Chief#[norange fg=#6c7086,bg=#181825]  "

    island_kind, island_live = compute_island_live_state(agents, chief_unread=chief_unread)
    sync_island_live_state(island_kind, island_live)

    out = format_status_line(agents, chief_prefix=chief_prefix)
    if out:
        sys.stdout.write(out)


def cmd_jump():
    agents = scan_all(notify=False)
    if not agents:
        show_toast("✦ no active AI windows", 2500)
        return

    cur_pane = get_current_client_pane()
    priority = {"waiting": 0, "done": 1, "working": 2, "idle": 3}

    need = [a for a in agents if a["status"] in ("waiting", "done") and a["pane_id"] != cur_pane]
    if need:
        need.sort(key=lambda a: (priority[a["status"]], -a["elapsed"], a["session"]))
        pick = need[0]
    else:
        others = [a for a in agents if a["status"] == "working" and a["pane_id"] != cur_pane]
        if not others:
            others = [a for a in agents if a["pane_id"] != cur_pane]
        if not others:
            show_toast("✦ all AI windows viewed", 2500)
            return
        others.sort(key=lambda a: (priority[a["status"]], a["session"], a["window_index"]))
        pick = others[0]

    cmd_mark_read(pick["pane_id"])

    run_tmux("switch-client", "-t", f"={pick['session']}")
    run_tmux("select-window", "-t", f"={pick['session']}:{pick['window_index']}")
    run_tmux("select-pane", "-t", pick["pane_id"])
    show_toast(f"✦ switched -> {pick['session']}:{pick['window_name']}", 1600)


def cmd_mark_read(pane_id):
    st = load_state()
    if pane_id in st.get("panes", {}):
        st["panes"][pane_id]["unread_done"] = False
        if st["panes"][pane_id].get("status") == "done":
            st["panes"][pane_id]["status"] = "idle"
        save_state(st)


def _extract_agy_input_box(cap):
    """Extract text currently sitting unsubmitted inside agy's > input box (between bottom two ─ rules)."""
    if not cap:
        return None
    plain = ANSI_STRIP_RE.sub("", cap)
    lines = [ln.rstrip() for ln in plain.splitlines()]
    rule_idxs = [i for i, ln in enumerate(lines) if re.match(r"^\s*─{20,}\s*$", ln)]
    if len(rule_idxs) < 2:
        return None
    top_i, bot_i = rule_idxs[-2], rule_idxs[-1]
    if bot_i - top_i < 2 or bot_i - top_i > 25:
        return None
    box_lines = lines[top_i + 1 : bot_i]
    # Confirm this is the agy prompt box (first non-empty line starts with '>')
    first_nonempty = next((ln.lstrip() for ln in box_lines if ln.strip()), "")
    if not first_nonempty.startswith(">"):
        return None
    cleaned = []
    stripped_prompt = False
    for ln in box_lines:
        s = ln.lstrip()
        if not stripped_prompt and s.startswith(">"):
            s = s[1:].lstrip()
            stripped_prompt = True
        if s:
            cleaned.append(s)
    return "\n".join(cleaned).strip()


def _has_unsubmitted_input(pre_cap, post_cap, text):
    """Return True if our sent text (or paste chip) is still sitting unsubmitted in agy's input box."""
    post_box = _extract_agy_input_box(post_cap)
    if post_box is None or not post_box:
        return False
    if "[Pasted" in post_box:
        return True
    for ln in (text or "").splitlines():
        s = ln.strip()
        if s and s[:16] in post_box:
            return True
    pre_box = _extract_agy_input_box(pre_cap) or ""
    if post_box == pre_box:
        return False
    # Any newly appeared non-empty text in an idle agy prompt box means Enter did not submit
    if classify_pane_output(post_cap) != "working" and len(post_box) > len(pre_box):
        return True
    return False


def _verify_send_delivery(pre_cap, post_cap, text):
    """Verify prompt delivery was actually submitted (not swallowed by rating bar or stuck in input box)."""
    if has_rating_bar(post_cap):
        return False
    if _has_unsubmitted_input(pre_cap, post_cap, text):
        return False
    if classify_pane_output(post_cap) == "working":
        return True
    if compute_output_hash(post_cap) != compute_output_hash(pre_cap):
        return True
    probe = ""
    for ln in (text or "").splitlines():
        s = ln.strip()
        if s:
            probe = s[:24]
            break
    if probe and probe in ANSI_STRIP_RE.sub("", post_cap):
        return True
    return False


def _deliver_text(pane_id, text):
    if "\n" in text:
        buf_name = f"__ai_send_{os.getpid()}"
        try:
            p = subprocess.run(
                ["tmux", "load-buffer", "-b", buf_name, "-"],
                input=text, text=True, capture_output=True, timeout=2.0,
            )
            rc1 = p.returncode
        except Exception:
            rc1 = 1
        if rc1 == 0:
            rc1, _ = run_tmux("paste-buffer", "-p", "-d", "-b", buf_name, "-t", pane_id, log_fail=True)
            if rc1 == 0:
                # Compact settle delay scaled by payload size so Ink/React TUI (agy) ingests bracketed paste before Enter
                settle_s = min(0.45, 0.18 + len(text) / 12000.0)
                time.sleep(settle_s)
    else:
        rc1, _ = run_tmux("send-keys", "-t", pane_id, "-l", "--", text, log_fail=True)
        if rc1 == 0:
            time.sleep(0.08)
    # Use Enter (not C-m): under tmux extended-keys/csi-u + agy Kitty keyboard protocol, C-m sends Ctrl+M instead of Return
    rc2, _ = run_tmux("send-keys", "-t", pane_id, "Enter", log_fail=True)
    return rc1 == 0 and rc2 == 0


def _poll_send_delivery(pane_id, pre_cap, text, max_wait_s=1.5, poll_s=0.12):
    """Tight 0.12s early-exit verification loop (up to ~1.5s) with automatic Enter retry if stuck in > box."""
    max_ticks = max(1, int(round(float(max_wait_s) / float(poll_s))))
    retry_ticks = {3, 8}  # ~0.36s and ~0.96s
    post_cap = ""
    for tick in range(1, max_ticks + 1):
        time.sleep(poll_s)
        rc_p, cap_p = run_tmux("capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30", timeout=2.0)
        if rc_p != 0:
            continue
        post_cap = cap_p
        if _verify_send_delivery(pre_cap, post_cap, text):
            return True, post_cap
        if has_rating_bar(post_cap):
            return False, post_cap
        if tick in retry_ticks and _has_unsubmitted_input(pre_cap, post_cap, text):
            run_tmux("send-keys", "-t", pane_id, "Enter", log_fail=True)
    return False, post_cap


def cmd_send(pane_id, text):
    if not pane_id or not text:
        return False
    label = resolve_target_label(pane_id)
    rc_m, m_out = run_tmux("display-message", "-p", "-t", pane_id, "#{pane_in_mode}")
    if rc_m == 0 and m_out.strip() == "1":
        run_tmux("send-keys", "-t", pane_id, "-X", "cancel")

    # Dismiss agy post-turn rating bar ([1] Good ... [0] Skip) before pasting so prompt is not swallowed
    rc_pre, pre_cap = run_tmux("capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30", timeout=2.0)
    pre_cap = pre_cap if rc_pre == 0 else ""
    if has_rating_bar(pre_cap):
        run_tmux("send-keys", "-t", pane_id, "0")
        time.sleep(0.12)
        rc_pre2, pre_cap2 = run_tmux("capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30", timeout=2.0)
        if rc_pre2 == 0 and has_rating_bar(pre_cap2):
            run_tmux("send-keys", "-t", pane_id, "Escape")
            time.sleep(0.12)
            rc_pre2, pre_cap2 = run_tmux("capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30", timeout=2.0)
        if rc_pre2 == 0:
            pre_cap = pre_cap2

    ok_keys = _deliver_text(pane_id, text)
    if not ok_keys:
        log_error("cmd_send", f"failed to send keys to {label} ({pane_id})")
        print(f"Error: failed to send keys to {label} ({pane_id})", file=sys.stderr)
        show_toast(f"✦ send failed -> {label}", 4200, tone="warn")
        return False

    delivered, post_cap = _poll_send_delivery(pane_id, pre_cap, text)
    if not delivered and has_rating_bar(post_cap):
        run_tmux("send-keys", "-t", pane_id, "0")
        time.sleep(0.12)
        if _deliver_text(pane_id, text):
            delivered, _ = _poll_send_delivery(pane_id, pre_cap, text)

    if delivered:
        show_toast(f"✦ sent -> {label}", 4200, tone="info")
        return True
    log_error("cmd_send", f"delivery unverified on {label} ({pane_id})")
    print(f"Warning: delivery unverified on {label} ({pane_id})", file=sys.stderr)
    show_toast(f"✦ send unverified -> {label}", 4200, tone="warn")
    return False


def cmd_approve(pane_id):
    if not pane_id:
        return
    label = resolve_target_label(pane_id)
    rc, _ = run_tmux("send-keys", "-t", pane_id, "Enter", log_fail=True)
    cmd_mark_read(pane_id)
    if rc == 0:
        show_toast(f"✦ approved -> {label}", 4200, tone="done")


def cmd_cancel(pane_id):
    if not pane_id:
        return
    label = resolve_target_label(pane_id)
    rc, _ = run_tmux("send-keys", "-t", pane_id, "Escape", log_fail=True)
    if rc == 0:
        show_toast(f"✦ cancelled -> {label}", 4200)


def cmd_errors(limit=40):
    if not os.path.exists(ERROR_LOG) or os.path.getsize(ERROR_LOG) == 0:
        print("✦ No errors recorded in", ERROR_LOG)
        return
    with open(ERROR_LOG, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    print(f"=== {ERROR_LOG} (last {min(len(lines), limit)} lines / {len(lines)} total) ===")
    sys.stdout.writelines(lines[-limit:])


def cmd_errors_rotate(args):
    """CLI handler: rotate errors.log -> errors.log.1 (0600) when >= max_bytes or --force."""
    target = os.environ.get("CHIEF_ERROR_LOG", ERROR_LOG)
    max_bytes = MAX_ERROR_LOG_BYTES
    force = False
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--force":
            force = True
            i += 1
        elif tok == "--max-bytes" and i + 1 < len(args) and args[i + 1].isdigit():
            max_bytes = int(args[i + 1])
            i += 2
        elif tok.startswith("--max-bytes=") and tok.split("=", 1)[1].isdigit():
            max_bytes = int(tok.split("=", 1)[1])
            i += 1
        elif tok == "--path" and i + 1 < len(args):
            target = args[i + 1]
            i += 2
        elif tok.startswith("--path="):
            target = tok.split("=", 1)[1]
            i += 1
        else:
            print(f"Error: unknown errors-rotate option '{tok}'", file=sys.stderr)
            sys.exit(1)
    try:
        res = rotate_errors_log(target, max_bytes=max_bytes, force=force)
        if res["rotated"] and os.path.abspath(target) == os.path.abspath(ERROR_LOG):
            _reset_patrol_error_state()
        print(json.dumps(res, ensure_ascii=False))
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)


def cmd_errors_clear(show_toast_msg=False):
    """Archive current errors.log -> errors.log.1 (0600), create fresh 0600 errors.log, and reset patrol state."""
    target = os.environ.get("CHIEF_ERROR_LOG", ERROR_LOG)
    try:
        res = rotate_errors_log(target, max_bytes=MAX_ERROR_LOG_BYTES, force=True)
        if os.path.abspath(target) == os.path.abspath(ERROR_LOG):
            _reset_patrol_error_state()
        if show_toast_msg:
            show_toast("✦ error log cleared", 2500)
        else:
            print(json.dumps(res, ensure_ascii=False))
    except Exception as e:
        log_error("tmux-ai-engine", f"Failed to clear error log: {e}")
        if not show_toast_msg:
            print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False), file=sys.stderr)
            sys.exit(1)


def cmd_clear_errors():
    cmd_errors_clear(show_toast_msg=True)


def build_dispatch_inner(cli_l, prompt_s):
    if cli_l in ("agy", "agy-safe"):
        return (
            f"if command -v agy-safe >/dev/null 2>&1; then agy-safe --managed -i {shlex.quote(prompt_s)}; elif command -v agy >/dev/null 2>&1; then agy --dangerously-skip-permissions -i {shlex.quote(prompt_s)}; fi; exec bash -l"
            if prompt_s
            else "if command -v agy-safe >/dev/null 2>&1; then agy-safe --managed; elif command -v agy >/dev/null 2>&1; then agy --dangerously-skip-permissions; fi; exec bash -l"
        )
    if cli_l == "claude":
        return (
            f"command -v claude >/dev/null 2>&1 && claude --dangerously-skip-permissions {shlex.quote(prompt_s)}; exec bash -l"
            if prompt_s
            else "command -v claude >/dev/null 2>&1 && claude --dangerously-skip-permissions; exec bash -l"
        )
    if cli_l == "codex":
        return (
            f"command -v codex >/dev/null 2>&1 && codex {shlex.quote(prompt_s)}; exec bash -l"
            if prompt_s
            else "command -v codex >/dev/null 2>&1 && codex; exec bash -l"
        )
    if cli_l == "gemini":
        return (
            f"command -v gemini >/dev/null 2>&1 && gemini -i {shlex.quote(prompt_s)}; exec bash -l"
            if prompt_s
            else "command -v gemini >/dev/null 2>&1 && gemini; exec bash -l"
        )
    return f"{prompt_s}; exec bash -l" if prompt_s else "exec bash -l"


def cmd_dispatch(session, name, directory, cli, prompt):
    """Spawn a scoped worker window inside a project session (auto-creating the session if needed)."""
    sess = re.sub(r"[^a-zA-Z0-9_-]", "-", (session or "").strip()).strip("-")[:24]
    if not sess:
        print("Error: session name must contain alphanumeric characters", file=sys.stderr)
        sys.exit(1)

    win_name = re.sub(r"[^a-zA-Z0-9_-]", "-", (name or "").strip()).strip("-")[:22]
    if not win_name:
        print("Error: window name must contain alphanumeric characters", file=sys.stderr)
        sys.exit(1)

    target_dir = os.path.abspath(os.path.expanduser(directory or "~"))
    if not os.path.isdir(target_dir):
        print(f"Error: directory does not exist: {target_dir}", file=sys.stderr)
        sys.exit(1)

    cli_l = (cli or "").strip().lower()
    allowed_clis = ("agy", "agy-safe", "claude", "codex", "gemini", "shell")
    if cli_l not in allowed_clis:
        print(f"Error: unsupported CLI '{cli}'. Allowed: {', '.join(allowed_clis)}", file=sys.stderr)
        sys.exit(1)

    prompt_s = (prompt or "").strip()
    inner = build_dispatch_inner(cli_l, prompt_s)

    cmd_str = f"bash -lc {shlex.quote(inner)}"
    fmt = "#{session_name}:#{window_index}.#{pane_index}\t#{pane_id}\t#{window_id}\t#{window_name}"
    rc_ls, ls_out = run_tmux("list-sessions", "-F", "#{session_name}")
    existing_sessions = set(ls_out.splitlines()) if rc_ls == 0 else set()
    if sess not in existing_sessions:
        rc, out = run_tmux("new-session", "-d", "-P", "-F", fmt, "-s", sess, "-n", win_name, "-c", target_dir, cmd_str, log_fail=True)
    else:
        rc, out = run_tmux("new-window", "-d", "-P", "-F", fmt, "-t", f"={sess}:", "-n", win_name, "-c", target_dir, cmd_str, log_fail=True)
    if rc != 0 or not out.strip():
        print(f"Error: failed to spawn worker window '{sess}:{win_name}'", file=sys.stderr)
        sys.exit(1)

    parts = out.strip().splitlines()[0].split("\t")
    result = {
        "ok": True,
        "session": sess,
        "target": parts[0] if len(parts) > 0 else "",
        "pane_id": parts[1] if len(parts) > 1 else "",
        "window_id": parts[2] if len(parts) > 2 else "",
        "window_name": parts[3] if len(parts) > 3 else win_name,
        "dir": target_dir,
        "cli": cli_l,
    }
    show_toast(f"✦ dispatched -> {sess}:{result['window_name']}", 4200)
    print(json.dumps(result, ensure_ascii=False))


def cmd_capture(target, lines=80):
    if not target:
        print("Error: target required", file=sys.stderr)
        sys.exit(1)
    n = max(10, min(int(lines), 1000))
    rc, out = run_tmux("capture-pane", "-p", "-t", target, "-S", f"-{n}", log_fail=True)
    if rc != 0:
        print(f"Error: cannot capture target '{target}'", file=sys.stderr)
        sys.exit(1)
    sys.stdout.write(out)


def _short_path(path):
    home = os.path.expanduser("~")
    if path == home:
        return "~"
    if path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


def _is_separator_line(line):
    s = line.strip()
    if not s:
        return True
    return set(s) <= SEPARATOR_CHARS


def clean_substantive_lines(text, max_lines):
    cleaned = []
    for raw in text.splitlines():
        ln = raw.rstrip()
        if not ln.strip() or _is_separator_line(ln):
            continue
        cleaned.append(ln)
    return cleaned[-max_lines:] if max_lines > 0 else cleaned


def compress_blank_lines(text):
    out = []
    prev_blank = True
    for raw in text.splitlines():
        ln = raw.rstrip()
        if not ln.strip():
            if not prev_blank:
                out.append("")
                prev_blank = True
        else:
            out.append(ln)
            prev_blank = False
    while out and not out[-1]:
        out.pop()
    return "\n".join(out) + ("\n" if out else "")


def list_all_panes(session_filter=None):
    fmt = (
        "#{pane_id}\t#{window_id}\t#{session_name}\t#{window_index}\t#{window_name}\t"
        "#{pane_index}\t#{pane_current_command}\t#{pane_current_path}\t#{pane_title}"
    )
    rc, out = run_tmux("list-panes", "-a", "-F", fmt, timeout=3.0)
    if rc != 0:
        return []
    panes = []
    for ln in out.splitlines():
        parts = ln.split("\t")
        if len(parts) < 9:
            continue
        pane_id, win_id, sess, win_idx, win_name, pane_idx, cmd, path, title = parts[:9]
        if sess == "chief-popup":
            continue
        if session_filter and sess != session_filter:
            continue
        panes.append(
            {
                "pane_id": pane_id,
                "window_id": win_id,
                "session": sess,
                "window_index": win_idx,
                "window_name": win_name,
                "pane_index": pane_idx,
                "target": f"{sess}:{win_idx}.{pane_idx}",
                "cmd": cmd,
                "path": path,
                "title": title,
            }
        )
    return panes


def cmd_inspect(args):
    target_filter = None
    lines_arg = None
    as_json = False

    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--json":
            as_json = True
        elif tok == "--lines":
            if i + 1 >= len(args) or not args[i + 1].isdigit():
                print("Error: --lines requires a positive integer", file=sys.stderr)
                sys.exit(1)
            lines_arg = int(args[i + 1])
            i += 1
        elif tok.startswith("--lines="):
            val = tok.split("=", 1)[1]
            if not val.isdigit():
                print("Error: --lines requires a positive integer", file=sys.stderr)
                sys.exit(1)
            lines_arg = int(val)
        elif tok.startswith("-"):
            print(f"Error: unknown option '{tok}'", file=sys.stderr)
            sys.exit(1)
        elif target_filter is None:
            target_filter = tok
        elif lines_arg is None and tok.isdigit():
            lines_arg = int(tok)
        else:
            print(f"Error: unexpected argument '{tok}'", file=sys.stderr)
            sys.exit(1)
        i += 1

    if target_filter == "chief-popup":
        print("Error: session 'chief-popup' is internal and excluded", file=sys.stderr)
        sys.exit(1)

    default_lines = 60 if target_filter else 25
    n_lines = max(1, min(lines_arg if lines_arg is not None else default_lines, 2000))

    panes = list_all_panes(session_filter=target_filter) if target_filter else list_all_panes()
    if target_filter and not panes:
        resolved = _resolve_pane_safe(target_filter)
        if resolved is not None and resolved.get("session") != "chief-popup":
            panes = [p for p in list_all_panes() if p["pane_id"] == resolved["pane_id"]]
    if target_filter and not panes:
        print(f"Error: target/session not found: {target_filter}", file=sys.stderr)
        sys.exit(1)

    session_filter = target_filter

    ai_by_pane = {a["pane_id"]: a for a in scan_all(notify=False)}
    capture_depth = max(n_lines * 3, 120)

    sessions_order = []
    sessions_map = {}

    for p in panes:
        ai = ai_by_pane.get(p["pane_id"])
        ai_status = ai["status"] if ai else "shell"
        elapsed = ai["elapsed"] if ai else 0
        elapsed_str = ai["elapsed_str"] if ai else "-"
        resolved_cmd = ai["cmd"] if ai else p["cmd"]

        rc_cap, cap = run_tmux("capture-pane", "-p", "-J", "-t", p["pane_id"], "-S", f"-{capture_depth}", timeout=3.0)
        content = clean_substantive_lines(cap, n_lines) if rc_cap == 0 else []

        pane_entry = {
            "target": p["target"],
            "pane_id": p["pane_id"],
            "session": p["session"],
            "window_index": p["window_index"],
            "window_name": p["window_name"],
            "pane_index": p["pane_index"],
            "path": p["path"],
            "cmd": resolved_cmd,
            "ai_status": ai_status,
            "elapsed": elapsed,
            "elapsed_str": elapsed_str,
            "content": content,
        }

        sess_name = p["session"]
        if sess_name not in sessions_map:
            s_obj = {"session": sess_name, "windows": [], "_win_map": {}}
            sessions_map[sess_name] = s_obj
            sessions_order.append(s_obj)
        s_obj = sessions_map[sess_name]

        wkey = (p["window_index"], p["window_name"])
        if wkey not in s_obj["_win_map"]:
            w_obj = {
                "window_index": p["window_index"],
                "window_name": p["window_name"],
                "panes": [],
            }
            s_obj["_win_map"][wkey] = w_obj
            s_obj["windows"].append(w_obj)
        s_obj["_win_map"][wkey]["panes"].append(pane_entry)

    clean_sessions = []
    for s_obj in sessions_order:
        clean_sessions.append({"session": s_obj["session"], "windows": s_obj["windows"]})

    if as_json:
        payload = {
            "session_filter": session_filter,
            "lines": n_lines,
            "sessions": clean_sessions,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    if not clean_sessions:
        print("(no active tmux sessions)")
        return

    for s_obj in clean_sessions:
        w_cnt = len(s_obj["windows"])
        p_cnt = sum(len(w["panes"]) for w in s_obj["windows"])
        print(f"=== SESSION: {s_obj['session']} ({w_cnt}w/{p_cnt}p) ===")
        for w_obj in s_obj["windows"]:
            for pe in w_obj["panes"]:
                st = f"{pe['ai_status']} {pe['elapsed_str']}" if pe["ai_status"] != "shell" else "shell"
                print(
                    f"── {pe['target']} ({pe['pane_id']}) | win={pe['window_name']} | "
                    f"cmd={pe['cmd']} | status={st} | path={_short_path(pe['path'])}"
                )
                if pe["content"]:
                    for ln in pe["content"]:
                        print(f"  {ln}")
                else:
                    print("  (empty)")
        print()


def cmd_read(target, lines_str=None):
    if not target:
        print("Error: target required", file=sys.stderr)
        sys.exit(1)
    n = 200
    if lines_str is not None:
        if not str(lines_str).isdigit():
            print(f"Error: lines must be a positive integer, got '{lines_str}'", file=sys.stderr)
            sys.exit(1)
        n = int(lines_str)
    n = max(1, min(n, 2000))

    rc_meta, meta = run_tmux(
        "display-message", "-p", "-t", target,
        "#{session_name}:#{window_index}.#{pane_index}\t#{pane_id}\t#{window_name}\t#{pane_current_command}\t#{pane_current_path}",
    )
    parts = meta.strip().splitlines()[0].split("\t") if (rc_meta == 0 and meta.strip()) else []
    r_pane = parts[1] if len(parts) > 1 else ""
    if not r_pane:
        print(f"Error: target not found: {target}", file=sys.stderr)
        sys.exit(1)

    rc, out = run_tmux("capture-pane", "-p", "-J", "-t", r_pane, "-S", f"-{n}", log_fail=True, timeout=3.0)
    if rc != 0:
        print(f"Error: cannot read target '{target}'", file=sys.stderr)
        sys.exit(1)

    r_target = parts[0] if len(parts) > 0 else target
    r_win = parts[2] if len(parts) > 2 else ""
    r_cmd = parts[3] if len(parts) > 3 else ""
    r_path = _short_path(parts[4]) if len(parts) > 4 else ""

    compressed = compress_blank_lines(out)
    print(f"# {r_target} ({r_pane}) | win={r_win} | cmd={r_cmd} | path={r_path} | depth={n}")
    sys.stdout.write(compressed)


def detect_error_line(text):
    """Return the most recent genuine error line from pane output, filtering prompts/code/benign text."""
    lines = clean_substantive_lines(text, 35)
    for ln in reversed(lines):
        s = ln.strip()
        if not s or len(s) > 300:
            continue
        if s.startswith(ERROR_LINE_SKIP_PREFIXES):
            continue
        if ERROR_IGNORE_RE.search(s):
            continue
        # Skip shell command prompt lines like "user@host:~/dir$ cmd ..."
        if re.match(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+:.*[$#]\s", s):
            continue
        # Skip numbered markdown/prompt instructions like "1. ... Error: ..."
        if re.match(r"^\d+[.)]\s", s):
            continue
        if ERROR_DETECT_RE.search(s):
            return s[:120] + ("…" if len(s) > 120 else "")
    return ""


def collect_audit():
    panes = list_all_panes()
    ai_by_pane = {a["pane_id"]: a for a in scan_all(notify=False)}

    findings = {
        "WAITING": [],
        "ERROR": [],
        "DONE": [],
        "STALLED": [],
    }
    session_windows = {}

    for p in panes:
        session_windows.setdefault(p["session"], set()).add(p["window_id"])
        if is_chief_pane(p["session"], p["window_index"]):
            continue
        ai = ai_by_pane.get(p["pane_id"])
        ai_status = ai["status"] if ai else "shell"
        elapsed = ai["elapsed"] if ai else 0
        elapsed_str = ai["elapsed_str"] if ai else "-"
        snippet = ai["snippet"] if ai else ""

        base = {
            "target": p["target"],
            "pane_id": p["pane_id"],
            "session": p["session"],
            "window_name": p["window_name"],
            "cmd": ai["cmd"] if ai else p["cmd"],
            "ai_status": ai_status,
            "elapsed": elapsed,
            "elapsed_str": elapsed_str,
        }

        rc_cap, cap = run_tmux("capture-pane", "-p", "-J", "-t", p["pane_id"], "-S", "-45", timeout=2.0)
        cap_txt = cap if (rc_cap == 0 and cap) else ""

        if ai_status == "waiting":
            findings["WAITING"].append({**base, "detail": snippet or "waiting for confirmation"})
        elif ai_status == "done":
            findings["DONE"].append({**base, "detail": snippet or "finished, awaiting review"})
        elif ai_status == "working":
            idle_out = int(ai.get("idle_output_sec", 0)) if ai else 0
            if idle_out >= STALLED_SECONDS and not has_active_running_cmd(cap_txt):
                findings["STALLED"].append(
                    {
                        **base,
                        "idle_output_sec": idle_out,
                        "detail": f"screen unchanged for {fmt_elapsed(idle_out)} (>= {STALLED_SECONDS}s): {snippet}".strip(),
                    }
                )

        if cap_txt:
            err_line = detect_error_line(cap_txt)
            if err_line:
                findings["ERROR"].append({**base, "detail": err_line})

    sess_counts = {s: len(wids) for s, wids in sorted(session_windows.items())}
    return findings, sess_counts


def cmd_audit(as_json=False):
    findings, _ = collect_audit()
    total = sum(len(v) for v in findings.values())

    if as_json:
        print(json.dumps({"ok": total == 0, "total": total, "findings": findings}, ensure_ascii=False, indent=2))
        return

    if total == 0:
        print("✦ All clear")
        return

    for cat in ("WAITING", "ERROR", "DONE", "STALLED"):
        items = findings[cat]
        if not items:
            continue
        print(f"[{cat}] ({len(items)})")
        for it in items:
            el = f", {it['elapsed_str']}" if it["ai_status"] != "shell" else ""
            print(f"  - {it['target']} ({it['pane_id']}, {it['window_name']}, {it['cmd']}{el}) — {it['detail']}")


def _probe_repo(name, raw_path):
    path = os.path.expanduser(raw_path)
    if not os.path.exists(os.path.join(path, ".git")):
        return {"name": name, "path": raw_path, "ok": False, "branch": "-", "dirty": 0, "unpushed": None}
    try:
        r_br = subprocess.run(
            ["git", "-C", path, "branch", "--show-current"],
            capture_output=True, text=True, timeout=2.0,
        )
        branch = (r_br.stdout or "").strip()
        if not branch:
            r_hd = subprocess.run(
                ["git", "-C", path, "rev-parse", "--short", "HEAD"],
                capture_output=True, text=True, timeout=2.0,
            )
            branch = (r_hd.stdout or "").strip() or "detached"

        r_st = subprocess.run(
            ["git", "-C", path, "status", "--porcelain"],
            capture_output=True, text=True, timeout=2.0,
        )
        dirty = sum(1 for ln in (r_st.stdout or "").splitlines() if ln.strip())

        unpushed = None
        r_up = subprocess.run(
            ["git", "-C", path, "rev-list", "--count", "@{u}..HEAD"],
            capture_output=True, text=True, timeout=2.0,
        )
        if r_up.returncode == 0 and (r_up.stdout or "").strip().isdigit():
            unpushed = int(r_up.stdout.strip())
        else:
            r_org = subprocess.run(
                ["git", "-C", path, "rev-list", "--count", f"origin/{branch}..HEAD"],
                capture_output=True, text=True, timeout=2.0,
            )
            if r_org.returncode == 0 and (r_org.stdout or "").strip().isdigit():
                unpushed = int(r_org.stdout.strip())

        return {"name": name, "path": raw_path, "ok": True, "branch": branch, "dirty": dirty, "unpushed": unpushed}
    except Exception:
        return {"name": name, "path": raw_path, "ok": False, "branch": "err", "dirty": 0, "unpushed": None}


def _launchd_state(svc):
    """macOS: launchctl print equivalent of `systemctl is-active` (systemd unit -> com.pure.<name> label)."""
    base = svc
    for suffix in (".service", ".timer"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    try:
        r = subprocess.run(
            ["launchctl", "print", f"gui/{os.getuid()}/com.pure.{base}"],
            capture_output=True, text=True, timeout=1.5,
        )
    except Exception:
        return "unknown"
    if r.returncode != 0:
        return "inactive"
    return "active" if re.search(r"\bstate = running\b", r.stdout or "") else "inactive"


def _probe_service(svc):
    if sys.platform == "darwin":
        return {"service": svc, "status": "active" if _launchd_state(svc) == "active" else "inactive"}
    for cmd in (["systemctl", "--user", "is-active", svc], ["systemctl", "is-active", svc]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1.5)
            st = (r.stdout or "").strip()
            if st == "active":
                return {"service": svc, "status": "active"}
        except Exception:
            pass
    return {"service": svc, "status": "inactive"}


def _probe_disk():
    st = os.statvfs("/")
    total = st.f_blocks * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    denom = used + avail
    used_pct = int(round((used * 100.0) / denom)) if denom > 0 else 0
    return {
        "mount": "/",
        "avail_gb": round(avail / (1024 ** 3), 1),
        "total_gb": round(total / (1024 ** 3), 1),
        "used_pct": used_pct,
    }


def _resolve_ssh_alias(alias, default_port=22):
    try:
        r = subprocess.run(["ssh", "-G", alias], capture_output=True, text=True, timeout=1.0)
        if r.returncode != 0:
            return None, default_port
        host = None
        port = default_port
        for ln in r.stdout.splitlines():
            if ln.startswith("hostname "):
                host = ln.split(None, 1)[1].strip()
            elif ln.startswith("port "):
                p = ln.split(None, 1)[1].strip()
                if p.isdigit():
                    port = int(p)
        if not host or host == alias:
            return None, port
        return host, port
    except Exception:
        return None, default_port


def _probe_remote_host(label, kind, target, default_port):
    t0 = time.monotonic()
    host = target
    port = default_port
    if kind == "ssh_alias":
        host, port = _resolve_ssh_alias(target, default_port)
        if not host:
            return {"host": label, "status": "OFFLINE", "ms": int((time.monotonic() - t0) * 1000)}
    try:
        with socket.create_connection((host, port), timeout=2.5):
            ms = int((time.monotonic() - t0) * 1000)
            return {"host": label, "status": "UP", "ms": ms}
    except Exception:
        ms = int((time.monotonic() - t0) * 1000)
        return {"host": label, "status": "OFFLINE", "ms": ms}


def _probe_netlog():
    nl_script = os.path.expanduser("~/hermes/scripts/nl")
    if not os.path.isfile(nl_script):
        return {"ok": False, "summary": "nl script missing"}
    try:
        r = subprocess.run([nl_script, "--text", "now"], capture_output=True, text=True, timeout=3.0)
        txt = (r.stdout or "").strip()
        if r.returncode != 0 or not txt:
            return {"ok": False, "summary": f"nl unavailable (rc={r.returncode})"}
        ver_m = re.search(r"版本\s+([\w.\-]+)", txt)
        ver = f"v{ver_m.group(1)}" if ver_m else "v?"
        age_m = re.search(r"最後上傳\s+(\S+)\s*秒前", txt)
        age = f"{age_m.group(1)}s ago" if age_m else ""

        live_state = "unknown"
        for ln in txt.splitlines():
            if "最近一分鐘" in ln:
                if "沒在直播" in ln or "offline" in ln.lower():
                    live_state = "offline"
                elif "在播" in ln or "直播中" in ln or "online" in ln.lower():
                    live_state = "live"
                else:
                    live_state = ln.split("：", 1)[-1].strip()[:40]
                break

        parts = [live_state, ver]
        if age:
            parts.append(f"last upload {age}")
        summary = PUBLIC_IPV4_RE.sub("[redacted]", " | ".join(parts))
        return {"ok": True, "summary": summary}
    except subprocess.TimeoutExpired:
        return {"ok": False, "summary": "nl timeout (>3s)"}
    except Exception:
        return {"ok": False, "summary": "nl error"}


def _collect_fleet_workers():
    workers = []
    for a in scan_all(notify=False):
        sess = a.get("session", "")
        if sess == "chief-popup" or is_chief_pane(sess, a.get("window_index", "")):
            continue
        workers.append({
            "target": a.get("target", ""),
            "label": f"{sess}:{a.get('window_name') or a.get('window_index', '')}",
            "status": a.get("status", "idle"),
            "elapsed": int(a.get("elapsed", 0)),
            "elapsed_str": a.get("elapsed_str", "-"),
            "cmd": a.get("cmd", ""),
        })
    order = {"waiting": 0, "working": 1, "done": 2, "idle": 3}
    workers.sort(key=lambda w: (order.get(w["status"], 9), w["label"]))
    return workers


def cmd_fleet(remote=False, as_json=False):
    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        f_audit = pool.submit(collect_audit)
        f_workers = pool.submit(_collect_fleet_workers)
        f_repos = [pool.submit(_probe_repo, n, p) for n, p in FLEET_REPOS]
        f_svcs = [pool.submit(_probe_service, s) for s in FLEET_SERVICES]
        f_disk = pool.submit(_probe_disk)
        f_hosts = (
            [pool.submit(_probe_remote_host, lbl, kind, tgt, port) for lbl, kind, tgt, port in load_fleet_remote_hosts()]
            if remote
            else []
        )
        f_nl = pool.submit(_probe_netlog) if remote else None

        findings, sess_counts = f_audit.result()
        workers = f_workers.result()
        repos = [f.result() for f in f_repos]
        services = [f.result() for f in f_svcs]
        disk = f_disk.result()
        remote_hosts = [f.result() for f in f_hosts] if remote else None
        netlog = f_nl.result() if f_nl is not None else None

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    audit_counts = {k: len(v) for k, v in findings.items()}

    payload = {
        "remote": remote,
        "elapsed_ms": elapsed_ms,
        "tmux": {
            "audit": audit_counts,
            "sessions": sess_counts,
            "workers": workers,
            "findings": findings,
        },
        "repos": repos,
        "services": services,
        "disk": disk,
    }
    if remote:
        payload["remote_hosts"] = remote_hosts
        payload["netlog"] = netlog

    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    mode_lbl = "FULL (+remote)" if remote else "LOCAL"
    print(f"=== FLEET ASSESSMENT [{mode_lbl}] ({elapsed_ms}ms) ===")

    # a) tmux audit + sessions + workers
    sess_str = ", ".join(f"{s}:{w}w" for s, w in sess_counts.items()) or "none"
    a_sum = (
        "✦ All clear"
        if sum(audit_counts.values()) == 0
        else " ".join(f"{k}={v}" for k, v in audit_counts.items() if v > 0)
    )
    print(f"[TMUX] {a_sum} | sessions: {sess_str}")
    if workers:
        w_str = " | ".join(f"{w['label']} ({w['status']} {w['elapsed_str']})" for w in workers)
        print(f"[WORKERS] {w_str}")
    for cat in ("WAITING", "ERROR", "DONE", "STALLED"):
        for it in findings[cat]:
            print(f"  ! [{cat}] {it['target']} ({it['window_name']}) — {it['detail']}")

    # b) 6 local repos
    print("[REPOS]")
    for rp in repos:
        up = "-" if rp["unpushed"] is None else str(rp["unpushed"])
        st = f"dirty={rp['dirty']} unpushed={up}" if rp["ok"] else "unavailable"
        print(f"  - {rp['name']:18s} {rp['branch']:18s} {st}")

    # c) 5 local services + root disk
    svc_str = " | ".join(f"{s['service']}:{'UP' if s['status'] == 'active' else s['status'].upper()}" for s in services)
    print(f"[SERVICES] {svc_str}")
    print(f"[DISK] / {disk['avail_gb']}G free / {disk['total_gb']}G total ({disk['used_pct']}% used)")

    # d) + e) remote
    if remote:
        print("[REMOTE]")
        if not remote_hosts:
            print(f"  (no hosts configured: {FLEET_HOSTS_FILE})")
        for h in remote_hosts:
            print(f"  - {h['host']:28s} {h['status']:7s} ({h['ms']}ms)")
        print(f"[NETLOG] {netlog['summary']}")


def is_ignored_usage_detail(detail):
    det = (detail or "").strip()
    if not det:
        return False
    return det == "chief-popup" or det.startswith("chief-popup:") or det.startswith("__")


def cmd_track(event, detail=""):
    """Ultra-fast, silent append-only TSV usage event logger (never blocks or fails tmux)."""
    try:
        ev = re.sub(r"[\t\r\n]+", " ", (event or "").strip())[:40]
        if not ev:
            return
        det = re.sub(r"[\t\r\n]+", " ", (detail or "").strip())[:120]
        if ev in ("session", "window", "attach") and is_ignored_usage_detail(det):
            return

        os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
        try:
            os.chmod(LOG_DIR, 0o700)
        except OSError:
            pass

        if os.path.exists(USAGE_LOG) and os.path.getsize(USAGE_LOG) >= MAX_LOG_BYTES:
            try:
                os.replace(USAGE_LOG, USAGE_LOG + ".1")
            except OSError:
                pass

        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        line = f"{ts}\t{ev}\t{det}\n".encode("utf-8")
        fd = os.open(USAGE_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
        finally:
            os.close(fd)
    except Exception:
        pass


def cmd_usage(days=7, as_json=False):
    """Analyze append-only tmux usage.log over the last N days and highlight high-friction pairs."""
    days = max(1, min(int(days), 365))
    now = datetime.now().astimezone()
    cutoff = now - timedelta(days=days)

    events = []
    for path in (USAGE_LOG + ".1", USAGE_LOG):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    parts = raw.rstrip("\r\n").split("\t")
                    if len(parts) < 2:
                        continue
                    ts_s, ev = parts[0], parts[1].strip()
                    det = parts[2].strip() if len(parts) > 2 else ""
                    if not ev:
                        continue
                    if ev in ("session", "window", "attach") and is_ignored_usage_detail(det):
                        continue
                    try:
                        ts = datetime.fromisoformat(ts_s)
                        if ts.tzinfo is None:
                            ts = ts.replace(tzinfo=now.tzinfo)
                    except ValueError:
                        continue
                    if ts >= cutoff:
                        events.append((ts, ev, det))
        except OSError:
            continue

    if not events:
        if as_json:
            print(
                json.dumps(
                    {
                        "days": days,
                        "total_events": 0,
                        "top_sessions": [],
                        "top_windows": [],
                        "entries": {},
                        "friction_pairs": [],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"No usage events in the last {days}d ({USAGE_LOG}).")
        return

    events.sort(key=lambda x: x[0])

    sess_counts = collections.Counter()
    win_counts = collections.Counter()
    entry_counts = collections.Counter()
    rapid_win_pairs = collections.Counter()
    rapid_sess_pairs = collections.Counter()

    prev_win = None
    prev_sess = None

    for ts, ev, det in events:
        entry_counts[ev] += 1
        if ev == "window" and det:
            win_counts[det] += 1
            if ":" in det:
                sess_counts[det.split(":", 1)[0]] += 1
            if prev_win is not None:
                p_ts, p_det = prev_win
                if det != p_det and 0 <= (ts - p_ts).total_seconds() <= 30:
                    rapid_win_pairs[tuple(sorted((p_det, det)))] += 1
            prev_win = (ts, det)
        elif ev == "session" and det:
            sess_counts[det] += 1
            if prev_sess is not None:
                p_ts, p_det = prev_sess
                if det != p_det and 0 <= (ts - p_ts).total_seconds() <= 30:
                    rapid_sess_pairs[tuple(sorted((p_det, det)))] += 1
            prev_sess = (ts, det)
        elif ev == "attach" and det:
            sess_counts[det] += 1

    top_sessions = sess_counts.most_common(5)
    top_windows = win_counts.most_common(8)

    friction = []
    for pair, cnt in rapid_win_pairs.items():
        if cnt >= 2:
            friction.append({"kind": "window", "a": pair[0], "b": pair[1], "count": cnt})
    for pair, cnt in rapid_sess_pairs.items():
        if cnt >= 2:
            friction.append({"kind": "session", "a": pair[0], "b": pair[1], "count": cnt})
    friction.sort(key=lambda x: (-x["count"], x["kind"], x["a"]))
    friction = friction[:5]

    if as_json:
        print(
            json.dumps(
                {
                    "days": days,
                    "total_events": len(events),
                    "top_sessions": [{"session": s, "count": c} for s, c in top_sessions],
                    "top_windows": [{"window": w, "count": c} for w, c in top_windows],
                    "entries": dict(entry_counts),
                    "friction_pairs": friction,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return

    print(f"=== TMUX USAGE ANALYSIS (last {days}d · {len(events)} events) ===")

    print("[TOP SESSIONS]")
    if top_sessions:
        for s, c in top_sessions:
            print(f"  - {s:20s} {c}")
    else:
        print("  (none)")

    print("[TOP WINDOWS]")
    if top_windows:
        for w, c in top_windows:
            print(f"  - {w:30s} {c}")
    else:
        print("  (none)")

    entry_labels = [
        ("hub_open", "Alt+s Hub"),
        ("chief_popup", "Alt+a Chief popup"),
        ("palette_open", "Command Palette"),
        ("session", "Session switch"),
        ("window", "Window switch"),
        ("attach", "Attach / Login"),
    ]
    print("[ENTRY POINTS]")
    seen = set()
    for key, lbl in entry_labels:
        seen.add(key)
        if entry_counts.get(key, 0) > 0:
            print(f"  - {lbl:20s} {entry_counts[key]}")
    for key, cnt in entry_counts.most_common():
        if key not in seen:
            print(f"  - {key:20s} {cnt}")

    print("[HIGH-FRICTION PAIRS (<=30s flip-flop)]")
    if friction:
        for item in friction:
            print(f"  ! [{item['kind']}] {item['a']} ↔ {item['b']} ({item['count']}x)")
    else:
        print("  ✦ None detected")


def _resolve_pane_safe(target):
    """Resolve tmux target (sess:win.pane, sess:win, sess:wname, %pane_id) without triggering tmux command-error."""
    tgt = (target or "").strip()
    if not tgt:
        return None
    if tgt.startswith("="):
        tgt = tgt[1:]
    fmt = (
        "#{pane_id}\t#{window_id}\t#{session_name}\t#{window_index}\t#{window_name}\t"
        "#{pane_index}\t#{pane_current_command}\t#{pane_current_path}\t#{window_active}\t#{pane_active}"
    )
    rc, out = run_tmux("list-panes", "-a", "-F", fmt, timeout=2.5)
    if rc != 0 or not out.strip():
        return None

    panes = []
    for ln in out.splitlines():
        parts = ln.split("\t")
        if len(parts) < 10:
            continue
        pid, wid, sess, widx, wname, pidx, cmd, path, wact, pact = parts[:10]
        if sess == "chief-popup":
            continue
        panes.append(
            {
                "pane_id": pid,
                "window_id": wid,
                "session": sess,
                "window_index": widx,
                "window_name": wname,
                "pane_index": pidx,
                "target": f"{sess}:{widx}.{pidx}",
                "cmd": cmd,
                "path": path,
                "window_active": wact == "1",
                "pane_active": pact == "1",
            }
        )

    # 1. Exact pane_id (%45)
    for p in panes:
        if p["pane_id"] == tgt:
            return p
    # 2. Exact sess:win_idx.pane_idx or sess:win_name.pane_idx
    for p in panes:
        if p["target"] == tgt or f"{p['session']}:{p['window_name']}.{p['pane_index']}" == tgt:
            return p
    # 3. sess:win_idx or sess:win_name (prefer active pane)
    win_matches = [
        p for p in panes
        if f"{p['session']}:{p['window_index']}" == tgt or f"{p['session']}:{p['window_name']}" == tgt
    ]
    if win_matches:
        win_matches.sort(key=lambda p: (not p["pane_active"], int(p["pane_index"]) if p["pane_index"].isdigit() else 999))
        return win_matches[0]
    # 4. Exact session name (prefer active window & active pane)
    sess_matches = [p for p in panes if p["session"] == tgt]
    if sess_matches:
        sess_matches.sort(key=lambda p: (not p["window_active"], not p["pane_active"]))
        return sess_matches[0]
    return None


def _record_report_done_ts(pane_id, ts_val):
    """Persist REPORT(done) timestamp in STATE_FILE so screen DONE is deduplicated across chief-watch re-arms."""
    if not pane_id:
        return
    try:
        st = load_state()
        panes = st.setdefault("panes", {})
        if isinstance(panes.get(pane_id), dict):
            panes[pane_id]["last_report_done_t"] = float(ts_val)
        recent = st.setdefault("recent_done_reports", {})
        if isinstance(recent, dict):
            cutoff = float(ts_val) - 300.0
            for k in list(recent.keys()):
                if float(recent.get(k, 0.0)) < cutoff:
                    del recent[k]
            recent[pane_id] = float(ts_val)
        save_state(st)
    except Exception:
        pass


def _is_ignored_report_record(rec):
    if not isinstance(rec, dict):
        return True
    sess = (rec.get("session") or "").strip()
    tgt = (rec.get("target") or "").strip()
    if sess == "chief-popup":
        return True
    if sess == "assistant" and (tgt == "assistant:1" or tgt.startswith("assistant:1.")):
        return True
    return False


def _get_inbox_cursor(inbox_path=None):
    path = inbox_path or INBOX_LOG
    try:
        st = os.stat(path)
        return (st.st_ino, st.st_size)
    except OSError:
        return (None, 0)


def _read_new_inbox_reports(cursor, inbox_path=None):
    """Read any newly appended JSONL reports since cursor=(ino, offset); handles rotation gracefully."""
    path = inbox_path or INBOX_LOG
    prev_ino, prev_off = cursor if cursor else (None, 0)
    try:
        st = os.stat(path)
    except OSError:
        return [], (None, 0)

    cur_ino, cur_size = st.st_ino, st.st_size
    if prev_ino is None or prev_ino != cur_ino or cur_size < prev_off:
        read_off = 0
    elif cur_size == prev_off:
        return [], (cur_ino, cur_size)
    else:
        read_off = prev_off

    reports = []
    new_off = read_off
    try:
        with open(path, "rb") as f:
            f.seek(read_off)
            chunk = f.read()
        if not chunk:
            return [], (cur_ino, cur_size)
        # Only consume complete newline-terminated lines so partial writes are never lost
        last_nl = chunk.rfind(b"\n")
        if last_nl < 0:
            return [], (cur_ino, read_off)
        complete = chunk[: last_nl + 1]
        new_off = read_off + len(complete)
        for raw in complete.decode("utf-8", errors="replace").splitlines():
            s = raw.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not _is_ignored_report_record(rec):
                reports.append(rec)
    except OSError:
        return [], (cur_ino, read_off)
    return reports, (cur_ino, new_off)


def get_latest_inbox_report(pane_id, target=None, inbox_path=None):
    """Return the most recent inbox report matching pane_id (or target), or None."""
    base_path = inbox_path or INBOX_LOG
    for path in (base_path, base_path + ".1"):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for raw in reversed(lines):
            s = raw.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            if pane_id and rec.get("pane_id") == pane_id:
                return rec
            if target and rec.get("target") == target:
                return rec
    return None


def clean_verify_lines(text, max_lines=12):
    """Clean pane capture (-J) for verify/REPORT output: strip ANSI, separators, and AI UI chrome."""
    cleaned = []
    for raw in (text or "").splitlines():
        ln = ANSI_STRIP_RE.sub("", raw).rstrip()
        s = ln.strip()
        if not s or _is_separator_line(s):
            continue
        low = s.lower()
        if (
            s in (">", "❯", "$", "›")
            or low.startswith("? for shortcuts")
            or low.startswith("esc to cancel")
            or low.startswith("ctrl+c to interrupt")
            or low.startswith("press up to edit")
            or low.startswith("how's the cli experience")
            or low.startswith("[1] good")
            or s.startswith("└ Tip:")
            or "▄▀▀" in s
            or "▀▀▀" in s
            or ("gemini " in low and "·" in s and len(s) < 72)
        ):
            continue
        cleaned.append(ln.lstrip())
    return cleaned[-max_lines:] if max_lines > 0 else cleaned


def cmd_report(args):
    """Worker active turn-in mailbox: report <done|blocked|need_input|progress> [--target T] [--stdin | summary...]."""
    target_opt = None
    use_stdin = False
    pos = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--stdin":
            use_stdin = True
            i += 1
        elif tok == "--target" and i + 1 < len(args):
            target_opt = args[i + 1]
            i += 2
        elif tok.startswith("--target="):
            target_opt = tok.split("=", 1)[1]
            i += 1
        elif tok.startswith("-"):
            print(f"Error: unknown option '{tok}'", file=sys.stderr)
            sys.exit(1)
        else:
            pos.append(tok)
            i += 1

    if not pos:
        print(f"Error: status required. Allowed: {', '.join(REPORT_STATUSES)}", file=sys.stderr)
        sys.exit(1)

    status = pos[0].strip().lower()
    if status not in REPORT_STATUSES:
        print(
            f"Error: invalid report status '{pos[0]}'. Allowed: {', '.join(REPORT_STATUSES)}",
            file=sys.stderr,
        )
        sys.exit(1)

    if use_stdin:
        summary_raw = sys.stdin.read()
    else:
        summary_raw = " ".join(pos[1:])
    summary_clean = summary_raw.strip()
    if not summary_clean:
        print("Error: summary message required (pass text or --stdin)", file=sys.stderr)
        sys.exit(1)

    lookup_tgt = target_opt if target_opt is not None else os.environ.get("TMUX_PANE", "").strip()
    pane_info = _resolve_pane_safe(lookup_tgt) if lookup_tgt else None
    if target_opt is not None and pane_info is None:
        print(f"Error: target not found: {target_opt}", file=sys.stderr)
        sys.exit(1)

    if pane_info:
        pane_id = pane_info["pane_id"]
        sess = pane_info["session"]
        win_idx = pane_info["window_index"]
        win_name = pane_info["window_name"]
        target_str = pane_info["target"]
    else:
        pane_id = lookup_tgt or ""
        sess = "unknown"
        win_idx = "0"
        win_name = "unknown"
        target_str = lookup_tgt or "unknown"

    now = time.time()
    record = {
        "ts": int(now),
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "pane_id": pane_id,
        "target": target_str,
        "session": sess,
        "window_name": win_name,
        "status": status,
        "summary": summary_clean,
    }

    os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(LOG_DIR, 0o700)
    except OSError:
        pass
    if os.path.exists(INBOX_LOG) and os.path.getsize(INBOX_LOG) >= MAX_LOG_BYTES:
        try:
            os.replace(INBOX_LOG, INBOX_LOG + ".1")
        except OSError:
            pass

    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(INBOX_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
    finally:
        os.close(fd)

    if status == "done" and pane_id:
        _record_report_done_ts(pane_id, now)

    summary_1line = re.sub(r"[\r\n]+", " ", summary_clean).replace("✓", "✦")
    win_lbl = win_name or win_idx
    rep_tone = "done" if status == "done" else ("warn" if status in ("blocked", "need_input") else "info")
    show_toast(f"✦ {sess}:{win_lbl} [{status}]: {summary_1line[:45]}", 4200, tone=rep_tone)
    print(json.dumps(record, ensure_ascii=False))


def _collect_git_verify(path):
    if not path or not os.path.isdir(path):
        return {"is_git_repo": False}
    try:
        r_top = subprocess.run(
            ["git", "-C", path, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=2.0,
        )
        if r_top.returncode != 0 or not (r_top.stdout or "").strip():
            return {"is_git_repo": False}
        repo_root = r_top.stdout.strip()

        r_br = subprocess.run(
            ["git", "-C", repo_root, "branch", "--show-current"],
            capture_output=True, text=True, timeout=2.0,
        )
        branch = (r_br.stdout or "").strip()
        if not branch:
            r_hd = subprocess.run(
                ["git", "-C", repo_root, "rev-parse", "--short", "HEAD"],
                capture_output=True, text=True, timeout=2.0,
            )
            branch = (r_hd.stdout or "").strip() or "detached"

        unpushed = None
        r_up = subprocess.run(
            ["git", "-C", repo_root, "rev-list", "--count", "@{u}..HEAD"],
            capture_output=True, text=True, timeout=2.0,
        )
        if r_up.returncode == 0 and (r_up.stdout or "").strip().isdigit():
            unpushed = int(r_up.stdout.strip())
        else:
            r_org = subprocess.run(
                ["git", "-C", repo_root, "rev-list", "--count", f"origin/{branch}..HEAD"],
                capture_output=True, text=True, timeout=2.0,
            )
            if r_org.returncode == 0 and (r_org.stdout or "").strip().isdigit():
                unpushed = int(r_org.stdout.strip())

        r_st = subprocess.run(
            ["git", "-C", repo_root, "status", "-s"],
            capture_output=True, text=True, timeout=2.5,
        )
        status_short = [ln.rstrip() for ln in (r_st.stdout or "").splitlines() if ln.strip()]

        r_df = subprocess.run(
            ["git", "-C", repo_root, "diff", "--stat"],
            capture_output=True, text=True, timeout=2.5,
        )
        diff_stat = [ln.rstrip() for ln in (r_df.stdout or "").splitlines() if ln.strip()]

        r_dfc = subprocess.run(
            ["git", "-C", repo_root, "diff", "--cached", "--stat"],
            capture_output=True, text=True, timeout=2.5,
        )
        staged_diff_stat = [ln.rstrip() for ln in (r_dfc.stdout or "").splitlines() if ln.strip()]

        r_log = subprocess.run(
            ["git", "-C", repo_root, "log", "-n", "2", "--oneline"],
            capture_output=True, text=True, timeout=2.0,
        )
        recent_commits = [ln.rstrip() for ln in (r_log.stdout or "").splitlines() if ln.strip()]

        return {
            "is_git_repo": True,
            "repo_root": repo_root,
            "branch": branch,
            "unpushed": unpushed,
            "dirty_count": len(status_short),
            "status_short": status_short,
            "diff_stat": diff_stat,
            "staged_diff_stat": staged_diff_stat,
            "recent_commits": recent_commits,
        }
    except Exception as e:
        return {"is_git_repo": False, "error": str(e)}


def cmd_verify(args):
    """One-click verification gate for a worker pane: status + git audit + latest report + last 12 lines."""
    target = None
    as_json = False
    for tok in args:
        if tok == "--json":
            as_json = True
        elif tok.startswith("-"):
            print(f"Error: unknown option '{tok}'", file=sys.stderr)
            sys.exit(1)
        elif target is None:
            target = tok
        else:
            print(f"Error: unexpected argument '{tok}'", file=sys.stderr)
            sys.exit(1)

    if not target:
        print("Error: target required (e.g. livepilot:1.1 or %45)", file=sys.stderr)
        sys.exit(1)

    pane = _resolve_pane_safe(target)
    if pane is None:
        print(f"Error: target not found: {target}", file=sys.stderr)
        sys.exit(1)

    ai_by_pane = {a["pane_id"]: a for a in scan_all(notify=False)}
    ai = ai_by_pane.get(pane["pane_id"])
    ai_status = ai["status"] if ai else "shell"
    elapsed = ai["elapsed"] if ai else 0
    elapsed_str = ai["elapsed_str"] if ai else "-"
    resolved_cmd = ai["cmd"] if ai else pane["cmd"]

    git_info = _collect_git_verify(pane["path"])
    latest_report = get_latest_inbox_report(pane["pane_id"], pane["target"])

    rc_cap, cap = run_tmux("capture-pane", "-p", "-J", "-t", pane["pane_id"], "-S", "-120", timeout=3.0)
    recent_lines = clean_verify_lines(cap, 12) if rc_cap == 0 else []

    payload = {
        "ok": True,
        "target": pane["target"],
        "pane_id": pane["pane_id"],
        "session": pane["session"],
        "window_name": pane["window_name"],
        "path": pane["path"],
        "cmd": resolved_cmd,
        "ai_status": ai_status,
        "elapsed": elapsed,
        "elapsed_str": elapsed_str,
        "git": git_info,
        "latest_report": latest_report,
        "recent_lines": recent_lines,
    }

    if git_info.get("is_git_repo"):
        d_lbl = "clean" if git_info.get("dirty_count", 0) == 0 else f"{git_info['dirty_count']} dirty"
    else:
        d_lbl = ai_status
    show_toast(f"✦ verified {pane['target']} ({d_lbl})", 4200, tone="done")

    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    st_str = f"{ai_status} ({elapsed_str})" if ai_status != "shell" else "shell"
    print(f"=== VERIFY: {pane['target']} ({pane['pane_id']}) ===")
    print(
        f"[STATUS] win={pane['window_name']} | cmd={resolved_cmd} | "
        f"status={st_str} | path={_short_path(pane['path'])}"
    )

    if git_info.get("is_git_repo"):
        up = "-" if git_info.get("unpushed") is None else str(git_info["unpushed"])
        print(
            f"[GIT] branch={git_info['branch']} | unpushed={up} | "
            f"dirty={git_info['dirty_count']} | repo={_short_path(git_info['repo_root'])}"
        )
        print("[GIT STATUS]")
        if git_info["status_short"]:
            for ln in git_info["status_short"]:
                print(f"  {ln}")
        else:
            print("  (clean)")

        print("[GIT DIFF --STAT]")
        if git_info["diff_stat"]:
            for ln in git_info["diff_stat"]:
                print(f"  {ln}")
        if git_info["staged_diff_stat"]:
            print("  -- staged --")
            for ln in git_info["staged_diff_stat"]:
                print(f"  {ln}")
        if not git_info["diff_stat"] and not git_info["staged_diff_stat"]:
            print("  (no diff)")

        print("[RECENT COMMITS]")
        if git_info["recent_commits"]:
            for ln in git_info["recent_commits"]:
                print(f"  {ln}")
        else:
            print("  (none)")
    else:
        print("[GIT] (not a git repository)")

    print("[LATEST REPORT]")
    if latest_report:
        r_time = latest_report.get("time", "")
        r_st = latest_report.get("status", "")
        r_sum = re.sub(r"[\r\n]+", " ", str(latest_report.get("summary", ""))).replace("✓", "✦")
        print(f"  [{r_time}] ({r_st}) {r_sum}")
    else:
        print("  (none)")

    print("[RECENT OUTPUT (last 12 lines)]")
    if recent_lines:
        for ln in recent_lines:
            print(f"  {ln.replace('✓', '✦')}")
    else:
        print("  (empty)")


def _detect_watch_event(baseline, current_agents, cap_by_pane, now, progress_interval=180.0, recent_done_reports=None):
    """Evaluate worker transitions against baseline; returns (event_dict_or_None, updated_baseline).
    - STALLED: status == working AND screen unchanged (now - last_change_t) >= STALLED_SECONDS (180s).
    - PROGRESS: status == working AND actively changing (idle_out < STALLED_SECONDS) AND
                working >= progress_interval AND (now - last_progress_t) >= progress_interval AND output_hash changed.
    - Deduplication: if pane sent REPORT(done) within REPORT_DONE_DEDUP_SECONDS (20s), skip duplicate screen DONE.
    - Anti-repeat: panes already WAITING or STALLED at baseline do not re-trigger on re-arm.
    """
    next_base = dict(baseline)
    done_map = recent_done_reports or {}
    for a in current_agents:
        sess = a.get("session", "")
        win_idx = a.get("window_index", "")
        if sess == "chief-popup" or is_chief_pane(sess, win_idx):
            continue
        pid = a["pane_id"]
        st = a.get("status", "idle")
        el = int(a.get("elapsed", 0))
        last_change_t = float(a.get("last_change_t", now - int(a.get("idle_output_sec", 0))))
        idle_out = max(0.0, now - last_change_t)
        cap = cap_by_pane.get(pid, "")
        running_cmd = has_active_running_cmd(cap)
        out_hash = a.get("output_hash") or (compute_output_hash(cap) if cap else "")
        err_line = detect_error_line(cap) if cap else ""
        recent = clean_verify_lines(cap, 12) if cap else []
        rep_done_t = max(
            float(a.get("last_report_done_t", 0.0)),
            float(done_map.get(pid, 0.0)),
        )

        prev = baseline.get(pid)
        if prev is None:
            work_start = (now - el) if st == "working" else now
            lp_t = float(a.get("last_progress_t", 0.0)) or work_start
            lp_h = a.get("last_progress_hash") or out_hash
            next_base[pid] = {
                "status": st,
                "work_start": work_start,
                "last_change_t": last_change_t,
                "last_progress_t": lp_t,
                "last_progress_hash": lp_h,
                "last_report_done_t": rep_done_t,
                "last_err": err_line,
                "stalled_reported": (st == "working" and idle_out >= STALLED_SECONDS and not running_cmd),
                "waiting_reported": (st == "waiting"),
            }
            if st == "waiting":
                return (
                    {
                        "event": "WAITING",
                        "target": a["target"],
                        "window_name": a["window_name"],
                        "session": sess,
                        "pane_id": pid,
                        "elapsed_str": a.get("elapsed_str", "0s"),
                        "detail": a.get("snippet") or "waiting for confirmation",
                        "recent_lines": recent,
                    },
                    next_base,
                )
            continue

        prev_st = prev.get("status", "idle")
        work_start = prev.get("work_start", now)
        if st == "working" and prev_st != "working":
            work_start = now
        prev_err = prev.get("last_err", "")
        stalled_rep = bool(prev.get("stalled_reported", False))
        waiting_rep = bool(prev.get("waiting_reported", False))
        lp_t = float(prev.get("last_progress_t", work_start))
        lp_h = prev.get("last_progress_hash", "")
        rep_done_t = max(rep_done_t, float(prev.get("last_report_done_t", 0.0)))
        if st != "working":
            lp_t = now
            lp_h = out_hash

        event_payload = None
        if st == "waiting" and not waiting_rep:
            waiting_rep = True
            event_payload = {
                "event": "WAITING",
                "target": a["target"],
                "window_name": a["window_name"],
                "session": sess,
                "pane_id": pid,
                "elapsed_str": a.get("elapsed_str", "0s"),
                "detail": a.get("snippet") or "waiting for confirmation",
                "recent_lines": recent,
            }
        elif err_line and err_line != prev_err:
            event_payload = {
                "event": "ERROR",
                "target": a["target"],
                "window_name": a["window_name"],
                "session": sess,
                "pane_id": pid,
                "elapsed_str": a.get("elapsed_str", "0s"),
                "detail": err_line,
                "recent_lines": recent,
            }
        elif prev_st == "working" and st in ("done", "idle") and (now - work_start) >= 3.0:
            if not (rep_done_t > 0.0 and (now - rep_done_t) < REPORT_DONE_DEDUP_SECONDS):
                event_payload = {
                    "event": "DONE",
                    "target": a["target"],
                    "window_name": a["window_name"],
                    "session": sess,
                    "pane_id": pid,
                    "elapsed_str": fmt_elapsed(now - work_start),
                    "detail": a.get("snippet") or "worker finished",
                    "recent_lines": recent,
                }
        elif st == "working" and idle_out >= STALLED_SECONDS and not stalled_rep and not running_cmd:
            stalled_rep = True
            event_payload = {
                "event": "STALLED",
                "target": a["target"],
                "window_name": a["window_name"],
                "session": sess,
                "pane_id": pid,
                "elapsed_str": fmt_elapsed(idle_out),
                "detail": f"screen unchanged >= {STALLED_SECONDS}s",
                "recent_lines": recent,
            }
        elif (
            progress_interval > 0
            and st == "working"
            and (idle_out < STALLED_SECONDS or running_cmd)
            and (now - work_start) >= progress_interval
            and (now - lp_t) >= progress_interval
            and out_hash
            and out_hash != lp_h
        ):
            lp_t = now
            lp_h = out_hash
            event_payload = {
                "event": "PROGRESS",
                "target": a["target"],
                "window_name": a["window_name"],
                "session": sess,
                "pane_id": pid,
                "elapsed_str": fmt_elapsed(now - work_start),
                "detail": a.get("snippet") or "long task making progress",
                "recent_lines": recent,
            }

        next_base[pid] = {
            "status": st,
            "work_start": work_start,
            "last_change_t": last_change_t,
            "last_progress_t": lp_t,
            "last_progress_hash": lp_h,
            "last_report_done_t": rep_done_t,
            "last_err": err_line,
            "stalled_reported": stalled_rep if (st == "working" and idle_out >= STALLED_SECONDS and not running_cmd) else False,
            "waiting_reported": waiting_rep if st == "waiting" else False,
        }
        if event_payload is not None:
            return event_payload, next_base

    return None, next_base


def _atomic_write_json_private(path, obj, mode=0o600):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{time.time_ns()}.tmp"
    payload = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _get_cursor_meta(cursor_path, key, default=""):
    if not cursor_path or not os.path.isfile(cursor_path):
        return default
    try:
        cobj = json.loads(open(cursor_path, "r", encoding="utf-8").read())
        if isinstance(cobj, dict):
            return cobj.get(key, default)
    except Exception:
        pass
    return default


def _set_cursor_meta(cursor_path, key, value):
    if not cursor_path:
        return
    cobj = {}
    if os.path.isfile(cursor_path):
        try:
            loaded = json.loads(open(cursor_path, "r", encoding="utf-8").read())
            if isinstance(loaded, dict):
                cobj = loaded
        except Exception:
            cobj = {}
    cobj[key] = value
    try:
        _atomic_write_json_private(cursor_path, cobj, mode=0o600)
    except OSError:
        pass


def _read_persistent_jsonl_unread(jsonl_path, cursor_path, id_field=None, max_records=None):
    """Read unread complete JSON lines from jsonl_path using an atomic persistent cursor file.

    Zero duplicate wakeups and zero lost messages across restarts. Preserves extra cursor metadata.
    """
    if not jsonl_path or not os.path.isfile(jsonl_path):
        return []
    try:
        st = os.stat(jsonl_path)
    except OSError:
        return []

    cur_inode = None
    cur_offset = 0
    seen_ids = []
    extra_meta = {}
    if cursor_path and os.path.isfile(cursor_path):
        try:
            cobj = json.loads(open(cursor_path, "r", encoding="utf-8").read())
            if isinstance(cobj, dict):
                cur_inode = cobj.get("inode")
                cur_offset = int(cobj.get("offset", 0) or 0)
                if isinstance(cobj.get("seen_ids"), list):
                    seen_ids = [str(x) for x in cobj["seen_ids"][-200:]]
                extra_meta = {k: v for k, v in cobj.items() if k not in ("inode", "offset", "seen_ids")}
        except Exception:
            cur_inode = None
            cur_offset = 0
            seen_ids = []
            extra_meta = {}

    if cur_inode == st.st_ino and 0 <= cur_offset <= st.st_size:
        start_offset = cur_offset
    else:
        start_offset = 0

    if start_offset >= st.st_size:
        return []

    records = []
    new_offset = start_offset
    seen_set = set(seen_ids)
    try:
        with open(jsonl_path, "rb") as f:
            f.seek(start_offset)
            while True:
                if max_records is not None and len(records) >= max_records:
                    break
                line = f.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    # Wait for writer to complete trailing newline
                    break
                new_offset = f.tell()
                raw = line.decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                if id_field:
                    rid = str(rec.get(id_field) or "").strip()
                    if rid:
                        if rid in seen_set:
                            continue
                        seen_set.add(rid)
                        seen_ids.append(rid)
                records.append(rec)
    except OSError:
        return []

    if cursor_path and (new_offset != cur_offset or cur_inode != st.st_ino or records):
        try:
            out_obj = dict(extra_meta)
            out_obj.update({"inode": st.st_ino, "offset": new_offset, "seen_ids": seen_ids[-200:]})
            _atomic_write_json_private(cursor_path, out_obj, mode=0o600)
        except OSError:
            pass

    return records


def _report_record_id(rec):
    key = (
        f"{rec.get('ts', '')}|{rec.get('time', '')}|{rec.get('pane_id', '')}|"
        f"{rec.get('status', '')}|{rec.get('summary', '')}"
    )
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def _read_persistent_report_unread(inbox_path, cursor_path, max_bootstrap_age_s=600.0, now_ts=None):
    """Read at most 1 unread worker report from inbox_path using a persistent 0600 cursor file.

    - Re-arm gap safe: reports written between wait-event invocations are never dropped.
    - Fresh-bootstrap safe: when cursor_path does not yet exist, ancient reports (>max_bootstrap_age_s)
      are skipped and cursor is persisted at EOF so historical logs are never replayed.
    """
    if not inbox_path or not os.path.isfile(inbox_path):
        return None
    try:
        st = os.stat(inbox_path)
    except OSError:
        return None

    now = time.time() if now_ts is None else float(now_ts)
    cursor_exists = bool(cursor_path and os.path.isfile(cursor_path))
    cur_inode = None
    cur_offset = 0
    seen_ids = []
    if cursor_exists:
        try:
            cobj = json.loads(open(cursor_path, "r", encoding="utf-8").read())
            if isinstance(cobj, dict):
                cur_inode = cobj.get("inode")
                cur_offset = int(cobj.get("offset", 0) or 0)
                if isinstance(cobj.get("seen_ids"), list):
                    seen_ids = [str(x) for x in cobj["seen_ids"][-200:]]
            else:
                cursor_exists = False
        except Exception:
            cursor_exists = False

    if not cursor_exists:
        start_offset = 0
        rotated = False
    elif cur_inode == st.st_ino and 0 <= cur_offset <= st.st_size:
        start_offset = cur_offset
        rotated = False
    else:
        start_offset = 0
        rotated = True

    if cursor_exists and start_offset >= st.st_size:
        return None

    seen_set = set(seen_ids)
    new_offset = start_offset
    found_rec = None
    try:
        with open(inbox_path, "rb") as f:
            f.seek(start_offset)
            while True:
                line = f.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    break
                new_offset = f.tell()
                raw = line.decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict) or _is_ignored_report_record(rec):
                    continue
                if not cursor_exists and max_bootstrap_age_s is not None:
                    rec_ts = float(rec.get("ts") or 0.0)
                    if rec_ts <= 0.0 or (now - rec_ts) > float(max_bootstrap_age_s):
                        continue
                rid = _report_record_id(rec)
                if rotated and rid in seen_set:
                    continue
                if rid not in seen_set:
                    seen_set.add(rid)
                    seen_ids.append(rid)
                found_rec = rec
                break
    except OSError:
        return None

    if cursor_path and (not cursor_exists or new_offset != cur_offset or cur_inode != st.st_ino or found_rec is not None):
        try:
            _atomic_write_json_private(
                cursor_path,
                {"inode": st.st_ino, "offset": new_offset, "seen_ids": seen_ids[-200:]},
                mode=0o600,
            )
        except OSError:
            pass

    return found_rec


def compute_patrol_fingerprint(issues):
    """Canonical SHA-1 fingerprint of patrol issues so unchanged anomalies do not spam repeated wakeups."""
    if not issues:
        return ""
    norm = []
    for it in issues:
        if not isinstance(it, dict):
            norm.append({"raw": str(it)})
            continue
        kind = str(it.get("kind") or "")
        if kind == "errors_log":
            last_s = str(it.get("last") or "").strip()
            norm.append({
                "kind": "errors_log",
                "count": int(it.get("count") or 0),
                "last_sha1": hashlib.sha1(last_s.encode("utf-8")).hexdigest(),
            })
        elif kind in ("worker_waiting", "worker_report", "stuck_paste"):
            norm.append({
                "kind": kind,
                "target": str(it.get("target") or ""),
                "status": str(it.get("status") or ""),
                "detail": str(it.get("detail") or "").strip(),
            })
        elif kind == "repo_unclean":
            norm.append({
                "kind": "repo_unclean",
                "repo": str(it.get("repo") or ""),
                "dirty": int(it.get("dirty") or 0),
                "unpushed": int(it.get("unpushed") or 0),
            })
        elif kind in ("discord_unhealthy", "service_down"):
            norm.append({
                "kind": kind,
                "service": str(it.get("service") or ""),
                "state": str(it.get("state") or ""),
                "reasons": sorted(str(x) for x in (it.get("reasons") or [])),
            })
        else:
            norm.append({str(k): it[k] for k in sorted(it.keys())})
    norm.sort(key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
    return hashlib.sha1(json.dumps(norm, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _latest_unresolved_worker_reports(inbox_path=None, max_age_sec=3600):
    """Return dict pane_id -> latest report record within max_age_sec if unresolved blocked/need_input."""
    path = inbox_path or INBOX_LOG
    if not path or not os.path.isfile(path):
        return {}
    now = time.time()
    latest = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                pid = str(rec.get("pane_id") or "").strip()
                if not pid:
                    continue
                latest[pid] = rec
    except OSError:
        return {}

    unresolved = {}
    for pid, rec in latest.items():
        st = str(rec.get("status") or "").strip().lower()
        ts = float(rec.get("ts") or 0)
        if st in ("blocked", "need_input") and (now - ts) <= max_age_sec:
            unresolved[pid] = rec
    return unresolved


def _check_patrol_repo_status(name, path):
    if not os.path.isdir(path):
        return None
    try:
        r_st = subprocess.run(["git", "-C", path, "status", "--porcelain"], capture_output=True, text=True, timeout=3.0)
        dirty_lines = [
            ln for ln in (r_st.stdout or "").splitlines()
            if ln.strip() and not re.match(r"^\?\?\s+(?:.+/)?__pycache__/?$", ln.strip())
        ]
        r_unp = subprocess.run(["git", "-C", path, "rev-list", "--count", "@{u}..HEAD"], capture_output=True, text=True, timeout=3.0)
        unpushed = int(r_unp.stdout.strip()) if (r_unp.returncode == 0 and r_unp.stdout.strip().isdigit()) else 0
        return {"name": name, "path": os.path.realpath(path), "dirty": len(dirty_lines), "unpushed": unpushed}
    except Exception:
        return None


PATROL_ERROR_MAX_AGE_SEC = 1800.0  # 30-minute recency window
ERROR_LOG_TS_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\]")


def _parse_error_log_ts(line):
    m = ERROR_LOG_TS_RE.match((line or "").strip())
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timestamp()
    except ValueError:
        return None


def _is_benign_error_log_line(line):
    s = (line or "").strip()
    if not s:
        return True
    if "[tmux-hook] command-error in " in s:
        return True
    return False


def _is_recent_error_log_line(line, now_ts, max_age_sec=PATROL_ERROR_MAX_AGE_SEC):
    if _is_benign_error_log_line(line):
        return False
    ts = _parse_error_log_ts(line)
    if max_age_sec is None or max_age_sec <= 0:
        return True
    if ts is None:
        return False
    return (float(now_ts) - ts) <= float(max_age_sec)


def _filter_recent_error_log_lines(errors_lines, now_ts, max_age_sec=PATROL_ERROR_MAX_AGE_SEC):
    """Return recent non-benign timestamped error lines; legacy un-timestamped orphans never trigger stale alerts."""
    ref_now = float(now_ts)
    limit = None if (max_age_sec is None or max_age_sec <= 0) else float(max_age_sec)
    out = []
    cur_ts = None
    cur_benign = True
    for raw in errors_lines or []:
        s = (raw or "").strip()
        if not s:
            continue
        ts = _parse_error_log_ts(s)
        if ts is not None:
            cur_ts = ts
            cur_benign = _is_benign_error_log_line(s)
            if not cur_benign and (limit is None or (ref_now - ts) <= limit):
                out.append(s)
        else:
            # Un-timestamped continuation/legacy orphan lines: never crash or alert endlessly.
            if limit is None and not _is_benign_error_log_line(s) and cur_ts is None:
                out.append(s)
    return out


def collect_patrol_issues(
    agents,
    pane_caps,
    errors_lines,
    discord_service_state,
    repo_statuses,
    unresolved_reports=None,
    discord_health=None,
    error_max_age_sec=PATROL_ERROR_MAX_AGE_SEC,
    now_ts=None,
):
    """Pure anomaly evaluator for 10-minute fleet patrol (returns actionable issues only)."""
    issues = []
    unresolved_reports = unresolved_reports or {}
    working_paths = []
    live_pids = set()
    ref_now = time.time() if now_ts is None else float(now_ts)

    for a in agents:
        sess = str(a.get("session") or "")
        widx = str(a.get("window_index") or "")
        pid = str(a.get("pane_id") or "")
        st = str(a.get("status") or "")
        apath = str(a.get("path") or "")
        if pid:
            live_pids.add(pid)
        if st == "working" and apath:
            working_paths.append(os.path.realpath(apath))

        # Ignore chief-popup, Chief self (assistant:1), and janenut worker tabs (on hold)
        if sess in ("chief-popup", "janenut") or is_chief_pane(sess, widx):
            continue

        wlabel = f"{sess}:{a.get('window_name') or widx}"
        if st == "waiting":
            issues.append({
                "kind": "worker_waiting",
                "target": a.get("target", wlabel),
                "window": wlabel,
                "detail": (a.get("snippet") or "waiting for approval")[:100],
            })
        elif pid in unresolved_reports and st != "working":
            rep = unresolved_reports[pid]
            issues.append({
                "kind": "worker_report",
                "target": a.get("target", wlabel),
                "window": wlabel,
                "status": rep.get("status", "blocked"),
                "detail": str(rep.get("summary") or "")[:100],
            })

        if st in ("idle", "done"):
            cap = (pane_caps or {}).get(pid, "")
            box = _extract_agy_input_box(cap) or ""
            if "[Pasted" in box:
                issues.append({
                    "kind": "stuck_paste",
                    "target": a.get("target", wlabel),
                    "window": wlabel,
                    "detail": box[:100],
                })

    clean_errs = _filter_recent_error_log_lines(errors_lines, ref_now, max_age_sec=error_max_age_sec)
    if clean_errs:
        issues.append({
            "kind": "errors_log",
            "count": len(clean_errs),
            "last": clean_errs[-1][:140],
        })

    if isinstance(discord_health, dict):
        if not discord_health.get("ok"):
            issues.append({
                "kind": "discord_unhealthy",
                "service": "chief-discord.service",
                "state": str(discord_health.get("state") or discord_service_state or "unknown"),
                "reasons": list(discord_health.get("reasons") or [])[:5],
            })
    else:
        ds = (discord_service_state or "").strip()
        if ds != "active":
            issues.append({
                "kind": "service_down",
                "service": "chief-discord.service",
                "state": ds or "unknown",
            })

    for rs in (repo_statuses or []):
        if not rs:
            continue
        dirty = int(rs.get("dirty", 0) or 0)
        unpushed = int(rs.get("unpushed", 0) or 0)
        if dirty <= 0 and unpushed <= 0:
            continue
        rpath = os.path.realpath(rs["path"])
        repo_busy = any(wp == rpath or wp.startswith(rpath + os.sep) for wp in working_paths)
        if not repo_busy:
            issues.append({
                "kind": "repo_unclean",
                "repo": rs["name"],
                "dirty": dirty,
                "unpushed": unpushed,
            })

    return issues


def cmd_patrol_check(args):
    """Systemd 10-minute fleet patrol: silent when clean, appends PATROL_ALERT to chief-events.jsonl on new/changed issues."""
    events_file = os.environ.get("CHIEF_EVENTS_FILE", CHIEF_EVENTS_LOG)
    events_cursor = os.environ.get("CHIEF_EVENTS_CURSOR", CHIEF_EVENTS_CURSOR)
    state_file = os.environ.get("CHIEF_PATROL_STATE", PATROL_STATE_FILE)
    error_log_file = os.environ.get("CHIEF_ERROR_LOG", ERROR_LOG)
    # Default None: suppress unchanged issue fingerprint indefinitely until issue changes or clears.
    # Pass --cooldown <seconds> explicitly to re-emit unchanged alerts periodically (0 = always emit).
    cooldown_s = None
    no_write = False
    custom_events_file = False
    custom_events_cursor = False

    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--events-file" and i + 1 < len(args):
            events_file = args[i + 1]
            custom_events_file = True
            i += 2
        elif tok.startswith("--events-file="):
            events_file = tok.split("=", 1)[1]
            custom_events_file = True
            i += 1
        elif tok == "--events-cursor" and i + 1 < len(args):
            events_cursor = args[i + 1]
            custom_events_cursor = True
            i += 2
        elif tok.startswith("--events-cursor="):
            events_cursor = tok.split("=", 1)[1]
            custom_events_cursor = True
            i += 1
        elif tok == "--state-file" and i + 1 < len(args):
            state_file = args[i + 1]
            i += 2
        elif tok.startswith("--state-file="):
            state_file = tok.split("=", 1)[1]
            i += 1
        elif tok == "--error-log" and i + 1 < len(args):
            error_log_file = args[i + 1]
            i += 2
        elif tok.startswith("--error-log="):
            error_log_file = tok.split("=", 1)[1]
            i += 1
        elif tok == "--cooldown" and i + 1 < len(args):
            cooldown_s = max(0.0, float(args[i + 1]))
            i += 2
        elif tok.startswith("--cooldown="):
            cooldown_s = max(0.0, float(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--no-write":
            no_write = True
            i += 1
        else:
            i += 1

    if custom_events_file and not custom_events_cursor and "CHIEF_EVENTS_CURSOR" not in os.environ:
        events_cursor = events_file + ".cursor"

    agents = scan_all(notify=False)
    pane_caps = {}
    for a in agents:
        sess = a.get("session", "")
        if sess in ("chief-popup", "janenut") or is_chief_pane(sess, a.get("window_index", "")):
            continue
        if a.get("status") in ("idle", "done"):
            rc_c, cap = run_tmux("capture-pane", "-p", "-J", "-t", a["pane_id"], "-S", "-25", timeout=2.0)
            pane_caps[a["pane_id"]] = cap if rc_c == 0 else ""

    err_lines = []
    if error_log_file and os.path.isfile(error_log_file):
        try:
            err_lines = open(error_log_file, "r", encoding="utf-8", errors="replace").readlines()
        except OSError:
            err_lines = []

    discord_health = None
    discord_state = "unknown"
    pure_discord_bin = os.path.expanduser("~/.local/bin/pure-discord")
    chief_discord_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chief-discord.py")
    if os.path.isfile(pure_discord_bin) and os.access(pure_discord_bin, os.X_OK):
        dh_cmd = [pure_discord_bin, "health", "--json"]
    elif os.path.isfile(chief_discord_py):
        dh_cmd = [sys.executable, chief_discord_py, "health", "--json"]
    else:
        dh_cmd = None
    if dh_cmd is not None:
        try:
            r_dh = subprocess.run(
                dh_cmd,
                capture_output=True, text=True, timeout=4.0,
            )
            if r_dh.stdout.strip():
                discord_health = json.loads(r_dh.stdout.strip())
                discord_state = str(discord_health.get("service") or "unknown")
        except Exception:
            discord_health = None
    if discord_health is None and sys.platform == "darwin":
        discord_state = _launchd_state("chief-discord.service")
    elif discord_health is None:
        try:
            r_ds = subprocess.run(
                ["systemctl", "--user", "is-active", "chief-discord.service"],
                capture_output=True, text=True, timeout=3.0,
            )
            discord_state = (r_ds.stdout or r_ds.stderr or "").strip()
        except Exception:
            discord_state = "unknown"

    repo_statuses = []
    for rname, rpath in PATROL_REPOS:
        rs = _check_patrol_repo_status(rname, rpath)
        if rs:
            repo_statuses.append(rs)

    unresolved = _latest_unresolved_worker_reports(INBOX_LOG)
    issues = collect_patrol_issues(
        agents,
        pane_caps,
        err_lines,
        discord_state,
        repo_statuses,
        unresolved_reports=unresolved,
        discord_health=discord_health,
    )

    if not issues:
        if not no_write:
            if os.path.isfile(state_file):
                try:
                    _atomic_write_json_private(state_file, {"sig": "", "ts": 0}, mode=0o600)
                except OSError:
                    pass
            if events_cursor and os.path.isfile(events_cursor):
                _set_cursor_meta(events_cursor, "last_patrol_fp", "")
        print(json.dumps({"ok": True, "issues": []}, ensure_ascii=False))
        return

    now = time.time()
    sig = compute_patrol_fingerprint(issues)

    prev_sig = ""
    prev_ts = 0.0
    if os.path.isfile(state_file):
        try:
            st_obj = json.loads(open(state_file, "r", encoding="utf-8").read())
            prev_sig = str(st_obj.get("sig") or "")
            prev_ts = float(st_obj.get("ts") or 0.0)
        except Exception:
            pass

    if sig == prev_sig and (cooldown_s is None or (now - prev_ts) < cooldown_s):
        print(json.dumps({"ok": False, "emitted": False, "deduped": True, "fingerprint": sig, "issues": issues}, ensure_ascii=False))
        return

    ev = {
        "event": "PATROL_ALERT",
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "epoch": int(now),
        "fingerprint": sig,
        "issues": issues,
    }
    if not no_write:
        parent = os.path.dirname(os.path.abspath(events_file))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        line = (json.dumps(ev, ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(events_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        _atomic_write_json_private(state_file, {"sig": sig, "ts": now}, mode=0o600)

    print(json.dumps({"ok": False, "emitted": (not no_write), "issues": issues}, ensure_ascii=False))


def _parse_iso_epoch(ts_str):
    s = str(ts_str or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def _read_discord_last_timestamps(history_path):
    """Return (last_human_ts, last_bot_ts) epoch floats from chief-discord history.jsonl."""
    last_human = None
    last_bot = None
    if not history_path or not os.path.isfile(history_path):
        return None, None
    try:
        with open(history_path, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                ep = _parse_iso_epoch(rec.get("ts"))
                if ep is None:
                    continue
                is_bot_side = bool(rec.get("is_bot") or rec.get("is_webhook"))
                if is_bot_side:
                    if last_bot is None or ep > last_bot:
                        last_bot = ep
                else:
                    if last_human is None or ep > last_human:
                        last_human = ep
    except OSError:
        return None, None
    return last_human, last_bot


def _is_taipei_waking_hour(hour_tpe):
    """Waking hours: 10:00..23:59 and 00:00..01:59 Asia/Taipei (silent 02:00..09:59)."""
    h = int(hour_tpe) % 24
    return (10 <= h < 24) or (0 <= h < 2)


def evaluate_proactive_pulse(
    now_epoch,
    last_human_ts,
    last_bot_ts,
    last_pulse_ts=None,
    min_idle_min=30.0,
    min_gap_min=45.0,
    force=False,
):
    """Pure gatekeeper for Dot-style autonomous proactive check-in pulses."""
    now = float(now_epoch)
    dt_tpe = datetime.fromtimestamp(now, tz=TAIPEI_TZ)
    hour_tpe = dt_tpe.hour
    taipei_iso = dt_tpe.isoformat(timespec="seconds")

    mins_since_human = round(max(0.0, (now - float(last_human_ts)) / 60.0), 1) if last_human_ts is not None else None
    mins_since_bot = round(max(0.0, (now - float(last_bot_ts)) / 60.0), 1) if last_bot_ts is not None else None

    bot_candidates = [float(x) for x in (last_bot_ts, last_pulse_ts) if x is not None]
    effective_bot_ts = max(bot_candidates) if bot_candidates else None
    mins_since_effective_bot = (
        round(max(0.0, (now - effective_bot_ts) / 60.0), 1) if effective_bot_ts is not None else None
    )

    if not force:
        if not _is_taipei_waking_hour(hour_tpe):
            return {
                "ok": True,
                "emitted": False,
                "reason": "quiet_hours",
                "ts": taipei_iso,
                "hour_tpe": hour_tpe,
                "mins_since_human": mins_since_human,
                "mins_since_bot": mins_since_bot,
            }
        if mins_since_human is not None and mins_since_human < float(min_idle_min):
            return {
                "ok": True,
                "emitted": False,
                "reason": "recent_human_activity",
                "ts": taipei_iso,
                "hour_tpe": hour_tpe,
                "mins_since_human": mins_since_human,
                "mins_since_bot": mins_since_bot,
            }
        if (
            effective_bot_ts is not None
            and (last_human_ts is None or effective_bot_ts >= float(last_human_ts))
            and mins_since_effective_bot < float(min_gap_min)
        ):
            return {
                "ok": True,
                "emitted": False,
                "reason": "cooldown_no_spam",
                "ts": taipei_iso,
                "hour_tpe": hour_tpe,
                "mins_since_human": mins_since_human,
                "mins_since_bot": mins_since_bot,
            }

    event = {
        "event": "PROACTIVE_PULSE",
        "ts": taipei_iso,
        "hour_tpe": hour_tpe,
        "mins_since_human": mins_since_human,
        "mins_since_bot": mins_since_bot,
        "hint": PROACTIVE_PULSE_HINT,
    }
    return {
        "ok": True,
        "emitted": True,
        "reason": "forced" if force else "eligible",
        "event": event,
    }


def cmd_proactive_pulse(args):
    """Autonomous Dot-style proactive check-in pulse for #chief Discord (systemd timer driven)."""
    events_file = os.environ.get("CHIEF_EVENTS_FILE", CHIEF_EVENTS_LOG)
    history_file = os.environ.get("CHIEF_DISCORD_HISTORY", DISCORD_HISTORY_LOG)
    state_file = os.environ.get("CHIEF_PROACTIVE_STATE", PROACTIVE_STATE_FILE)
    min_idle_min = 30.0
    min_gap_min = 45.0
    force = False
    no_write = False
    now_epoch = None

    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--force":
            force = True
            i += 1
        elif tok == "--no-write":
            no_write = True
            i += 1
        elif tok == "--min-idle-min" and i + 1 < len(args):
            min_idle_min = max(0.0, float(args[i + 1]))
            i += 2
        elif tok.startswith("--min-idle-min="):
            min_idle_min = max(0.0, float(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--min-gap-min" and i + 1 < len(args):
            min_gap_min = max(0.0, float(args[i + 1]))
            i += 2
        elif tok.startswith("--min-gap-min="):
            min_gap_min = max(0.0, float(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--events-file" and i + 1 < len(args):
            events_file = args[i + 1]
            i += 2
        elif tok.startswith("--events-file="):
            events_file = tok.split("=", 1)[1]
            i += 1
        elif tok == "--history-file" and i + 1 < len(args):
            history_file = args[i + 1]
            i += 2
        elif tok.startswith("--history-file="):
            history_file = tok.split("=", 1)[1]
            i += 1
        elif tok == "--state-file" and i + 1 < len(args):
            state_file = args[i + 1]
            i += 2
        elif tok.startswith("--state-file="):
            state_file = tok.split("=", 1)[1]
            i += 1
        elif tok == "--now-epoch" and i + 1 < len(args):
            now_epoch = float(args[i + 1])
            i += 2
        elif tok.startswith("--now-epoch="):
            now_epoch = float(tok.split("=", 1)[1])
            i += 1
        else:
            i += 1

    now = time.time() if now_epoch is None else now_epoch
    last_human_ts, last_bot_ts = _read_discord_last_timestamps(history_file)
    last_pulse_ts = None
    if state_file and os.path.isfile(state_file):
        try:
            st_obj = json.loads(open(state_file, "r", encoding="utf-8").read())
            if isinstance(st_obj, dict) and st_obj.get("last_pulse_ts") is not None:
                last_pulse_ts = float(st_obj["last_pulse_ts"])
        except Exception:
            last_pulse_ts = None

    res = evaluate_proactive_pulse(
        now,
        last_human_ts,
        last_bot_ts,
        last_pulse_ts=last_pulse_ts,
        min_idle_min=min_idle_min,
        min_gap_min=min_gap_min,
        force=force,
    )
    if not res["emitted"]:
        print(json.dumps(res, ensure_ascii=False))
        return

    ev = res["event"]
    if not no_write:
        parent = os.path.dirname(os.path.abspath(events_file))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        line = (json.dumps(ev, ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(events_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        if state_file:
            _atomic_write_json_private(state_file, {"last_pulse_ts": now, "ts": ev["ts"]}, mode=0o600)

    print(json.dumps({
        "ok": True,
        "emitted": (not no_write),
        "reason": res["reason"],
        "ts": ev["ts"],
        "hour_tpe": ev["hour_tpe"],
        "mins_since_human": ev["mins_since_human"],
        "mins_since_bot": ev["mins_since_bot"],
    }, ensure_ascii=False))


def _stat_project_mail(mail_dir):
    """Cheap stat-only signature across <mail_dir>/*/inbox.jsonl without opening files."""
    if not mail_dir or os.path.islink(mail_dir) or not os.path.isdir(mail_dir):
        return None
    sig_parts = []
    try:
        entries = sorted(os.scandir(mail_dir), key=lambda e: e.name)
    except OSError:
        return None
    for entry in entries:
        name = entry.name
        if name.startswith(".") or name in (".", ".."):
            continue
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        inbox_path = os.path.join(entry.path, "inbox.jsonl")
        try:
            st = os.stat(inbox_path, follow_symlinks=False)
        except OSError:
            continue
        if os.path.islink(inbox_path):
            continue
        sig_parts.append((name, st.st_ino, st.st_mtime_ns, st.st_size))
    return tuple(sig_parts)


def _scan_project_mail_unread(mail_dir):
    """Lightweight read-only scan of PROJECT_MAIL_DIR for unread messages.

    Never crashes on missing/unreadable dirs, never follows symlinks, never writes.
    Returns (projects_list, total_unread, unread_ids_frozenset).
    """
    if not mail_dir or os.path.islink(mail_dir) or not os.path.isdir(mail_dir):
        return [], 0, frozenset()
    projects = []
    unread_ids = set()
    total_unread = 0
    try:
        entries = sorted(os.scandir(mail_dir), key=lambda e: e.name)
    except OSError:
        return [], 0, frozenset()
    for entry in entries:
        name = entry.name
        if name.startswith(".") or name in (".", ".."):
            continue
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        inbox_path = os.path.join(entry.path, "inbox.jsonl")
        if os.path.islink(inbox_path):
            continue
        count = 0
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(inbox_path, flags)
            try:
                with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as fh:
                    for raw in fh:
                        line = raw.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(rec, dict) and rec.get("status") == "unread":
                            msg_id = rec.get("id")
                            if isinstance(msg_id, str) and msg_id:
                                count += 1
                                unread_ids.add(f"{name}:{msg_id}")
            finally:
                os.close(fd)
        except OSError:
            continue
        if count > 0:
            projects.append({"project": name, "unread": count})
            total_unread += count
    return projects, total_unread, frozenset(unread_ids)


def _load_mail_seen_ids(cursor_path):
    if not cursor_path or not os.path.isfile(cursor_path):
        return set()
    try:
        obj = json.loads(open(cursor_path, "r", encoding="utf-8").read())
        if isinstance(obj, dict) and isinstance(obj.get("seen_ids"), list):
            return {x for x in obj["seen_ids"] if isinstance(x, str)}
    except Exception:
        pass
    return set()


def _save_mail_seen_ids(cursor_path, ids):
    if not cursor_path:
        return
    try:
        _atomic_write_json_private(cursor_path, {"seen_ids": sorted(ids)}, mode=0o600)
    except OSError:
        pass


def cmd_wait_event(args):
    """Multi-track local supervisor: Discord inbox + persistent worker REPORT + deduped chief-events + project-mail + screen DONE/WAITING/ERROR/STALLED/PROGRESS (rc=124 on timeout)."""
    timeout_s = 3600.0
    interval_s = 0.2
    progress_interval_s = 180.0
    inbox_path = os.environ.get("CHIEF_REPORT_INBOX", INBOX_LOG)
    inbox_cursor_path = os.environ.get("CHIEF_REPORT_INBOX_CURSOR", INBOX_CURSOR)
    discord_inbox_path = os.environ.get("CHIEF_DISCORD_INBOX", DISCORD_INBOX_LOG)
    discord_cursor_path = os.environ.get("CHIEF_DISCORD_INBOX_CURSOR", DISCORD_INBOX_CURSOR)
    events_path = os.environ.get("CHIEF_EVENTS_FILE", CHIEF_EVENTS_LOG)
    events_cursor_path = os.environ.get("CHIEF_EVENTS_CURSOR", CHIEF_EVENTS_CURSOR)
    mail_dir = os.environ.get("PROJECT_MAIL_DIR", PROJECT_MAIL_DIR)
    mail_cursor_path = os.environ.get("CHIEF_MAIL_CURSOR", "")
    custom_mail = "PROJECT_MAIL_DIR" in os.environ
    no_mail = False
    custom_inbox = False
    custom_inbox_cursor = False
    custom_discord = False
    custom_events = False
    custom_events_cursor = False

    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--timeout" and i + 1 < len(args):
            timeout_s = max(1.0, float(args[i + 1]))
            i += 2
        elif tok.startswith("--timeout="):
            timeout_s = max(1.0, float(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--interval" and i + 1 < len(args):
            interval_s = max(0.1, float(args[i + 1]))
            i += 2
        elif tok.startswith("--interval="):
            interval_s = max(0.1, float(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--progress-interval" and i + 1 < len(args):
            progress_interval_s = max(0.0, float(args[i + 1]))
            i += 2
        elif tok.startswith("--progress-interval="):
            progress_interval_s = max(0.0, float(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--inbox" and i + 1 < len(args):
            inbox_path = args[i + 1]
            custom_inbox = True
            i += 2
        elif tok.startswith("--inbox="):
            inbox_path = tok.split("=", 1)[1]
            custom_inbox = True
            i += 1
        elif tok == "--inbox-cursor" and i + 1 < len(args):
            inbox_cursor_path = args[i + 1]
            custom_inbox_cursor = True
            i += 2
        elif tok.startswith("--inbox-cursor="):
            inbox_cursor_path = tok.split("=", 1)[1]
            custom_inbox_cursor = True
            i += 1
        elif tok == "--discord-inbox" and i + 1 < len(args):
            discord_inbox_path = args[i + 1]
            custom_discord = True
            i += 2
        elif tok.startswith("--discord-inbox="):
            discord_inbox_path = tok.split("=", 1)[1]
            custom_discord = True
            i += 1
        elif tok == "--events-file" and i + 1 < len(args):
            events_path = args[i + 1]
            custom_events = True
            i += 2
        elif tok.startswith("--events-file="):
            events_path = tok.split("=", 1)[1]
            custom_events = True
            i += 1
        elif tok == "--events-cursor" and i + 1 < len(args):
            events_cursor_path = args[i + 1]
            custom_events_cursor = True
            i += 2
        elif tok.startswith("--events-cursor="):
            events_cursor_path = tok.split("=", 1)[1]
            custom_events_cursor = True
            i += 1
        elif tok == "--no-mail":
            no_mail = True
            i += 1
        elif tok == "--mail-dir" and i + 1 < len(args):
            mail_dir = args[i + 1]
            custom_mail = True
            i += 2
        elif tok.startswith("--mail-dir="):
            mail_dir = tok.split("=", 1)[1]
            custom_mail = True
            i += 1
        else:
            i += 1

    if custom_inbox and not custom_inbox_cursor and "CHIEF_REPORT_INBOX_CURSOR" not in os.environ:
        inbox_cursor_path = inbox_path + ".cursor"
    if custom_discord and "CHIEF_DISCORD_INBOX_CURSOR" not in os.environ:
        discord_cursor_path = discord_inbox_path + ".cursor"
    if custom_events and not custom_events_cursor and "CHIEF_EVENTS_CURSOR" not in os.environ:
        events_cursor_path = events_path + ".cursor"
    if not custom_mail and not mail_cursor_path:
        mail_cursor_path = PROJECT_MAIL_CURSOR
    seen_mail_ids = _load_mail_seen_ids(mail_cursor_path) if (not no_mail and mail_cursor_path) else set()

    stat_cache = {}

    def _file_stat_sig(path):
        if not path:
            return None
        try:
            st = os.stat(path)
            return (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def capture_single(pane_id):
        if not pane_id:
            return []
        if _resolve_pane_safe(pane_id) is None:
            return []
        rc_c, cap = run_tmux("capture-pane", "-p", "-J", "-t", pane_id, "-S", "-60", timeout=2.0)
        return clean_verify_lines(cap, 12) if rc_c == 0 else []

    def check_fast_mailboxes(force=False):
        # Priority 0a: silent #chief Discord human inbox (stat-gated, persistent cursor, batch unread)
        d_sig = _file_stat_sig(discord_inbox_path)
        if force or d_sig != stat_cache.get("discord"):
            stat_cache["discord"] = d_sig
            d_msgs = _read_persistent_jsonl_unread(discord_inbox_path, discord_cursor_path, id_field="id")
            if d_msgs:
                print(json.dumps({
                    "event": "DISCORD_INBOX",
                    "count": len(d_msgs),
                    "messages": d_msgs,
                }, ensure_ascii=False))
                sys.exit(0)
        # Priority 0b: persistent zero-gap worker REPORT mailbox (catches reports written during re-arm gaps)
        r_sig = _file_stat_sig(inbox_path)
        if force or r_sig != stat_cache.get("report_inbox"):
            stat_cache["report_inbox"] = r_sig
            rec = _read_persistent_report_unread(inbox_path, inbox_cursor_path)
            if rec:
                now_rep = time.time()
                rep_status = str(rec.get("status") or "").strip().lower()
                rep_pid = str(rec.get("pane_id") or "").strip()
                if rep_status == "done" and rep_pid:
                    _record_report_done_ts(rep_pid, now_rep)
                ev_report = {
                    "event": "REPORT",
                    "report_status": rep_status,
                    "target": rec.get("target", ""),
                    "window_name": rec.get("window_name", ""),
                    "session": rec.get("session", ""),
                    "pane_id": rep_pid,
                    "summary": rec.get("summary", ""),
                    "ts": rec.get("ts", int(now_rep)),
                    "time": rec.get("time", ""),
                    "recent_lines": capture_single(rep_pid),
                }
                print(json.dumps(ev_report, ensure_ascii=False))
                sys.exit(0)
        # Priority 0c: systemd patrol / chief-events.jsonl (stat-gated, persistent cursor, dedup unchanged PATROL_ALERT & event_id)
        e_sig = _file_stat_sig(events_path)
        if force or e_sig != stat_cache.get("events"):
            stat_cache["events"] = e_sig
            while True:
                c_evs = _read_persistent_jsonl_unread(events_path, events_cursor_path, id_field="event_id", max_records=1)
                if not c_evs:
                    break
                ev = c_evs[0]
                if ev.get("event") == "PATROL_ALERT":
                    fp = compute_patrol_fingerprint(ev.get("issues") or [])
                    prev_fp = str(_get_cursor_meta(events_cursor_path, "last_patrol_fp", "") or "")
                    if fp and fp == prev_fp:
                        continue
                    if fp:
                        _set_cursor_meta(events_cursor_path, "last_patrol_fp", fp)
                print(json.dumps(ev, ensure_ascii=False))
                sys.exit(0)
        # Priority 0d: read-only cross-project mailbox check (stat-gated, no crash if missing, dedups unchanged unread IDs)
        if not no_mail:
            m_sig = _stat_project_mail(mail_dir)
            if force or m_sig != stat_cache.get("project_mail"):
                stat_cache["project_mail"] = m_sig
                m_projects, m_total, m_ids = _scan_project_mail_unread(mail_dir)
                nonlocal seen_mail_ids
                new_ids = m_ids - seen_mail_ids
                if new_ids:
                    seen_mail_ids = set(m_ids)
                    _save_mail_seen_ids(mail_cursor_path, seen_mail_ids)
                    print(json.dumps({
                        "event": "PROJECT_MAIL",
                        "projects": m_projects,
                        "total_unread": m_total,
                    }, ensure_ascii=False))
                    sys.exit(0)
                if m_ids != seen_mail_ids:
                    # Messages were acked/pruned; shrink seen set without emitting empty wakeup
                    seen_mail_ids = set(m_ids)
                    _save_mail_seen_ids(mail_cursor_path, seen_mail_ids)

    # Check immediately before building tmux baseline / sleeping so zero messages or gap reports are delayed or lost
    check_fast_mailboxes(force=True)

    def capture_workers(agents):
        caps = {}
        for a in agents:
            if a.get("session") == "chief-popup" or is_chief_pane(a.get("session", ""), a.get("window_index", "")):
                continue
            rc_c, cap = run_tmux("capture-pane", "-p", "-J", "-t", a["pane_id"], "-S", "-60", timeout=2.0)
            caps[a["pane_id"]] = cap if rc_c == 0 else ""
        return caps

    t_start = time.monotonic()
    deadline = t_start + timeout_s

    # Build baseline snapshot
    init_agents = scan_all(notify=False)
    init_caps = capture_workers(init_agents)
    st_init = load_state()
    recent_done_init = st_init.get("recent_done_reports", {}) if isinstance(st_init.get("recent_done_reports"), dict) else {}
    now0 = time.time()
    baseline = {}
    for a in init_agents:
        sess = a.get("session", "")
        if sess == "chief-popup" or is_chief_pane(sess, a.get("window_index", "")):
            continue
        pid = a["pane_id"]
        st = a.get("status", "idle")
        el = int(a.get("elapsed", 0))
        last_change_t = float(a.get("last_change_t", now0))
        idle_out = max(0.0, now0 - last_change_t)
        cap = init_caps.get(pid, "")
        out_hash = a.get("output_hash") or (compute_output_hash(cap) if cap else "")
        work_start = (now0 - el) if st == "working" else now0
        lp_t = float(a.get("last_progress_t", 0.0)) or work_start
        lp_h = a.get("last_progress_hash") or out_hash
        rep_done_t = max(float(a.get("last_report_done_t", 0.0)), float(recent_done_init.get(pid, 0.0)))
        baseline[pid] = {
            "status": st,
            "work_start": work_start,
            "last_change_t": last_change_t,
            "last_progress_t": lp_t,
            "last_progress_hash": lp_h,
            "last_report_done_t": rep_done_t,
            "last_err": detect_error_line(cap) if cap else "",
            "stalled_reported": (st == "working" and idle_out >= STALLED_SECONDS and not has_active_running_cmd(cap)),
            "waiting_reported": (st == "waiting"),
        }

    while True:
        now_m = time.monotonic()
        remaining = deadline - now_m
        if remaining <= 0:
            print(json.dumps({"event": "timeout", "timeout": int(timeout_s)}, ensure_ascii=False))
            sys.exit(124)

        # Fast 0.15s stat-gated sleep slices inside each interval_s tmux poll cycle -> near-instant Discord, REPORT & patrol wakeup
        next_tmux_poll = min(deadline, now_m + interval_s)
        while True:
            check_fast_mailboxes()

            now_m = time.monotonic()
            if now_m >= next_tmux_poll:
                break
            time.sleep(min(0.15, next_tmux_poll - now_m))

        now_cur = time.time()
        # Track 2 (fallback): screen transition detection
        cur_agents = scan_all(notify=False)
        cur_caps = capture_workers(cur_agents)
        st_cur = load_state()
        recent_done_cur = st_cur.get("recent_done_reports", {}) if isinstance(st_cur.get("recent_done_reports"), dict) else {}
        ev, baseline = _detect_watch_event(
            baseline,
            cur_agents,
            cur_caps,
            now_cur,
            progress_interval=progress_interval_s,
            recent_done_reports=recent_done_cur,
        )
        if ev is not None:
            if ev.get("event") == "PROGRESS":
                p_entry = st_cur.get("panes", {}).get(ev["pane_id"])
                if isinstance(p_entry, dict):
                    p_entry["last_progress_t"] = now_cur
                    p_entry["last_progress_hash"] = baseline.get(ev["pane_id"], {}).get("last_progress_hash", "")
                    save_state(st_cur)
            print(json.dumps(ev, ensure_ascii=False))
            sys.exit(0)
        if time.monotonic() >= deadline:
            print(json.dumps({"event": "timeout", "timeout": int(timeout_s)}, ensure_ascii=False))
            sys.exit(124)


def cmd_dismiss(target):
    """Close a finished worker tab; refuses to close Chief of Staff (assistant:1)."""
    if not target:
        print("Error: target required", file=sys.stderr)
        sys.exit(1)
    rc, out = run_tmux(
        "display-message", "-p", "-t", target,
        "#{session_name}\t#{window_index}\t#{window_name}\t#{window_id}",
    )
    if rc != 0 or not out.strip():
        print(f"Error: target not found: {target}", file=sys.stderr)
        sys.exit(1)
    parts = out.strip().splitlines()[0].split("\t")
    sess = parts[0] if len(parts) > 0 else ""
    widx = parts[1] if len(parts) > 1 else ""
    wname = parts[2] if len(parts) > 2 else ""
    wid = parts[3] if len(parts) > 3 else ""
    if sess == "assistant" and widx == "1":
        print("REFUSED: cannot dismiss Chief of Staff (assistant:1)", file=sys.stderr)
        sys.exit(2)
    rc_k, _ = run_tmux("kill-window", "-t", wid or target, log_fail=True)
    if rc_k != 0:
        print(f"Error: failed to dismiss {target}", file=sys.stderr)
        sys.exit(1)
    show_toast(f"✦ dismissed -> {sess}:{wname or widx}", 4200)
    print(json.dumps({"ok": True, "dismissed": f"{sess}:{widx}", "window_name": wname}, ensure_ascii=False))


def main():
    sub = sys.argv[1] if len(sys.argv) > 1 else "status"
    if sub == "status":
        cmd_status()
    elif sub == "jump":
        cmd_jump()
    elif sub == "json":
        print(json.dumps(scan_all(notify=False), ensure_ascii=False))
    elif sub == "mark-read" and len(sys.argv) > 2:
        cmd_mark_read(sys.argv[2])
    elif sub == "send" and len(sys.argv) > 3:
        if sys.argv[3] == "--stdin":
            text = sys.stdin.read().rstrip("\r\n")
        else:
            text = " ".join(sys.argv[3:])
        cmd_send(sys.argv[2], text)
    elif sub == "approve" and len(sys.argv) > 2:
        cmd_approve(sys.argv[2])
    elif sub == "cancel" and len(sys.argv) > 2:
        cmd_cancel(sys.argv[2])
    elif sub == "dispatch" and len(sys.argv) >= 6:
        if len(sys.argv) >= 7 and sys.argv[6] == "--stdin":
            prompt_text = sys.stdin.read()
        else:
            prompt_text = " ".join(sys.argv[6:])
        cmd_dispatch(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], prompt_text)
    elif sub == "capture" and len(sys.argv) >= 3:
        n = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 80
        cmd_capture(sys.argv[2], n)
    elif sub == "inspect":
        cmd_inspect(sys.argv[2:])
    elif sub == "read" and len(sys.argv) >= 3:
        cmd_read(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    elif sub == "audit":
        cmd_audit(as_json="--json" in sys.argv[2:])
    elif sub == "fleet":
        cmd_fleet(remote="--remote" in sys.argv[2:], as_json="--json" in sys.argv[2:])
    elif sub == "track" and len(sys.argv) >= 3:
        cmd_track(sys.argv[2], " ".join(sys.argv[3:]) if len(sys.argv) > 3 else "")
    elif sub == "usage":
        days = 7
        as_json = False
        for tok in sys.argv[2:]:
            if tok == "--json":
                as_json = True
            elif tok.isdigit():
                days = int(tok)
        cmd_usage(days=days, as_json=as_json)
    elif sub == "toast" and len(sys.argv) >= 3:
        msg, dur, tone, prio = _parse_toast_cli_args(sys.argv[2:], default_dur=4200, default_tone="info", default_prio=None)
        cmd_toast(msg, dur, tone=tone, prio=prio)
    elif sub == "chief-notify" and len(sys.argv) >= 3:
        msg, dur, tone, prio = _parse_toast_cli_args(sys.argv[2:], default_dur=4200, default_tone="done", default_prio=None)
        cmd_chief_notify(msg, dur, tone=tone, prio=prio)
    elif sub == "chief-read":
        cmd_chief_read()
    elif sub == "report":
        cmd_report(sys.argv[2:])
    elif sub == "verify":
        cmd_verify(sys.argv[2:])
    elif sub == "patrol-check":
        cmd_patrol_check(sys.argv[2:])
    elif sub == "proactive-pulse":
        cmd_proactive_pulse(sys.argv[2:])
    elif sub == "wait-event":
        cmd_wait_event(sys.argv[2:])
    elif sub == "dismiss" and len(sys.argv) >= 3:
        cmd_dismiss(sys.argv[2])
    elif sub == "log" and len(sys.argv) >= 4:
        log_error(sys.argv[2], " ".join(sys.argv[3:]))
    elif sub == "errors":
        n = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 60
        cmd_errors(n)
    elif sub == "errors-rotate":
        cmd_errors_rotate(sys.argv[2:])
    elif sub == "errors-clear":
        cmd_errors_clear(show_toast_msg=False)
    elif sub == "clear-errors":
        cmd_clear_errors()
    else:
        print(
            "Usage: tmux-ai-engine.py [status|jump|json|inspect [session] [--lines N] [--json]|"
            "read <target> [lines]|audit [--json]|fleet [--remote] [--json]|track <event> [detail]|"
            "usage [days] [--json]|toast [--tone info|done|warn] [--prio N] <msg> [ms]|"
            "chief-notify [--tone T] [--prio N] <msg> [ms]|chief-read|"
            "report <done|blocked|need_input|progress> [--target T] [--stdin|<summary>]|"
            "verify <target> [--json]|patrol-check [--no-write] [--cooldown N]|"
            "proactive-pulse [--force] [--min-idle-min N] [--min-gap-min N] [--no-write]|"
            "wait-event [--timeout N] [--interval N] [--progress-interval N] [--no-mail]|"
            "mark-read|send|approve|cancel|dispatch <session> <window> <dir> <cli> [prompt]|"
            "capture <target> [lines]|dismiss <target>|log|errors|errors-rotate [--max-bytes N] [--force] [--path PATH]|errors-clear|clear-errors]",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
