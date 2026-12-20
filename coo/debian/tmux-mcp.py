#!/usr/bin/env python3
"""Minimal zero-dependency MCP stdio server for native tmux control in Antigravity CLI."""

import json
import os
import subprocess
import sys
from typing import Any

PROTECTED_CMDS = {"agy", "agy-safe", "claude", "codex"}
AI_ENGINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tmux-ai-engine.py")


def run_engine(args: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            [sys.executable, AI_ENGINE, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"engine not found: {AI_ENGINE}"
    except subprocess.TimeoutExpired:
        return 124, "", f"engine command timed out: {' '.join(args)}"


def run_tmux(args: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["tmux", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "tmux executable not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"tmux command timed out: {' '.join(args)}"


def current_pane_id() -> str:
    return os.environ.get("TMUX_PANE", "").strip()


def inspect_pane(target: str) -> tuple[dict[str, str] | None, str | None]:
    rc, out, err = run_tmux(
        [
            "display-message",
            "-p",
            "-t",
            target,
            "#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_id}\t#{pane_current_command}\t#{pane_current_path}",
        ]
    )
    if rc != 0:
        return None, (err.strip() or f"target not found: {target}")
    parts = out.rstrip("\n").split("\t")
    if len(parts) < 7:
        return None, f"unexpected tmux output for target {target}: {out!r}"
    return (
        {
            "session": parts[0],
            "window_index": parts[1],
            "window_name": parts[2],
            "pane_index": parts[3],
            "pane_id": parts[4],
            "command": parts[5],
            "cwd": parts[6],
        },
        None,
    )


def list_target_panes(target: str, kind: str) -> tuple[list[dict[str, str]] | None, str | None]:
    if kind == "pane":
        info, err = inspect_pane(target)
        if err or info is None:
            return None, err
        return [info], None
    rc, out, err = run_tmux(
        [
            "list-panes",
            "-t",
            target,
            "-F",
            "#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_id}\t#{pane_current_command}\t#{pane_current_path}",
        ]
    )
    if rc != 0:
        return None, (err.strip() or f"window not found: {target}")
    panes: list[dict[str, str]] = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 7:
            panes.append(
                {
                    "session": parts[0],
                    "window_index": parts[1],
                    "window_name": parts[2],
                    "pane_index": parts[3],
                    "pane_id": parts[4],
                    "command": parts[5],
                    "cwd": parts[6],
                }
            )
    return panes, None


def is_protected_pane(pane: dict[str, str]) -> bool:
    cur = current_pane_id()
    if cur and pane.get("pane_id") == cur:
        return True
    return pane.get("command", "") in PROTECTED_CMDS


def tool_status(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    session_filter = str(args.get("session") or "").strip()
    tmux_args = [
        "list-panes",
        "-a",
        "-F",
        "#{session_name}\t#{session_attached}\t#{window_index}\t#{window_name}\t#{window_active}\t#{pane_index}\t#{pane_id}\t#{pane_active}\t#{pane_current_command}\t#{pane_current_path}",
    ]
    if session_filter:
        tmux_args = [
            "list-panes",
            "-s",
            "-t",
            session_filter,
            "-F",
            "#{session_name}\t#{session_attached}\t#{window_index}\t#{window_name}\t#{window_active}\t#{pane_index}\t#{pane_id}\t#{pane_active}\t#{pane_current_command}\t#{pane_current_path}",
        ]
    rc, out, err = run_tmux(tmux_args)
    if rc != 0:
        return {"error": err.strip() or "failed to list tmux panes"}, True

    panes = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 10:
            continue
        if parts[0] == "chief-popup":
            continue
        panes.append(
            {
                "session": parts[0],
                "attached": parts[1] != "0",
                "window_index": int(parts[2]),
                "window_name": parts[3],
                "window_active": parts[4] == "1",
                "pane_index": int(parts[5]),
                "pane_id": parts[6],
                "pane_active": parts[7] == "1",
                "command": parts[8],
                "cwd": parts[9],
                "target": f"{parts[0]}:{parts[2]}.{parts[5]}",
            }
        )
    return {"current_pane": current_pane_id() or None, "panes": panes}, False


def tool_capture(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}, True
    lines = int(args.get("lines") or 100)
    lines = max(1, min(lines, 2000))

    info, err = inspect_pane(target)
    if err or info is None:
        return {"error": err}, True

    rc, out, cap_err = run_tmux(["capture-pane", "-p", "-J", "-t", target, "-S", f"-{lines}"])
    if rc != 0:
        return {"error": cap_err.strip() or f"failed to capture {target}"}, True
    return {"pane": info, "lines": lines, "content": out}, False


def tool_send(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    keys = args.get("keys")
    if not target:
        return {"error": "target is required"}, True
    if keys is None:
        return {"error": "keys is required"}, True
    keys_str = str(keys)
    literal = bool(args.get("literal", True))
    enter = bool(args.get("enter", literal))
    allow_agent = bool(args.get("allow_agent_pane", False))

    info, err = inspect_pane(target)
    if err or info is None:
        return {"error": err}, True

    if is_protected_pane(info) and not allow_agent:
        return (
            {
                "error": (
                    f"blocked: target pane {info['pane_id']} ({info['session']}:{info['window_index']}.{info['pane_index']}) "
                    f"is running protected agent '{info['command']}'. Pass allow_agent_pane=true only if explicitly intended."
                )
            },
            True,
        )

    if keys_str:
        send_args = ["send-keys", "-t", info["pane_id"]]
        if literal:
            send_args.append("-l")
        send_args.append(keys_str)
        rc, _, send_err = run_tmux(send_args)
        if rc != 0:
            return {"error": send_err.strip() or "send-keys failed"}, True

    if enter:
        rc, _, enter_err = run_tmux(["send-keys", "-t", info["pane_id"], "Enter"])
        if rc != 0:
            return {"error": enter_err.strip() or "failed to send Enter"}, True

    return {"sent": True, "pane": info, "literal": literal, "enter": enter}, False


def tool_new_window(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    session = str(args.get("session") or "").strip()
    name = str(args.get("name") or "").strip()
    cwd = str(args.get("cwd") or "").strip()
    command = str(args.get("command") or "").strip()
    focus = bool(args.get("focus", False))
    keep_open = bool(args.get("keep_open", True))

    tmux_args = ["new-window", "-P", "-F", "#{session_name}\t#{window_index}\t#{window_name}\t#{pane_id}"]
    if not focus:
        tmux_args.append("-d")
    if session:
        tmux_args.extend(["-t", f"{session}:"])
    if name:
        tmux_args.extend(["-n", name])
    if cwd:
        tmux_args.extend(["-c", cwd])
    if command:
        if keep_open:
            tmux_args.extend(["bash", "-lc", f"{command}; exec bash -l"])
        else:
            tmux_args.extend(["bash", "-lc", command])

    rc, out, err = run_tmux(tmux_args)
    if rc != 0:
        return {"error": err.strip() or "failed to create window"}, True
    parts = out.strip().split("\t")
    return (
        {
            "session": parts[0] if len(parts) > 0 else session,
            "window_index": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
            "window_name": parts[2] if len(parts) > 2 else name,
            "pane_id": parts[3] if len(parts) > 3 else None,
        },
        False,
    )


def tool_split_pane(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    direction = str(args.get("direction") or "horizontal").strip().lower()
    cwd = str(args.get("cwd") or "").strip()
    command = str(args.get("command") or "").strip()
    focus = bool(args.get("focus", False))
    keep_open = bool(args.get("keep_open", True))

    if direction not in ("horizontal", "vertical"):
        return {"error": "direction must be 'horizontal' or 'vertical'"}, True

    tmux_args = [
        "split-window",
        "-h" if direction == "horizontal" else "-v",
        "-P",
        "-F",
        "#{session_name}\t#{window_index}\t#{pane_index}\t#{pane_id}",
    ]
    if not focus:
        tmux_args.append("-d")
    if target:
        tmux_args.extend(["-t", target])
    if cwd:
        tmux_args.extend(["-c", cwd])
    if command:
        if keep_open:
            tmux_args.extend(["bash", "-lc", f"{command}; exec bash -l"])
        else:
            tmux_args.extend(["bash", "-lc", command])

    rc, out, err = run_tmux(tmux_args)
    if rc != 0:
        return {"error": err.strip() or "failed to split pane"}, True
    parts = out.strip().split("\t")
    return (
        {
            "session": parts[0] if len(parts) > 0 else None,
            "window_index": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
            "pane_index": int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None,
            "pane_id": parts[3] if len(parts) > 3 else None,
        },
        False,
    )


def tool_switch(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}, True

    rc, _, err = run_tmux(["switch-client", "-t", target])
    if rc != 0:
        # Fallback: select-window / select-pane if no active client
        rc2, _, err2 = run_tmux(["select-window", "-t", target])
        if rc2 != 0:
            return {"error": err.strip() or err2.strip() or f"failed to switch to {target}"}, True
    return {"switched": True, "target": target}, False


def tool_kill(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    kind = str(args.get("kind") or "pane").strip().lower()
    force = bool(args.get("force", False))
    if not target:
        return {"error": "target is required"}, True
    if kind not in ("pane", "window"):
        return {"error": "kind must be 'pane' or 'window'"}, True

    panes, err = list_target_panes(target, kind)
    if err or panes is None:
        return {"error": err}, True

    chief_page1 = [p for p in panes if p.get("session") == "assistant" and str(p.get("window_index")) == "1"]
    if chief_page1:
        return {"error": "REFUSED: Chief Page 1 (assistant:1) is permanent and cannot be closed."}, True

    protected = [p for p in panes if is_protected_pane(p)]
    if protected and not force:
        desc = ", ".join(f"{p['pane_id']}({p['command']})" for p in protected)
        return (
            {
                "error": (
                    f"blocked: target contains protected agent pane(s): {desc}. "
                    "Pass force=true only if the user explicitly asked to kill it."
                )
            },
            True,
        )

    cmd = "kill-pane" if kind == "pane" else "kill-window"
    rc, _, kill_err = run_tmux([cmd, "-t", target])
    if rc != 0:
        return {"error": kill_err.strip() or f"{cmd} failed"}, True
    return {"killed": True, "kind": kind, "target": target}, False


def tool_inspect(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    session = str(args.get("session") or "").strip()
    raw_lines = args.get("lines")
    if raw_lines is None:
        lines = 60 if session else 25
    else:
        try:
            lines = max(1, min(int(raw_lines), 2000))
        except (TypeError, ValueError):
            return {"error": "lines must be an integer"}, True
    cmd = ["inspect"]
    if session:
        cmd.append(session)
    cmd.extend(["--lines", str(lines), "--json"])
    rc, out, err = run_engine(cmd, timeout=10.0)
    if rc != 0:
        return {"error": err.strip() or out.strip() or f"inspect failed (rc={rc})"}, True
    try:
        return json.loads(out), False
    except json.JSONDecodeError:
        return {"output": out}, False


def tool_read(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}, True
    try:
        lines = max(1, min(int(args.get("lines") or 200), 2000))
    except (TypeError, ValueError):
        return {"error": "lines must be an integer"}, True
    rc, out, err = run_engine(["read", target, str(lines)], timeout=10.0)
    if rc != 0:
        return {"error": err.strip() or f"read failed for '{target}' (rc={rc})"}, True
    return {"target": target, "lines": lines, "content": out}, False


def tool_audit(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    rc, out, err = run_engine(["audit", "--json"], timeout=10.0)
    if rc != 0:
        return {"error": err.strip() or f"audit failed (rc={rc})"}, True
    try:
        return json.loads(out), False
    except json.JSONDecodeError:
        return {"output": out}, False


def tool_dispatch(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    session = str(args.get("session") or "").strip()
    window = str(args.get("window") or "").strip()
    directory = str(args.get("directory") or "").strip()
    cli = str(args.get("cli") or "").strip()
    prompt = str(args.get("prompt") or "")
    if not session or not window or not directory or not cli:
        return {"error": "session, window, directory, and cli are required"}, True
    cmd = ["dispatch", session, window, directory, cli]
    if prompt:
        cmd.append(prompt)
    rc, out, err = run_engine(cmd, timeout=10.0)
    if rc != 0:
        return {"error": err.strip() or f"dispatch failed (rc={rc})"}, True
    try:
        return json.loads(out), False
    except json.JSONDecodeError:
        return {"output": out}, False


def tool_dismiss(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}, True
    rc, out, err = run_engine(["dismiss", target], timeout=10.0)
    if rc != 0:
        return {"error": err.strip() or f"dismiss failed for '{target}' (rc={rc})", "code": rc}, True
    try:
        return json.loads(out), False
    except json.JSONDecodeError:
        return {"output": out}, False


def tool_fleet(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    remote = bool(args.get("remote", False))
    cmd = ["fleet", "--json"]
    if remote:
        cmd.append("--remote")
    rc, out, err = run_engine(cmd, timeout=12.0)
    if rc != 0:
        return {"error": err.strip() or f"fleet failed (rc={rc})"}, True
    try:
        return json.loads(out), False
    except json.JSONDecodeError:
        return {"output": out}, False


def tool_toast(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    message = str(args.get("message") or "").strip()
    if not message:
        return {"error": "message is required"}, True
    try:
        duration_ms = max(500, min(int(args.get("duration_ms") or 3500), 15000))
    except (TypeError, ValueError):
        return {"error": "duration_ms must be an integer"}, True
    rc, _, err = run_engine(["toast", message, str(duration_ms)], timeout=5.0)
    if rc != 0:
        return {"error": err.strip() or f"toast failed (rc={rc})"}, True
    return {"ok": True, "message": message, "duration_ms": duration_ms}, False


def tool_chief_notify(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    summary = str(args.get("summary") or "").strip()
    if not summary:
        return {"error": "summary is required"}, True
    try:
        duration_ms = max(500, min(int(args.get("duration_ms") or 3500), 15000))
    except (TypeError, ValueError):
        return {"error": "duration_ms must be an integer"}, True
    rc, _, err = run_engine(["chief-notify", summary, str(duration_ms)], timeout=5.0)
    if rc != 0:
        return {"error": err.strip() or f"chief-notify failed (rc={rc})"}, True
    return {"ok": True, "summary": summary, "duration_ms": duration_ms}, False


def tool_verify(args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    target = str(args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}, True
    as_json = bool(args.get("as_json", False))
    cmd = ["verify", target]
    if as_json:
        cmd.append("--json")
    rc, out, err = run_engine(cmd, timeout=12.0)
    if rc != 0:
        return {"error": err.strip() or f"verify failed for '{target}' (rc={rc})"}, True
    if as_json:
        try:
            return json.loads(out), False
        except json.JSONDecodeError:
            return {"target": target, "output": out}, False
    return {"ok": True, "target": target, "output": out}, False


TOOLS = [
    {
        "name": "tmux_status",
        "description": "List tmux sessions, windows, and panes with current commands, working directories, and active flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": {
                    "type": "string",
                    "description": "Optional session name to filter by (omit to list all sessions).",
                }
            },
        },
    },
    {
        "name": "tmux_capture",
        "description": "Capture recent terminal output from a tmux pane (e.g. 'hermes:2.1', 'hermes:shell', or '%29').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "tmux target pane or window (e.g. 'hermes:shell', 'hermes:2.1', '%29').",
                },
                "lines": {
                    "type": "integer",
                    "description": "Number of scrollback lines to capture (default 100, max 2000).",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "tmux_send",
        "description": "Send a command or keystrokes to a tmux pane. Blocks sending to active agent panes (agy/claude/codex) by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target pane (e.g. 'hermes:shell' or '%29')."},
                "keys": {"type": "string", "description": "Text or tmux key name (e.g. 'git status' or 'C-c')."},
                "literal": {
                    "type": "boolean",
                    "description": "Send keys literally (default true). Set false for special keys like 'C-c'.",
                },
                "enter": {
                    "type": "boolean",
                    "description": "Press Enter after sending keys (default true when literal=true, false otherwise).",
                },
                "allow_agent_pane": {
                    "type": "boolean",
                    "description": "Override safety guard for agent panes (default false).",
                },
            },
            "required": ["target", "keys"],
        },
    },
    {
        "name": "tmux_new_window",
        "description": "Create a new tmux window in a session, optionally running a command.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": {"type": "string", "description": "Target session name (optional if inside tmux)."},
                "name": {"type": "string", "description": "Window name."},
                "cwd": {"type": "string", "description": "Starting directory."},
                "command": {"type": "string", "description": "Optional command to run inside the new window."},
                "focus": {"type": "boolean", "description": "Switch focus to the new window (default false)."},
                "keep_open": {"type": "boolean", "description": "Keep bash open after command finishes (default true)."},
            },
        },
    },
    {
        "name": "tmux_split_pane",
        "description": "Split a tmux pane horizontally (side-by-side) or vertically (top/bottom).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target pane to split (optional)."},
                "direction": {
                    "type": "string",
                    "enum": ["horizontal", "vertical"],
                    "description": "Split direction: horizontal (side-by-side) or vertical (top/bottom).",
                },
                "cwd": {"type": "string", "description": "Starting directory."},
                "command": {"type": "string", "description": "Optional command to run in the new pane."},
                "focus": {"type": "boolean", "description": "Focus the new pane (default false)."},
                "keep_open": {"type": "boolean", "description": "Keep bash open after command finishes (default true)."},
            },
        },
    },
    {
        "name": "tmux_switch",
        "description": "Switch the active tmux client to a target session, window, or pane.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target session/window/pane (e.g. 'janenut' or 'hermes:2')."}
            },
            "required": ["target"],
        },
    },
    {
        "name": "tmux_kill",
        "description": "Kill a tmux pane or window. Blocks killing panes running agy/claude/codex unless force=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target pane or window."},
                "kind": {"type": "string", "enum": ["pane", "window"], "description": "Kill pane or window (default pane)."},
                "force": {"type": "boolean", "description": "Override safety guard for agent panes (default false)."},
            },
            "required": ["target"],
        },
    },
    {
        "name": "tmux_inspect",
        "description": "Inspect all non-chief-popup sessions/windows/panes (or a single session) with AI status, elapsed time, and cleaned latest lines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": {
                    "type": "string",
                    "description": "Optional session name to inspect (omit for all sessions).",
                },
                "lines": {
                    "type": "integer",
                    "description": "Substantive lines per pane (default 25 globally, 60 when session is specified; max 2000).",
                },
            },
        },
    },
    {
        "name": "tmux_read",
        "description": "Deep-read scrollback history of a single tmux pane with joined wrapped lines and compressed blank lines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target pane (e.g. 'assistant:1.1', 'livepilot:1.1', or '%33')."},
                "lines": {"type": "integer", "description": "Scrollback depth (default 200, max 2000)."},
            },
            "required": ["target"],
        },
    },
    {
        "name": "tmux_audit",
        "description": "Proactively audit all non-chief-popup tmux panes for WAITING, ERROR, DONE, and STALLED (>5m) conditions.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "tmux_dispatch",
        "description": "Dispatch a new worker window into a tmux session (auto-creates session if missing) running agy/claude/codex/gemini/shell.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": {"type": "string", "description": "Target session name (e.g. 'assistant', 'livepilot', 'janenut')."},
                "window": {"type": "string", "description": "New window name."},
                "directory": {"type": "string", "description": "Working directory path."},
                "cli": {"type": "string", "enum": ["agy", "claude", "codex", "gemini", "shell"], "description": "Worker CLI to launch."},
                "prompt": {"type": "string", "description": "Initial prompt or shell command."},
            },
            "required": ["session", "window", "directory", "cli", "prompt"],
        },
    },
    {
        "name": "tmux_dismiss",
        "description": "Dismiss (close) a finished worker window. Refuses to close Chief of Staff (assistant:1).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target window or pane to dismiss (e.g. 'assistant:2')."},
            },
            "required": ["target"],
        },
    },
    {
        "name": "tmux_fleet",
        "description": "Full local/remote fleet assessment: tmux audit, 6 local git repos, 5 local services, root disk, and optional read-only remote reachability + netlog summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "remote": {
                    "type": "boolean",
                    "description": "Include concurrent read-only remote host reachability probes and netlog 1-line status (default false).",
                },
            },
        },
    },
    {
        "name": "tmux_toast",
        "description": "Display a clean Catppuccin top-bar notification banner (tmux display-message) for key updates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {"type": "string", "description": "Short notification message (e.g. '✦ 任務已完成')."},
                "duration_ms": {"type": "integer", "description": "Display duration in milliseconds (default 3500, 500..15000)."},
            },
            "required": ["message"],
        },
    },
    {
        "name": "tmux_chief_notify",
        "description": "Send a centered top-bar Chief notification AND light the persistent '● Chief' unread lamp when the user is viewing another window.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "summary": {"type": "string", "description": "Concise 1-line summary (e.g. 'livepilot P0-P4 已完成部署')."},
                "duration_ms": {"type": "integer", "description": "Toast display duration in milliseconds (default 3500, 500..15000)."},
            },
            "required": ["summary"],
        },
    },
    {
        "name": "tmux_verify",
        "description": "One-click worker verification gate: pane status, git branch/unpushed/status/diff-stat/recent commits, latest inbox report, and last 12 cleaned output lines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target pane or window (e.g. 'livepilot:1.1', 'system:tmux', or '%45')."},
                "as_json": {
                    "type": "boolean",
                    "description": "Return structured JSON payload instead of concise plain text report (default false).",
                },
            },
            "required": ["target"],
        },
    },
]

DISPATCH = {
    "tmux_status": tool_status,
    "tmux_capture": tool_capture,
    "tmux_send": tool_send,
    "tmux_new_window": tool_new_window,
    "tmux_split_pane": tool_split_pane,
    "tmux_switch": tool_switch,
    "tmux_kill": tool_kill,
    "tmux_inspect": tool_inspect,
    "tmux_read": tool_read,
    "tmux_audit": tool_audit,
    "tmux_dispatch": tool_dispatch,
    "tmux_dismiss": tool_dismiss,
    "tmux_fleet": tool_fleet,
    "tmux_toast": tool_toast,
    "tmux_chief_notify": tool_chief_notify,
    "tmux_verify": tool_verify,
}


def write_msg(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle_request(req: dict[str, Any]) -> None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        proto = params.get("protocolVersion") or "2024-11-05"
        write_msg(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tmux", "version": "1.0.0"},
                },
            }
        )
        return

    if method == "notifications/initialized":
        return

    if method == "ping":
        if req_id is not None:
            write_msg({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return

    if method == "tools/list":
        write_msg({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        return

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        fn = DISPATCH.get(name)
        if fn is None:
            write_msg(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": f"unknown tool: {name}"})}],
                        "isError": True,
                    },
                }
            )
            return
        payload, is_error = fn(arguments)
        write_msg(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": is_error,
                },
            }
        )
        return

    if req_id is not None:
        write_msg(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        )


def main() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            write_msg(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            )
            continue
        if isinstance(req, dict):
            handle_request(req)


if __name__ == "__main__":
    main()
