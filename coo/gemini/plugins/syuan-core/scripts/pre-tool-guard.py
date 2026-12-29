#!/usr/bin/env python3
"""PreToolUse hook (agy + Claude Code + Codex CLI): fast, fail-open secret/path guard + reply-lint.

Supported contracts:
  - agy (`agy-customizations/docs/hooks.md`):
    Reads camelCase `toolCall: {name, args}` on stdin; exits 0 with
    `{"decision": "allow"}` or `{"decision": "deny", "reason": "..."}`.
  - Claude Code & Codex CLI `0.171.0` (`PreToolUse`):
    Reads snake_case `tool_name` (`Bash|exec_command|shell|shell_command|apply_patch|Read|Write|Edit|MultiEdit`)
    + `tool_input` (object or string for `apply_patch`) on stdin; on deny exits 0 with
    `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
    "permissionDecisionReason": "..."}}`; on allow exits 0 with empty stdout (preserves normal
    permission prompts and avoids Codex rejecting `permissionDecision: "allow"`).
  - Fails open on malformed input, unexpected errors, or missing optional tools so
    a hook issue never bricks an active session.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shlex
import subprocess
import sys

REPLY_LINT_BIN = pathlib.Path.home() / ".local/bin/reply-lint"
PROTECTED_PATHS_CONFIG = pathlib.Path.home() / ".config/pure/protected-paths.json"

SYSTEM_DIR_GUARD_EXEMPT = {
    "/",
    "/etc",
    "/etc/systemd",
    "/etc/systemd/system",
    "/usr",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
}
UNIT_SUFFIXES = (".service", ".timer", ".socket", ".path", ".mount", ".target", ".slice", ".scope", ".service.d")
FILE_MUTATOR_CMDS = {
    "rm",
    "mv",
    "chmod",
    "chown",
    "chgrp",
    "chattr",
    "setfacl",
    "tee",
    "truncate",
    "shred",
    "unlink",
    "install",
    "ln",
    "touch",
}
SYSTEMCTL_MUTATE_VERBS = {"disable", "stop", "mask", "edit", "revert", "kill", "set-property", "preset"}
SYSTEMCTL_VALUE_FLAGS = {"-H", "--host", "-M", "--machine", "-t", "--type", "--state", "--signal", "-s"}
SUDO_VALUE_FLAGS = {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--chroot", "--chdir", "--host", "--prompt"}
NFT_MUTATE_VERBS = {"delete", "flush", "destroy", "replace", "insert", "add", "create"}
INTERPRETER_CMDS = {"python", "python3", "perl", "ruby", "node"}
SAFE_REGEX_VERBS = {"pure-discord", "grep", "rg", "cat", "head", "tail", "echo", "printf"}
SAFE_GIT_SUBCMDS = {"log", "grep", "show"}
FIND_MUTATE_FLAGS = {"-delete", "-exec", "-execdir", "-ok", "-okdir"}
ENV_OVERRIDE_RE = re.compile(
    r"\b(?:PURE_DISCORD_STRICT_LINT|PURE_DISCORD_REPLY_LINT_BIN|PURE_BANNED_TERMS_FILE)\s*="
)
ENV_VALUE_FLAGS = {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0"}
BUSCTL_MUTATE_VERBS = {
    "StopUnit",
    "DisableUnit",
    "MaskUnit",
    "KillUnit",
    "RevertUnit",
    "SetUnitProperties",
    "DisableUnitFiles",
    "MaskUnitFiles",
}
SHELL_EXEC_SHORT_FLAG_RE = re.compile(r"^-[a-zA-Z]*c[a-zA-Z]*$")
QUOTE_SPLIT_RE = re.compile(r"""(?<=\S)(?:""|''|"([^"'\n\\]{1,32})"|'([^"'\n\\]{1,32})')(?=\S)""")
READ_CMDS = {
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "ls",
    "find",
    "stat",
    "grep",
    "rg",
    "awk",
    "sed",
    "file",
    "strings",
    "xxd",
    "hexdump",
    "od",
    "tar",
    "zip",
    "unzip",
    "ffprobe",
    "ffmpeg",
    "mpv",
    "vlc",
    "open",
    "xdg-open",
}
SCP_VALUE_FLAGS = {"-P", "-i", "-o", "-F", "-l", "-c", "-S", "-J", "-D"}
RSYNC_VALUE_FLAGS = {
    "-e",
    "--rsh",
    "--exclude",
    "--exclude-from",
    "--include",
    "--include-from",
    "--filter",
    "-f",
    "--log-file",
    "--chmod",
    "--bwlimit",
    "--port",
    "--password-file",
    "--backup-dir",
    "--suffix",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--files-from",
    "--max-size",
    "--min-size",
}
INTERPRETER_WRITE_RE = re.compile(
    r"(?:\bwrite\s*\(|\bwritelines\s*\(|\bwrite_text\s*\(|\bwrite_bytes\s*\(|"
    r"\bwriteFile(?:Sync)?\s*\(|\bappendFile(?:Sync)?\s*\(|"
    r"\bunlink(?:Sync)?\s*\(|\bremove\s*\(|\brm(?:Sync)?\s*\(|\brmdir(?:Sync)?\s*\(|"
    r"\bmkdir(?:Sync)?\s*\(|\brename(?:Sync)?\s*\(|\breplace\s*\(|\bcopyFile(?:Sync)?\s*\(|"
    r"\bsubprocess\b|\bos\.system\s*\(|\bos\.popen\s*\(|"
    r"\bshutil\.|\bchmod(?:Sync)?\s*\(|\bchown(?:Sync)?\s*\(|\bopen\s*\([^)]*['\"][wax+])"
)
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
REDIRECT_RE = re.compile(r"(?:^|[\s;&|()])(?:[0-9]*>>?|[0-9]*>\||&>)\s*(?!&[0-9-])(\"[^\"]+\"|'[^']+'|[^\s;&|()]+)")
SED_INPLACE_RE = re.compile(r"^-(?:[a-zA-Z]*i.*|-in-place(?:=.*)?)$")

# High-confidence credential/webhook literals only (never generic "token=" words).
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("discord_webhook", re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}")),
    ("discord_bot_token", re.compile(r"\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("sk_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
]

# Files allowed to contain regexes or synthetic placeholders.
SKIP_PATH_RE = re.compile(
    r"(?:pre-tool-guard\.py|check-worktree-isolation\.py|hygiene\.rs|pure-tasks\.py|ops-eval\.py|\.example$)"
)

VALUE_FLAGS = {
    "--reply-to",
    "--react",
    "--file",
    "--button",
    "--select",
    "--select-json",
    "--modal-json",
    "--modal-file",
    "--components-json",
    "--components-file",
    "--channel",
    "--mood",
    "--thread",
    "--color",
    "--title",
    "--image",
}
PYTHON_CMD_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
PYTHON_VALUE_FLAGS = {"-W", "-X", "--check-hash-based-pycs"}


def detect_schema(payload: dict) -> str:
    if isinstance(payload.get("toolCall"), dict):
        return "agy"
    if isinstance(payload.get("tool_name"), str) and isinstance(payload.get("tool_input"), (dict, str)):
        return "claude"
    return "agy"


def _command_value_to_str(val: object) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list) and all(isinstance(x, str) for x in val) and val:
        base = pathlib.Path(val[0]).name
        if base in ("sh", "bash", "dash", "zsh"):
            for idx, tok in enumerate(val[1:], 1):
                if tok in ("-c", "-lc") and idx + 1 < len(val):
                    return val[idx + 1]
        return shlex.join(val)
    return ""


def parse_apply_patch_sections(patch_text: str) -> list[tuple[str, list[str]]]:
    """Extract (target_path, added_lines) tuples from Codex `apply_patch` text."""
    sections: list[tuple[str, list[str]]] = []
    cur_path = ""
    cur_added: list[str] = []

    def flush() -> None:
        if cur_path:
            sections.append((cur_path, cur_added))

    for line in patch_text.splitlines():
        if line.startswith("*** Add File: "):
            flush()
            cur_path = line[len("*** Add File: ") :].strip()
            cur_added = []
        elif line.startswith("*** Update File: "):
            flush()
            cur_path = line[len("*** Update File: ") :].strip()
            cur_added = []
        elif line.startswith("*** Delete File: "):
            flush()
            del_path = line[len("*** Delete File: ") :].strip()
            if del_path:
                sections.append((del_path, []))
            cur_path = ""
            cur_added = []
        elif line.startswith("*** Move to: "):
            mv_path = line[len("*** Move to: ") :].strip()
            if mv_path:
                sections.append((mv_path, []))
        elif line.startswith("*** End Patch"):
            flush()
            cur_path = ""
            cur_added = []
        elif cur_path and line.startswith("+") and not line.startswith("+++"):
            cur_added.append(line[1:])
    flush()
    return sections


def normalize_tool_call(payload: dict) -> tuple[str, dict] | None:
    tc = payload.get("toolCall")
    if isinstance(tc, dict):
        name = str(tc.get("name") or "")
        args = tc.get("args")
        return (name, args) if isinstance(args, dict) else None

    tool_name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if isinstance(tool_name, str) and isinstance(tool_input, str):
        if tool_name == "apply_patch":
            return "apply_patch", {"Patch": tool_input}
        return None
    if isinstance(tool_name, str) and isinstance(tool_input, dict):
        if tool_name == "Bash":
            return "run_command", {"CommandLine": _command_value_to_str(tool_input.get("command"))}
        if tool_name in ("exec_command", "shell", "shell_command"):
            cmd = tool_input.get("cmd") if "cmd" in tool_input else tool_input.get("command")
            return "run_command", {"CommandLine": _command_value_to_str(cmd)}
        if tool_name == "apply_patch":
            raw_patch = tool_input.get("input") or tool_input.get("patch") or ""
            return "apply_patch", {"Patch": raw_patch if isinstance(raw_patch, str) else ""}
        if tool_name == "Read":
            return "read_file", {"Path": str(tool_input.get("file_path") or "")}
        if tool_name == "Write":
            return "write_file", {
                "Path": str(tool_input.get("file_path") or ""),
                "Content": str(tool_input.get("content") or ""),
            }
        if tool_name == "Edit":
            return "edit_file", {
                "Path": str(tool_input.get("file_path") or ""),
                "Replacement": str(tool_input.get("new_string") or ""),
            }
        if tool_name == "MultiEdit":
            raw_edits = tool_input.get("edits")
            edits = (
                [{"Replacement": str(ed.get("new_string") or "")} for ed in raw_edits if isinstance(ed, dict)]
                if isinstance(raw_edits, list)
                else []
            )
            return "edit_file", {
                "Path": str(tool_input.get("file_path") or ""),
                "Edits": edits,
            }
    return None


def emit(decision: str, reason: str = "", schema: str = "agy") -> int:
    if schema == "claude":
        if decision == "deny":
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
            sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        return 0
    payload: dict[str, str] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return 0


def _norm_path(raw: str, cwd: str = "") -> str:
    expanded = os.path.expanduser(raw.strip())
    if cwd and not os.path.isabs(expanded):
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded)


def _normalize_quote_splits(seg: str) -> str:
    """Collapse simple shell quote-splits like `pk\"ill\"` or `lp'-'open` for regex matching."""
    prev = seg
    for _ in range(4):
        nxt = QUOTE_SPLIT_RE.sub(lambda m: m.group(1) if m.group(1) is not None else (m.group(2) or ""), prev)
        if nxt == prev:
            break
        prev = nxt
    # Also handle word-boundary quote splitting like `pk"ill"` at end of token (`"ill"` followed by space)
    nxt = re.sub(r"""([A-Za-z0-9_/-])["']([A-Za-z0-9_/-]+)["']""", r"\1\2", prev)
    return nxt


def load_protected_rules_checked(
    config_path: pathlib.Path | None = None,
) -> tuple[list[dict], list[str], list[str]]:
    cfg_path = PROTECTED_PATHS_CONFIG if config_path is None else config_path
    try:
        os.lstat(cfg_path)
    except FileNotFoundError:
        return [], [], []
    except OSError as exc:
        return [], [f"{cfg_path}: {exc}"], []
    if not cfg_path.is_file():
        return [], [f"{cfg_path} is not a regular file"], []
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], [f"{cfg_path}: {exc}"], []
    if isinstance(data, dict):
        if "rules" in data and not isinstance(data["rules"], list):
            return [], [f"{cfg_path}: 'rules' must be a list"], []
        raw_rules = data.get("rules", [])
    elif isinstance(data, list):
        raw_rules = data
    else:
        return [], [f"{cfg_path}: root JSON value must be an object or list"], []
    rules: list[dict] = []
    config_errors: list[str] = []
    regex_errors: list[str] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            config_errors.append(f"{cfg_path}: rule[{idx}] must be an object")
            continue
        item_schema_err = False
        for field in ("paths", "path_prefixes", "units", "nft_tables"):
            val = item.get(field)
            if val is not None and (not isinstance(val, list) or not all(isinstance(x, str) for x in val)):
                config_errors.append(f"{cfg_path}: rule[{idx}].{field} must be a list of strings")
                item_schema_err = True
        if "block_reads" in item and not isinstance(item["block_reads"], bool):
            config_errors.append(f"{cfg_path}: rule[{idx}].block_reads must be a boolean")
            item_schema_err = True
        reason = str(item.get("reason") or "protected resource").strip()
        raw_paths = item.get("paths")
        raw_prefixes = item.get("path_prefixes")
        raw_units = item.get("units")
        raw_nft = item.get("nft_tables")
        paths = (
            [_norm_path(p) for p in raw_paths if isinstance(p, str) and p.strip()]
            if isinstance(raw_paths, list)
            else []
        )
        path_prefixes = (
            [_norm_path(p) for p in raw_prefixes if isinstance(p, str) and p.strip()]
            if isinstance(raw_prefixes, list)
            else []
        )
        block_reads = item.get("block_reads") is True
        units = (
            [u.strip() for u in raw_units if isinstance(u, str) and u.strip()]
            if isinstance(raw_units, list)
            else []
        )
        nft_tables = (
            [t.strip() for t in raw_nft if isinstance(t, str) and t.strip()]
            if isinstance(raw_nft, list)
            else []
        )
        raw_regexes = item.get("blocked_bash_regexes")
        blocked_bash_regexes: list[tuple[str, re.Pattern[str]]] = []
        if raw_regexes is not None:
            if not isinstance(raw_regexes, list):
                config_errors.append(f"{cfg_path}: rule[{idx}].blocked_bash_regexes must be a list")
                item_schema_err = True
            else:
                for rx_idx, raw_rx in enumerate(raw_regexes):
                    if not isinstance(raw_rx, str):
                        regex_errors.append(
                            f"rule[{idx}].blocked_bash_regexes[{rx_idx}] ({reason}) is not a string"
                        )
                        continue
                    if not raw_rx.strip():
                        continue
                    try:
                        blocked_bash_regexes.append((raw_rx, re.compile(raw_rx)))
                    except (re.error, OverflowError) as exc:
                        regex_errors.append(
                            f"invalid regex in rule[{idx}] ({reason}): {exc}"
                        )
        if not item_schema_err and (paths or path_prefixes or units or nft_tables or blocked_bash_regexes):
            rules.append(
                {
                    "paths": paths,
                    "path_prefixes": path_prefixes,
                    "block_reads": block_reads,
                    "units": units,
                    "nft_tables": nft_tables,
                    "blocked_bash_regexes": blocked_bash_regexes,
                    "reason": reason,
                }
            )
    return rules, config_errors, regex_errors


def load_protected_rules(config_path: pathlib.Path | None = None) -> list[dict]:
    rules, _, _ = load_protected_rules_checked(config_path)
    return rules


def _is_under_prefix(norm: str, real: str, prefix: str) -> bool:
    pfx_norm = prefix.rstrip("/")
    pfx_real = os.path.realpath(prefix).rstrip("/")
    if not pfx_norm:
        return False
    return (
        norm == pfx_norm
        or norm.startswith(pfx_norm + "/")
        or real == pfx_real
        or real.startswith(pfx_real + "/")
    )


def _match_protected_path(
    candidate: str,
    rules: list[dict],
    allow_parent_dir: bool = False,
    is_read: bool = False,
    cwd: str = "",
) -> tuple[str, str] | None:
    if not candidate or candidate.startswith("-"):
        return None
    norm = _norm_path(candidate, cwd=cwd)
    real = os.path.realpath(norm) if norm.startswith("/") else norm
    for rule in rules:
        if is_read and not rule.get("block_reads", False):
            continue
        for pp in rule["paths"]:
            pp_real = os.path.realpath(pp)
            if norm == pp or real == pp_real:
                return pp, rule["reason"]
            if allow_parent_dir and norm not in SYSTEM_DIR_GUARD_EXEMPT:
                prefix = norm.rstrip("/") + "/"
                if pp.startswith(prefix) or pp_real.startswith(real.rstrip("/") + "/"):
                    return pp, rule["reason"]
        for pfx in rule.get("path_prefixes", []):
            if _is_under_prefix(norm, real, pfx):
                return pfx, rule["reason"]
            if allow_parent_dir and norm not in SYSTEM_DIR_GUARD_EXEMPT:
                pfx_norm = pfx.rstrip("/")
                pfx_real = os.path.realpath(pfx).rstrip("/")
                parent_n = norm.rstrip("/") + "/"
                parent_r = real.rstrip("/") + "/"
                if pfx_norm.startswith(parent_n) or pfx_real.startswith(parent_r):
                    return pfx, rule["reason"]
    return None


def _is_remote_spec(arg: str) -> bool:
    if not arg or arg.startswith(("/", "./", "../")):
        return False
    colon = arg.find(":")
    if colon <= 0:
        return False
    slash = arg.find("/")
    return slash == -1 or colon < slash


def _extract_transfer_paths(args: list[str], value_flags: set[str]) -> tuple[list[str], str | None]:
    positionals: list[str] = []
    i = 0
    while i < len(args):
        t = args[i]
        if t == "--":
            positionals.extend(args[i + 1 :])
            break
        if t in value_flags and i + 1 < len(args):
            i += 2
            continue
        if any(t.startswith(f + "=") for f in value_flags):
            i += 1
            continue
        if t.startswith("-"):
            i += 1
            continue
        positionals.append(t)
        i += 1
    if len(positionals) < 2:
        return positionals, None
    return positionals[:-1], positionals[-1]


def _unit_matches(candidate: str, protected_unit: str) -> bool:
    c = candidate.strip()
    p = protected_unit.strip()
    if c == p:
        return True
    if any(p.endswith(sfx) for sfx in UNIT_SUFFIXES):
        return False
    return any(c == p + sfx for sfx in UNIT_SUFFIXES)


def _match_protected_unit(candidate: str, rules: list[dict]) -> tuple[str, str] | None:
    for rule in rules:
        for pu in rule["units"]:
            if _unit_matches(candidate, pu):
                return pu, rule["reason"]
    return None


def _split_shell_segments(cmd: str) -> list[str]:
    segs: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_sq:
            cur.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch in (";", "\n"):
            seg = "".join(cur).strip()
            if seg:
                segs.append(seg)
            cur = []
            i += 1
            continue
        if ch in ("&", "|"):
            seg = "".join(cur).strip()
            if seg:
                segs.append(seg)
            cur = []
            if i + 1 < n and cmd[i + 1] == ch:
                i += 2
            else:
                i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        segs.append(tail)
    return segs


def _scan_balanced_paren(cmd: str, open_idx: int) -> tuple[str, int, bool]:
    """Return (inner_text, next_idx_after_close, balanced) starting at '(' index `open_idx`."""
    depth = 1
    in_sq = False
    in_ansi_sq = False
    in_dq = False
    i = open_idx + 1
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_ansi_sq:
            # Why: inside bash ANSI-C `$'...'`, backslash escapes work (`\'` stays open, `\\'` closes).
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_ansi_sq = False
            i += 1
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            elif ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                _, nxt, ok = _scan_balanced_paren(cmd, i + 1)
                if not ok:
                    return cmd[open_idx + 1 :], n, False
                i = nxt
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            in_ansi_sq = True
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return cmd[open_idx + 1 : i], i + 1, True
        i += 1
    return cmd[open_idx + 1 :], n, False


def _extract_nested_shells(cmd: str) -> tuple[list[str], bool]:
    """Extract executable `$(...)`, backtick, `<(...)`/`>(...)`, and subshell `(...)` bodies.

    Why: SAFE_REGEX_VERBS (e.g. `echo`, `pure-discord`, `grep`) must never blind the guard
    to commands that actually execute inside substitutions or subshells (Round-1 P0 regression).
    """
    found: list[str] = []
    unbalanced = False
    in_sq = False
    in_ansi_sq = False
    in_dq = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_ansi_sq:
            # Why: track ANSI-C `$'...'` separately from `'...'` so `\'` does not desync quoting.
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_ansi_sq = False
            i += 1
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'" and not in_dq:
            in_ansi_sq = True
            i += 2
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = True
            i += 1
            continue
        # Command substitution `$(...)` executes both unquoted and inside double quotes.
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            inner, nxt, ok = _scan_balanced_paren(cmd, i + 1)
            if not ok:
                unbalanced = True
            if inner.strip():
                found.append(inner)
            i = nxt
            continue
        # Backtick substitution `` `...` `` executes both unquoted and inside double quotes.
        if ch == "`":
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n:
                if cmd[j] == "\\" and j + 1 < n and cmd[j + 1] in ("`", "\\", "$"):
                    buf.append(cmd[j + 1])
                    j += 2
                    continue
                if cmd[j] == "`":
                    closed = True
                    j += 1
                    break
                buf.append(cmd[j])
                j += 1
            if not closed:
                unbalanced = True
            inner = "".join(buf)
            if inner.strip():
                found.append(inner)
            i = j
            continue
        # Process substitution `<(...)`/`>(...)` and command-position subshell `(...)` (unquoted only).
        if not in_dq:
            if ch in ("<", ">") and i + 1 < n and cmd[i + 1] == "(":
                inner, nxt, ok = _scan_balanced_paren(cmd, i + 1)
                if not ok:
                    unbalanced = True
                if inner.strip():
                    found.append(inner)
                i = nxt
                continue
            if ch == "(":
                prev = cmd[i - 1] if i > 0 else ""
                if i == 0 or prev.isspace() or prev in (";", "&", "|", "("):
                    inner, nxt, ok = _scan_balanced_paren(cmd, i)
                    if not ok:
                        unbalanced = True
                    if inner.strip():
                        found.append(inner)
                    i = nxt
                    continue
        i += 1
    # Why: unbalanced quotes must fail closed so SAFE_REGEX_VERBS cannot skip blocked_bash_regexes.
    if in_sq or in_dq or in_ansi_sq:
        unbalanced = True
    return found, unbalanced


def _strip_cmd_wrappers_ex(tokens: list[str], cwd: str = "") -> tuple[list[str], bool, str, list[str]]:
    i = 0
    saw_xargs = False
    cur_cwd = cwd
    extra_cmds: list[str] = []
    while i < len(tokens):
        t = tokens[i]
        if ENV_ASSIGN_RE.match(t):
            i += 1
            continue
        base = pathlib.Path(t).name
        if base == "sudo":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] == "--":
                    i += 1
                    break
                if tokens[i] in SUDO_VALUE_FLAGS:
                    i += 2
                else:
                    i += 1
            continue
        if base == "env":
            # Why: consume value-taking flags so `env -u PATH rm ...` or `env -C /etc rm ...` cannot hide the mutator.
            i += 1
            while i < len(tokens) and (tokens[i].startswith("-") or ENV_ASSIGN_RE.match(tokens[i])):
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok in ENV_VALUE_FLAGS and i + 1 < len(tokens):
                    val = tokens[i + 1]
                    if tok in ("-C", "--chdir"):
                        cur_cwd = _norm_path(val, cwd=cur_cwd)
                    elif tok in ("-S", "--split-string"):
                        extra_cmds.append(val)
                    i += 2
                    continue
                if tok.startswith("--chdir="):
                    cur_cwd = _norm_path(tok.split("=", 1)[1], cwd=cur_cwd)
                    i += 1
                    continue
                if tok.startswith("--split-string="):
                    extra_cmds.append(tok.split("=", 1)[1])
                    i += 1
                    continue
                if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
                    # Why: GNU env accepts attached short flags (`-S"cmd"`, `-C/dir`, `-uVAR`, `-iS"cmd"`).
                    j = 1
                    handled = False
                    while j < len(tok):
                        fc = tok[j]
                        if fc in ("u", "C", "S", "a"):
                            rest = tok[j + 1 :]
                            if not rest and i + 1 < len(tokens):
                                val = tokens[i + 1]
                                i += 2
                            else:
                                val = rest
                                i += 1
                            if fc == "C" and val:
                                cur_cwd = _norm_path(val, cwd=cur_cwd)
                            elif fc == "S" and val:
                                extra_cmds.append(val)
                            handled = True
                            break
                        j += 1
                    if handled:
                        continue
                i += 1
            continue
        if base in ("command", "exec", "nohup", "setsid"):
            i += 1
            while i < len(tokens) and (tokens[i].startswith("-") or ENV_ASSIGN_RE.match(tokens[i])):
                if tokens[i] == "--":
                    i += 1
                    break
                i += 1
            continue
        if base == "nice":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] == "--":
                    i += 1
                    break
                if tokens[i] in ("-n", "--adjustment"):
                    i += 2
                else:
                    i += 1
            continue
        if base == "ionice":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] == "--":
                    i += 1
                    break
                if tokens[i] in ("-c", "-n", "-p", "-P", "-u", "--class", "--classdata"):
                    i += 2
                else:
                    i += 1
            continue
        if base == "time":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] == "--":
                    i += 1
                    break
                if tokens[i] in ("-f", "-o", "--format", "--output"):
                    i += 2
                else:
                    i += 1
            continue
        if base == "strace":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] == "--":
                    i += 1
                    break
                if tokens[i] in ("-e", "-o", "-p", "-s", "-u", "-E", "--trace", "--output", "--attach", "--string-limit", "--user", "--env"):
                    i += 2
                else:
                    i += 1
            continue
        if base == "xargs":
            saw_xargs = True
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] == "--":
                    i += 1
                    break
                if tokens[i] in ("-I", "-i", "-n", "-P", "-L", "-d", "-E", "-e", "-a", "-s", "--replace", "--max-args", "--max-procs", "--max-lines", "--delimiter", "--eof", "--arg-file", "--max-chars"):
                    i += 2
                else:
                    i += 1
            continue
        if base == "timeout" and i + 1 < len(tokens):
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] in ("-k", "-s", "--kill-after", "--signal"):
                    i += 2
                else:
                    i += 1
            if i < len(tokens):
                i += 1
            continue
        break
    return tokens[i:], saw_xargs, cur_cwd, extra_cmds


def _strip_cmd_wrappers_info(tokens: list[str]) -> tuple[list[str], bool]:
    stripped, saw_xargs, _, _ = _strip_cmd_wrappers_ex(tokens)
    return stripped, saw_xargs


def _strip_cmd_wrappers(tokens: list[str]) -> list[str]:
    stripped, _ = _strip_cmd_wrappers_info(tokens)
    return stripped


def _check_blocked_bash_regexes(seg: str, rules: list[dict]) -> str | None:
    norm_seg = _normalize_quote_splits(seg)
    for rule in rules:
        for raw_rx, compiled in rule.get("blocked_bash_regexes", []):
            if compiled.search(seg) or (norm_seg != seg and compiled.search(norm_seg)):
                return f"blocked command matching /{raw_rx}/: {rule['reason']}"
    return None


def _split_shell_segments_with_ops(cmd: str) -> list[tuple[str, str]]:
    segs: list[tuple[str, str]] = []
    cur: list[str] = []
    in_sq = False
    in_ansi_sq = False
    in_dq = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_ansi_sq:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(cmd[i + 1])
                i += 2
                continue
            if ch == "'":
                in_ansi_sq = False
            i += 1
            continue
        if in_sq:
            cur.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(cmd[i + 1])
            i += 2
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            in_ansi_sq = True
            cur.append(ch)
            cur.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch in (";", "\n"):
            seg = "".join(cur).strip()
            if seg:
                segs.append((seg, ";"))
            cur = []
            i += 1
            continue
        if ch in ("&", "|"):
            op = ch * 2 if (i + 1 < n and cmd[i + 1] == ch) else ch
            seg = "".join(cur).strip()
            if seg:
                segs.append((seg, op))
            cur = []
            i += len(op)
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        segs.append((tail, ""))
    return segs


def _extract_herestring_and_strip(seg: str) -> tuple[str | None, str]:
    """Extract first unquoted `<<<` payload and return `(payload, seg_without_herestring)`.

    Why: stripping `<<<...` also fixes attached forms like `bash<<<"cmd"` where `shlex.split`
    would otherwise merge `bash` and the payload into a single unknown command token.
    """
    in_sq = False
    in_ansi_sq = False
    in_dq = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_ansi_sq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_ansi_sq = False
            i += 1
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and seg[i + 1] == "'":
            in_ansi_sq = True
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if seg.startswith("<<<", i):
            j = i + 3
            while j < n and seg[j] in (" ", "\t"):
                j += 1
            if j >= n:
                return None, seg
            buf: list[str] = []
            if seg.startswith("$'", j):
                j += 2
                while j < n:
                    if seg[j] == "\\" and j + 1 < n:
                        esc = seg[j + 1]
                        if esc == "n":
                            buf.append("\n")
                        elif esc == "t":
                            buf.append("\t")
                        else:
                            buf.append(esc)
                        j += 2
                        continue
                    if seg[j] == "'":
                        j += 1
                        break
                    buf.append(seg[j])
                    j += 1
            elif seg[j] == "'":
                j += 1
                while j < n and seg[j] != "'":
                    buf.append(seg[j])
                    j += 1
                if j < n:
                    j += 1
            elif seg[j] == '"':
                j += 1
                while j < n:
                    if seg[j] == "\\" and j + 1 < n and seg[j + 1] in ('"', "\\", "$", "`"):
                        buf.append(seg[j + 1])
                        j += 2
                        continue
                    if seg[j] == '"':
                        j += 1
                        break
                    buf.append(seg[j])
                    j += 1
            else:
                while j < n and not seg[j].isspace() and seg[j] not in (";", "&", "|"):
                    buf.append(seg[j])
                    j += 1
            stripped = (seg[:i] + " " + seg[j:]).strip()
            payload = "".join(buf)
            return (payload if payload else None), stripped
        i += 1
    return None, seg


def _extract_shell_pipe_payload(stmt: str) -> str | None:
    """Extract executable shell text emitted by `echo` or `printf` before `| sh/bash`."""
    try:
        tokens = shlex.split(stmt)
    except ValueError:
        return None
    tokens = _strip_cmd_wrappers(tokens)
    if not tokens:
        return None
    verb = pathlib.Path(tokens[0]).name
    if verb == "echo":
        args = tokens[1:]
        while args and args[0] in ("-n", "-e", "-E"):
            args = args[1:]
        return " ".join(args) if args else None
    if verb == "printf" and len(tokens) >= 2:
        fmt = tokens[1].replace("%%", "%").replace("\\n", "\n").replace("\\t", "\t")
        extra = tokens[2:]
        if not extra:
            return fmt
        if "%s" in fmt:
            # Substitute `%s` slots sequentially so `printf '%s' 'rm -f ...' | sh` starts with `rm`.
            idx = 0
            def _sub(_m: re.Match[str]) -> str:
                nonlocal idx
                if idx < len(extra):
                    val = extra[idx]
                    idx += 1
                    return val
                return ""
            out = re.sub(r"%s", _sub, fmt)
            if idx < len(extra):
                out += " " + " ".join(extra[idx:])
            return out
        return fmt + " " + " ".join(extra)
    return None


def _check_segment_protected(
    seg: str,
    rules: list[dict],
    depth: int = 0,
    cwd: str = "",
    prev_piped_seg: str = "",
) -> tuple[str | None, str]:
    if depth > 2:
        return "blocked nested shell command exceeding max depth (2): fail-closed", cwd

    # Always block explicit runtime reply-lint disable/override env vars.
    if ENV_OVERRIDE_RE.search(seg):
        return (
            "blocked PURE_DISCORD_STRICT_LINT / PURE_DISCORD_REPLY_LINT_BIN / PURE_BANNED_TERMS_FILE override: embedded strict reply-lint cannot be disabled",
            cwd,
        )

    # Recursively inspect command/process substitutions and subshells before any SAFE_REGEX_VERBS exemption.
    nested_shells, unbalanced_subst = _extract_nested_shells(seg)
    for inner_cmd in nested_shells:
        nested_reason = check_protected_command(inner_cmd, rules, depth=depth + 1, cwd=cwd)
        if nested_reason:
            return nested_reason, cwd

    # 1. Shell output redirection targets (`>`, `>>`, `>|`, `&>`, `1>`)
    for m in REDIRECT_RE.finditer(seg):
        raw_target = m.group(1)
        if len(raw_target) >= 2 and raw_target[0] == raw_target[-1] and raw_target[0] in ("'", '"'):
            raw_target = raw_target[1:-1]
        hit = _match_protected_path(raw_target, rules, allow_parent_dir=False, cwd=cwd)
        if hit:
            return f"blocked redirect write to protected path {hit[0]}: {hit[1]}", cwd

    herestring_payload, seg_for_tokens = _extract_herestring_and_strip(seg)
    try:
        raw_tokens = shlex.split(seg_for_tokens)
    except ValueError:
        raw_tokens = seg_for_tokens.split()
    # Strip subshell boundary parens so tokens like `(cd` or `foo)` still match their real verbs/paths.
    cleaned_tokens = []
    for tok in raw_tokens:
        t = tok.lstrip("(") if tok.startswith("(") else tok
        t = t.rstrip(")") if t.endswith(")") and "(" not in t else t
        if t:
            cleaned_tokens.append(t)
    tokens, saw_xargs, cwd, extra_cmds = _strip_cmd_wrappers_ex(cleaned_tokens, cwd=cwd)
    for ec in extra_cmds:
        ec_reason = check_protected_command(ec, rules, depth=depth + 1, cwd=cwd)
        if ec_reason:
            return ec_reason, cwd
    if not tokens:
        rx_hit = _check_blocked_bash_regexes(seg, rules)
        return rx_hit, cwd
    cmd_name = pathlib.Path(tokens[0]).name
    args = tokens[1:]

    # Track `cd <dir>` and `pushd <dir>` across chained shell segments.
    if cmd_name in ("cd", "pushd"):
        dest = ""
        for a in args:
            if a == "--" or a.startswith("-") or (cmd_name == "pushd" and re.fullmatch(r"[+-]\d+", a)):
                continue
            dest = a
            break
        if dest:
            cwd = _norm_path(dest, cwd=cwd)
        return None, cwd

    # 0. Data-driven blocked_bash_regexes: skip ONLY for pure passive verbs with zero dynamic substitutions.
    is_safe_verb = (
        not nested_shells
        and not unbalanced_subst
        and (
            cmd_name in SAFE_REGEX_VERBS
            or (cmd_name == "git" and len(args) > 0 and args[0] in SAFE_GIT_SUBCMDS)
        )
    )
    if not is_safe_verb:
        rx_hit = _check_blocked_bash_regexes(seg, rules)
        if rx_hit:
            return rx_hit, cwd

    # Check piped `xargs <mutator>` against protected paths mentioned in the prior segment.
    if saw_xargs and prev_piped_seg and cmd_name in (FILE_MUTATOR_CMDS | {"cp", "sed", "perl", "dd"}):
        try:
            piped_tokens = shlex.split(prev_piped_seg)
        except ValueError:
            piped_tokens = prev_piped_seg.split()
        for pt in piped_tokens[1:]:
            if pt.startswith("-"):
                continue
            hit = _match_protected_path(pt, rules, allow_parent_dir=cmd_name in ("rm", "mv", "chmod", "chown", "chgrp", "chattr"), cwd=cwd)
            if hit:
                return f"blocked `xargs {cmd_name}` on protected path {hit[0]}: {hit[1]}", cwd

    # 2. Nested shell (`sh -c`, `bash -lc`, `bash -ec`, `sh -xc`, etc.), `<<<` here-string, and piped `| sh`
    if cmd_name in ("sh", "bash", "dash", "zsh"):
        for idx, tok in enumerate(args):
            if SHELL_EXEC_SHORT_FLAG_RE.match(tok) and idx + 1 < len(args):
                nested = check_protected_command(args[idx + 1], rules, depth=depth + 1, cwd=cwd)
                if nested:
                    return nested, cwd
        if herestring_payload:
            hs_reason = check_protected_command(herestring_payload, rules, depth=depth + 1, cwd=cwd)
            if hs_reason:
                return hs_reason, cwd
        if prev_piped_seg:
            piped_payload = _extract_shell_pipe_payload(prev_piped_seg)
            if piped_payload:
                pipe_reason = check_protected_command(piped_payload, rules, depth=depth + 1, cwd=cwd)
                if pipe_reason:
                    return pipe_reason, cwd
            rx_hit = _check_blocked_bash_regexes(prev_piped_seg, rules)
            if rx_hit:
                return rx_hit, cwd
        return None, cwd

    # 3. systemctl mutations
    if cmd_name == "systemctl":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] == "--":
                i += 1
                break
            if args[i] in SYSTEMCTL_VALUE_FLAGS:
                i += 2
            else:
                i += 1
        if i < len(args) and args[i] in SYSTEMCTL_MUTATE_VERBS:
            verb = args[i]
            for unit_arg in args[i + 1 :]:
                if unit_arg.startswith("-"):
                    continue
                hit = _match_protected_unit(unit_arg, rules)
                if hit:
                    return f"blocked `systemctl {verb}` on protected unit {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 3b. busctl systemd manager unit mutations (equivalent to systemctl stop/disable/mask)
    if cmd_name == "busctl":
        mutate_verb = next((a for a in args if a in BUSCTL_MUTATE_VERBS), None)
        if mutate_verb:
            v_idx = args.index(mutate_verb)
            for tok in args[v_idx + 1 :]:
                if tok.startswith("-"):
                    continue
                hit = _match_protected_unit(tok, rules)
                if hit:
                    return f"blocked `busctl {mutate_verb}` on protected unit {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 4. nftables mutations (incl. `nft -f` / `nft --file=<path>` / `nft -i` whenever any nft_tables rule exists)
    if cmd_name == "nft":
        has_batch_or_interactive = False
        i = 0
        while i < len(args) and args[i].startswith("-"):
            tok = args[i]
            if tok == "--":
                i += 1
                break
            if tok.startswith("--file="):
                has_batch_or_interactive = True
                i += 1
                continue
            if tok in ("-f", "--file", "-i", "--interactive") or (
                len(tok) > 1 and tok.startswith("-") and not tok.startswith("--") and ("f" in tok[1:] or "i" in tok[1:])
            ):
                has_batch_or_interactive = True
                if tok in ("-f", "--file"):
                    i += 2
                else:
                    i += 1
                continue
            if tok in ("-I", "--includepath", "-D", "--define"):
                i += 2
            else:
                i += 1
        if has_batch_or_interactive:
            for rule in rules:
                if rule["nft_tables"]:
                    return (
                        f"blocked `nft -f/-i` batch/interactive command while protected table {rule['nft_tables'][0]} is locked: {rule['reason']}",
                        cwd,
                    )
        if i < len(args) and args[i] in NFT_MUTATE_VERBS:
            verb = args[i]
            rest = " ".join(args[i + 1 :])
            if verb == "flush" and re.search(r"\bruleset\b", rest):
                for rule in rules:
                    if rule["nft_tables"]:
                        return f"blocked `nft flush ruleset` affecting protected table {rule['nft_tables'][0]}: {rule['reason']}", cwd
            for rule in rules:
                for tbl in rule["nft_tables"]:
                    if re.search(rf"\b{re.escape(tbl)}\b", rest):
                        return f"blocked `nft {verb}` on protected table {tbl}: {rule['reason']}", cwd
        return None, cwd

    # 4b. `find` with mutating flags (`-delete`, `-exec`, `-execdir`, `-ok`, `-okdir`) under protected paths
    if cmd_name == "find" and any(a in FIND_MUTATE_FLAGS for a in args):
        for a in args:
            if a == "--" or a.startswith("-") or a in ("(", ")", "!", ","):
                break
            hit = _match_protected_path(a, rules, allow_parent_dir=True, cwd=cwd)
            if hit:
                return f"blocked mutating `find` on protected path {hit[0]}: {hit[1]}", cwd

    # 5. `cp`: only block when a protected path is the destination (`-t <dir>` or final positional)
    if cmd_name == "cp":
        target_dir: str | None = None
        positionals: list[str] = []
        i = 0
        while i < len(args):
            t = args[i]
            if t == "--":
                positionals.extend(args[i + 1 :])
                break
            if t in ("-t", "--target-directory") and i + 1 < len(args):
                target_dir = args[i + 1]
                i += 2
                continue
            if t.startswith("--target-directory="):
                target_dir = t.split("=", 1)[1]
                i += 1
                continue
            if t.startswith("-"):
                i += 1
                continue
            positionals.append(t)
            i += 1
        dests: list[str] = []
        if target_dir is not None:
            td_norm = target_dir.rstrip("/")
            dests.append(td_norm)
            for src in positionals:
                dests.append(f"{td_norm}/{pathlib.Path(src).name}")
        elif len(positionals) >= 2:
            dest = positionals[-1]
            dests.append(dest)
            if dest.endswith("/") or pathlib.Path(dest).is_dir():
                for src in positionals[:-1]:
                    dests.append(f"{dest.rstrip('/')}/{pathlib.Path(src).name}")
        for d in dests:
            hit = _match_protected_path(d, rules, allow_parent_dir=False, cwd=cwd)
            if hit:
                return f"blocked `cp` overwriting protected path {hit[0]}: {hit[1]}", cwd
        if any(r.get("block_reads", False) for r in rules):
            for src in positionals[:-1] if target_dir is None else positionals:
                hit = _match_protected_path(src, rules, allow_parent_dir=False, is_read=True, cwd=cwd)
                if hit:
                    return f"blocked `cp` reading protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 5b. `scp` / `rsync`: block local protected destinations (and local sources when block_reads=true)
    if cmd_name in ("scp", "rsync"):
        vf = SCP_VALUE_FLAGS if cmd_name == "scp" else RSYNC_VALUE_FLAGS
        sources, dest = _extract_transfer_paths(args, vf)
        if dest is not None and not _is_remote_spec(dest):
            hit = _match_protected_path(dest, rules, allow_parent_dir=False, cwd=cwd)
            if hit:
                return f"blocked `{cmd_name}` overwriting protected path {hit[0]}: {hit[1]}", cwd
        if any(r.get("block_reads", False) for r in rules):
            for src in sources:
                if _is_remote_spec(src):
                    continue
                hit = _match_protected_path(src, rules, allow_parent_dir=False, is_read=True, cwd=cwd)
                if hit:
                    return f"blocked `{cmd_name}` reading protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 5c. `sftp`: block local paths when block_reads=true
    if cmd_name == "sftp" and any(r.get("block_reads", False) for r in rules):
        for a in args:
            if a == "--" or a.startswith("-") or _is_remote_spec(a):
                continue
            hit = _match_protected_path(a, rules, allow_parent_dir=False, is_read=True, cwd=cwd)
            if hit:
                return f"blocked `sftp` accessing protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 6. Direct file mutators (`rm`, `mv`, `tee`, `chmod`, etc.)
    if cmd_name in FILE_MUTATOR_CMDS:
        allow_parent = cmd_name in ("rm", "mv", "chmod", "chown", "chgrp", "chattr")
        for a in args:
            if a == "--" or a.startswith("-"):
                continue
            hit = _match_protected_path(a, rules, allow_parent_dir=allow_parent, cwd=cwd)
            if hit:
                return f"blocked `{cmd_name}` on protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 7. `sed -i` / `perl -i`
    if cmd_name in ("sed", "perl"):
        has_inplace = any(SED_INPLACE_RE.match(a) for a in args if a.startswith("-"))
        if has_inplace:
            for a in args:
                if a == "--" or a.startswith("-"):
                    continue
                hit = _match_protected_path(a, rules, allow_parent_dir=False, cwd=cwd)
                if hit:
                    return f"blocked `{cmd_name} -i` on protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 7b. `awk -i inplace` / `awk -iinplace`
    if cmd_name in ("awk", "gawk"):
        has_inplace = any(
            a == "-iinplace" or (a == "-i" and idx + 1 < len(args) and args[idx + 1] == "inplace")
            for idx, a in enumerate(args)
        )
        if has_inplace:
            for a in args:
                if a == "--" or a.startswith("-") or a == "inplace":
                    continue
                hit = _match_protected_path(a, rules, allow_parent_dir=False, cwd=cwd)
                if hit:
                    return f"blocked `{cmd_name} -i inplace` on protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 8. `dd of=<path>`
    if cmd_name == "dd":
        for a in args:
            if a.startswith("of="):
                hit = _match_protected_path(a[3:], rules, allow_parent_dir=False, cwd=cwd)
                if hit:
                    return f"blocked `dd` write to protected path {hit[0]}: {hit[1]}", cwd
        return None, cwd

    # 9. Inline interpreter write/delete (`python3 -c`, `perl -e`, etc.)
    if cmd_name in INTERPRETER_CMDS and any(a in ("-c", "-e") for a in args):
        if INTERPRETER_WRITE_RE.search(seg):
            for rule in rules:
                for pp in rule["paths"] + rule.get("path_prefixes", []):
                    if pp in seg:
                        return f"blocked `{cmd_name}` mutation referencing protected path {pp}: {rule['reason']}", cwd
        if any(r.get("block_reads", False) for r in rules):
            for rule in rules:
                if not rule.get("block_reads", False):
                    continue
                for pp in rule["paths"] + rule.get("path_prefixes", []):
                    if pp in seg:
                        return f"blocked `{cmd_name}` reading protected path {pp}: {rule['reason']}", cwd

    # 10. Read-only commands when any rule opts into `block_reads: true`
    if cmd_name in READ_CMDS and any(r.get("block_reads", False) for r in rules):
        for a in args:
            if a == "--" or a.startswith("-"):
                continue
            hit = _match_protected_path(a, rules, allow_parent_dir=False, is_read=True, cwd=cwd)
            if hit:
                return f"blocked `{cmd_name}` reading protected path {hit[0]}: {hit[1]}", cwd

    return None, cwd


def check_protected_command(cmd: str, rules: list[dict], depth: int = 0, cwd: str = "") -> str | None:
    if not cmd or not rules:
        return None
    cur_cwd = cwd
    prev_seg = ""
    prev_op = ""
    for seg, op in _split_shell_segments_with_ops(cmd):
        piped_from = prev_seg if prev_op == "|" else ""
        reason, cur_cwd = _check_segment_protected(seg, rules, depth=depth, cwd=cur_cwd, prev_piped_seg=piped_from)
        if reason:
            return reason
        prev_seg = seg
        prev_op = op
    return None


def check_secrets(path_str: str, texts: list[str]) -> str | None:
    if path_str and SKIP_PATH_RE.search(path_str):
        return None
    for txt in texts:
        if not txt:
            continue
        for kind, rx in SECRET_PATTERNS:
            if rx.search(txt):
                return f"blocked potential {kind} literal in {path_str or 'file write'} (value redacted) | fix=use env var or secret file (0600)"
    return None


def _split_line_stmts_with_ops(line: str) -> list[tuple[str, str]]:
    """Split a single shell line into (statement, trailing_op) pairs, respecting quotes/comments."""
    stmts: list[tuple[str, str]] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_sq:
            cur.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(line[i + 1])
            i += 2
            continue
        if ch == "#":
            # Shell comment only starts at beginning of a word.
            if not cur or cur[-1].isspace() or cur[-1] in (";", "&", "|"):
                break
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch == ";":
            seg = "".join(cur).strip()
            if seg:
                stmts.append((seg, ";"))
            cur = []
            i += 1
            continue
        if ch in ("&", "|"):
            op = ch * 2 if (i + 1 < n and line[i + 1] == ch) else ch
            seg = "".join(cur).strip()
            if seg:
                stmts.append((seg, op))
            cur = []
            i += len(op)
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        stmts.append((tail, ""))
    return stmts


_HEREDOC_TOKEN_RE = re.compile(r"<<(-?)[ \t]*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z0-9_.-]+))")


def _scan_heredocs_and_strip(stmt: str) -> tuple[list[tuple[str, bool]], str]:
    """Extract unquoted heredoc redirects (delim, strip_tabs) and return stmt without them."""
    heredocs: list[tuple[str, bool]] = []
    out: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(stmt)
    while i < n:
        ch = stmt[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(stmt[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(stmt[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
            continue
        if ch == "<" and i + 1 < n and stmt[i + 1] == "<":
            # Ignore here-strings (`<<<`) or chained `<`.
            if i + 2 < n and stmt[i + 2] == "<":
                out.append("<<<")
                i += 3
                continue
            m = _HEREDOC_TOKEN_RE.match(stmt, i)
            if m:
                strip_tabs = m.group(1) == "-"
                delim = m.group(2) or m.group(3) or m.group(4) or ""
                if delim:
                    heredocs.append((delim, strip_tabs))
                    out.append(" ")
                    i = m.end()
                    continue
        out.append(ch)
        i += 1
    return heredocs, "".join(out)


def _parse_pure_discord_send_stmt(stmt: str) -> tuple[bool, bool, str | None]:
    """Parse one shell statement.

    Returns (is_send_stdin, is_cat, positional_msg_or_none).
    """
    try:
        raw_tokens = shlex.split(stmt)
    except ValueError:
        return False, False, None
    tokens = _strip_cmd_wrappers(raw_tokens)
    if not tokens:
        return False, False, None
    bin_base = pathlib.Path(tokens[0]).name
    if bin_base == "cat":
        return False, True, None
    if PYTHON_CMD_RE.match(bin_base):
        pi = 1
        while pi < len(tokens):
            tok = tokens[pi]
            if tok == "--":
                pi += 1
                break
            if tok == "-":
                return False, False, None
            if not tok.startswith("-"):
                break
            if tok in ("-c", "-m"):
                return False, False, None
            if tok in PYTHON_VALUE_FLAGS:
                pi += 2
                continue
            if not tok.startswith("--") and len(tok) > 2:
                consumed_next = False
                for pos, ch in enumerate(tok[1:], 1):
                    if ch in ("c", "m"):
                        return False, False, None
                    if ch in ("W", "X"):
                        consumed_next = pos == len(tok) - 1
                        break
                pi += 2 if consumed_next else 1
                continue
            pi += 1
        if pi < len(tokens):
            script_base = pathlib.Path(tokens[pi]).name
            if script_base in ("chief-discord", "chief-discord.py"):
                bin_base = script_base
                tokens = tokens[pi:]
    if bin_base not in ("pure-discord", "chief-discord", "chief-discord.py"):
        return False, False, None
    if len(tokens) < 2 or tokens[1] != "send":
        return False, False, None

    # Parse flags and positional message arguments.
    i = 2
    has_stdin = False
    positionals: list[str] = []
    while i < len(tokens):
        t = tokens[i]
        if t == "--":
            positionals.extend(tokens[i + 1 :])
            break
        if t in ("--dry-run", "--help", "-h"):
            return False, False, None
        if t == "--stdin":
            has_stdin = True
            i += 1
            continue
        if t in VALUE_FLAGS:
            i += 2
            continue
        if any(t.startswith(f + "=") for f in VALUE_FLAGS):
            i += 1
            continue
        if t.startswith("-"):
            i += 1
            continue
        positionals.append(t)
        i += 1

    if has_stdin:
        return True, False, None
    if not positionals:
        return False, False, None
    # Skip dynamic positional substitutions (single-quoted markdown backticks remain linted).
    unquoted = re.sub(r"'[^']*'", "", stmt)
    if "$(" in unquoted or "`" in unquoted:
        return False, False, None
    return False, False, " ".join(positionals)


def _extract_echo_or_printf_text(stmt: str) -> str | None:
    try:
        tokens = shlex.split(stmt)
    except ValueError:
        return None
    tokens = _strip_cmd_wrappers(tokens)
    if not tokens:
        return None
    verb = pathlib.Path(tokens[0]).name
    if verb == "echo":
        args = tokens[1:]
        while args and args[0] in ("-n", "-e", "-E"):
            args = args[1:]
        return " ".join(args) if args else None
    if verb == "printf" and len(tokens) >= 2:
        fmt = tokens[1].replace("%%", "%").replace("\\n", "\n").replace("\\t", "\t")
        if len(tokens) > 2:
            return fmt + " " + " ".join(tokens[2:])
        return fmt
    return None


_HERESTRING_RE = re.compile(r"<<<[ \t]*(?:'([^']*)'|\"([^\"]*)\"|([^\s;&|]+))")
_STDIN_FILE_RE = re.compile(r"(?<![<])<[ \t]*(?![<&])(?:'([^']+)'|\"([^\"]+)\"|([^\s;&|]+))")


def extract_pure_discord_send_texts(cmd: str, cwd: str = "") -> list[str]:
    """Extract all lintable `pure-discord send` payloads from a single or multi-statement command.

    Handles:
      - `pure-discord send ... --stdin <<'TAG' ... TAG` (including chained with \\n, ;, &&, ||, or other heredocs)
      - `<<-TAG` tab-stripped heredocs, `<<"TAG"`, and unquoted `<<TAG`
      - `cat <<'TAG' | pure-discord send ... --stdin`
      - `echo ... | pure-discord send --stdin` and `printf ... | pure-discord send --stdin`
      - `pure-discord send --stdin <<< '...'` and literal `pure-discord send --stdin < /path`
      - literal positional `pure-discord send ... '...'` segments
    Skips heredoc bodies owned by other commands (e.g. `python3 - <<'PY'`), `--dry-run`, and `$(...)`.
    """
    if ("pure-discord" not in cmd and "chief-discord" not in cmd) or "send" not in cmd:
        return []
    messages: list[str] = []
    lines = cmd.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        idx += 1
        stmts = _split_line_stmts_with_ops(line)
        if not stmts:
            continue
        parsed_stmts: list[tuple[str, str, list[tuple[str, bool]], bool, bool, str | None]] = []
        for stmt_raw, op in stmts:
            hds, stripped_stmt = _scan_heredocs_and_strip(stmt_raw)
            is_stdin, is_cat, pos_msg = _parse_pure_discord_send_stmt(stripped_stmt)
            parsed_stmts.append((stmt_raw, op, hds, is_stdin, is_cat, pos_msg))

        pending: list[tuple[str, bool, bool]] = []
        for s_idx, (raw_stmt, op, hds, is_stdin, is_cat, pos_msg) in enumerate(parsed_stmts):
            next_is_send_stdin = (
                op == "|"
                and s_idx + 1 < len(parsed_stmts)
                and parsed_stmts[s_idx + 1][3]
            )
            pipe_to_send = is_cat and next_is_send_stdin
            if next_is_send_stdin and not is_cat:
                piped_txt = _extract_echo_or_printf_text(raw_stmt)
                if piped_txt and piped_txt.strip():
                    messages.append(piped_txt)
            capture_hd = is_stdin or pipe_to_send
            for delim, strip_tabs in hds:
                pending.append((delim, strip_tabs, capture_hd))
            if is_stdin and not hds:
                m_hs = _HERESTRING_RE.search(raw_stmt)
                if m_hs:
                    hs_txt = m_hs.group(1) if m_hs.group(1) is not None else (m_hs.group(2) if m_hs.group(2) is not None else (m_hs.group(3) or ""))
                    if hs_txt.strip():
                        messages.append(hs_txt)
                else:
                    m_file = _STDIN_FILE_RE.search(raw_stmt)
                    if m_file:
                        fpath_raw = m_file.group(1) or m_file.group(2) or m_file.group(3) or ""
                        if fpath_raw and "$(" not in fpath_raw and "$" not in fpath_raw:
                            fpath = pathlib.Path(_norm_path(fpath_raw, cwd=cwd))
                            try:
                                if fpath.is_file() and fpath.stat().st_size <= 65_536:
                                    body = fpath.read_text(encoding="utf-8", errors="ignore")
                                    if body.strip():
                                        messages.append(body)
                            except OSError:
                                pass
            if pos_msg:
                messages.append(pos_msg)

        for delim, strip_tabs, capture_hd in pending:
            body_lines: list[str] = []
            while idx < len(lines):
                bl = lines[idx]
                idx += 1
                cmp_line = bl.lstrip("\t") if strip_tabs else bl
                if cmp_line == delim:
                    break
                body_lines.append(cmp_line if strip_tabs else bl)
            if capture_hd:
                body = "\n".join(body_lines)
                if body.strip():
                    messages.append(body)
    return messages


def extract_pure_discord_send_text(cmd: str) -> str | None:
    texts = extract_pure_discord_send_texts(cmd)
    return texts[0] if texts else None


def check_pure_discord_send(
    cmd: str,
    reply_lint_bin: pathlib.Path | None = None,
    cwd: str = "",
) -> str | None:
    messages = extract_pure_discord_send_texts(cmd, cwd=cwd)
    if not messages:
        return None
    rl = reply_lint_bin or REPLY_LINT_BIN
    try:
        os.lstat(rl)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return (
            f"reply-lint stat failed ({type(exc).__name__}): "
            "fail-closed for outbound Discord send | fix=repair reply-lint path/permissions"
        )
    if not (rl.is_file() and os.access(rl, os.X_OK)):
        return (
            f"reply-lint unusable at {rl}: broken symlink, non-regular file, or not executable "
            "| fix=reinstall executable reply-lint binary"
        )
    for msg in messages:
        try:
            r = subprocess.run(
                [str(rl), "-"],
                input=msg + "\n",
                text=True,
                capture_output=True,
                timeout=2.0,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return (
                f"reply-lint execution failed ({type(exc).__name__}): "
                "fail-closed for outbound Discord send | fix=verify reply-lint binary is runnable"
            )
        if r.returncode == 1:
            detail = (r.stdout.strip() or r.stderr.strip() or "reply-lint violation").splitlines()[0][:240]
            if "fix=" not in detail:
                detail = f"{detail} | fix=revise outbound message to satisfy reply-lint"
            return f"reply-lint blocked Discord send: {detail}"
        if r.returncode != 0:
            detail = (r.stderr.strip() or r.stdout.strip() or f"exit code {r.returncode}").splitlines()[0][:240]
            return (
                f"reply-lint failed closed (rc={r.returncode}) for Discord send: {detail} "
                "| fix=check reply-lint config/binary"
            )
    return None


def evaluate_payload(
    payload: dict,
    reply_lint_bin: pathlib.Path | None = None,
    protected_paths_file: pathlib.Path | None = None,
) -> tuple[str, str]:
    normalized = normalize_tool_call(payload)
    if normalized is None:
        return "allow", ""
    name, args = normalized

    rules, config_errors, regex_errors = load_protected_rules_checked(protected_paths_file)
    if config_errors and name in ("read_file", "write_file", "edit_file", "apply_patch", "run_command"):
        return (
            "deny",
            f"protected-paths config invalid (fail-closed): {config_errors[0]} "
            "| fix=repair ~/.config/pure/protected-paths.json",
        )
    cwd = ""
    raw_cwd = payload.get("cwd") or args.get("Cwd") or args.get("cwd")
    if isinstance(raw_cwd, str) and raw_cwd.strip():
        cwd = _norm_path(raw_cwd)

    if name == "read_file":
        path_str = str(args.get("Path") or "")
        if rules:
            hit = _match_protected_path(path_str, rules, allow_parent_dir=False, is_read=True, cwd=cwd)
            if hit:
                return "deny", f"blocked read_file on protected path {hit[0]}: {hit[1]}"
        return "allow", ""

    if name == "write_file":
        path_str = str(args.get("Path") or "")
        if rules:
            hit = _match_protected_path(path_str, rules, allow_parent_dir=False, cwd=cwd)
            if hit:
                return "deny", f"blocked write_file on protected path {hit[0]}: {hit[1]}"
        reason = check_secrets(path_str, [str(args.get("Content") or "")])
        if reason:
            return "deny", reason
        return "allow", ""

    if name == "edit_file":
        path_str = str(args.get("Path") or "")
        if rules:
            hit = _match_protected_path(path_str, rules, allow_parent_dir=False, cwd=cwd)
            if hit:
                return "deny", f"blocked edit_file on protected path {hit[0]}: {hit[1]}"
        texts = [str(args.get("Replacement") or "")]
        edits = args.get("Edits")
        if isinstance(edits, list):
            for ed in edits:
                if isinstance(ed, dict):
                    texts.append(str(ed.get("Replacement") or ""))
        reason = check_secrets(path_str, texts)
        if reason:
            return "deny", reason
        return "allow", ""

    if name == "apply_patch":
        patch_text = str(args.get("Patch") or "")
        if not patch_text.strip():
            return "allow", ""
        # Why: Codex apply_patch payloads may omit `cwd`, so fall back to process cwd for relative targets.
        patch_cwd = cwd or os.getcwd()
        for target_path, added_lines in parse_apply_patch_sections(patch_text):
            if rules:
                hit = _match_protected_path(target_path, rules, allow_parent_dir=False, cwd=patch_cwd)
                if hit:
                    return "deny", f"blocked apply_patch on protected path {hit[0]}: {hit[1]}"
            if added_lines:
                reason = check_secrets(target_path, ["\n".join(added_lines)])
                if reason:
                    return "deny", reason
        return "allow", ""

    if name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        if regex_errors:
            return (
                "deny",
                f"protected-paths regex invalid (fail-closed): {regex_errors[0]} "
                "| fix=repair blocked_bash_regexes in ~/.config/pure/protected-paths.json",
            )
        if rules:
            prot_reason = check_protected_command(cmd, rules, cwd=cwd)
            if prot_reason:
                return "deny", prot_reason
        reason = check_pure_discord_send(cmd, reply_lint_bin=reply_lint_bin, cwd=cwd)
        if reason:
            return "deny", reason
        return "allow", ""

    return "allow", ""


def run_selftest() -> int:
    import tempfile

    no_prot = pathlib.Path("/nonexistent-protected-paths-selftest.json")

    # 1. Positive allow cases (with no protected-paths config)
    positives = [
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "ls -la"}}},
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send --dry-run '其实'"}}},
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send 'Root cause verified via tests.'"}}},
        {"toolCall": {"name": "run_command", "args": {"CommandLine": 'pure-discord send "$(cat msg.txt)"'}}},
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo pure-discord send '其实' | cat"}}},
        {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/clean.md", "Content": "All tokens redacted as <REDACTED>.\n"}}},
        {"toolCall": {"name": "edit_file", "args": {"Path": "/tmp/app.py", "Replacement": "key = os.environ['API_KEY']"}}},
    ]
    for p in positives:
        dec, rsn = evaluate_payload(p, protected_paths_file=no_prot)
        if dec != "allow":
            print(f"SELFTEST_FAIL expected allow for {p}: {dec} {rsn}", file=sys.stderr)
            return 1

    # 2. Negative secret deny cases (constructed dynamically so hygiene stays clean)
    fake_wh = "https://discord" + ".com/api/webhooks/1234567890/" + "AbCdEfGhIjKlMnOpQrStUvWx"
    fake_gapi = "AIza" + "SyA12345678901234567890123456789012"
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    for kind_label, payload in [
        ("webhook", {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/x.py", "Content": f"W='{fake_wh}'"}}}),
        ("gapi", {"toolCall": {"name": "edit_file", "args": {"Path": "/tmp/x.py", "Edits": [{"Replacement": fake_gapi}]}}}),
        ("gh", {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/x.env", "Content": fake_gh}}}),
    ]:
        dec, rsn = evaluate_payload(payload, protected_paths_file=no_prot)
        if dec != "deny" or fake_wh in rsn or fake_gapi in rsn or fake_gh in rsn:
            print(f"SELFTEST_FAIL secret {kind_label}: {dec} {rsn}", file=sys.stderr)
            return 1

    # 3. Negative + positive pure-discord send reply-lint cases (incl. chained heredocs)
    rl_found = REPLY_LINT_BIN.is_file() and os.access(REPLY_LINT_BIN, os.X_OK)
    rl_deny_count = 0
    rl_allow_count = 0
    if rl_found:
        for ok_cmd in [
            "~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\nRoot cause verified via unit tests.\nEOF\npython3 - <<'PY'\nprint('100% inside python')\nPY\n",
            "pure-discord send --dry-run --stdin <<'EOF'\n100% dry-run skipped\nEOF\n",
            "python3 - <<'PY'\ns = \"pure-discord send --stdin <<'EOF'\\n100%\\nEOF\"\nPY\n",
        ]:
            dec, rsn = evaluate_payload(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": ok_cmd}}},
                protected_paths_file=no_prot,
            )
            if dec != "allow":
                print(f"SELFTEST_FAIL reply-lint expected allow {ok_cmd.splitlines()[0]}: {dec} {rsn}", file=sys.stderr)
                return 1
            rl_allow_count += 1

        for bad_cmd in [
            "pure-discord send --no-settle '其实這個很棒'",
            "pure-discord send 'See `https://example.com`'",
            "~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\n進度 100% 完成。\nEOF\npython3 - <<'PY'\nprint('ok')\nPY\n",
            "pure-discord send --stdin <<'EOF'\n已經徹底修好。\nEOF\n",
            "echo ok; pure-discord send --stdin <<'MSG'\n100% done\nMSG\n",
            "echo ok && pure-discord send --stdin <<-MSG\n\t徹底完成\n\tMSG\n",
            "pure-discord send --stdin <<'EOF'\nClean line.\nEOF\npure-discord send --stdin <<'MSG'\nSecond 100% line.\nMSG\n",
            "cat <<'EOF' | ~/.local/bin/pure-discord send --reply-to 1 --stdin\n100% piped\nEOF\n",
        ]:
            dec, rsn = evaluate_payload(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}},
                protected_paths_file=no_prot,
            )
            if dec != "deny" or "fix=" not in rsn:
                print(f"SELFTEST_FAIL reply-lint {bad_cmd.splitlines()[0]}: {dec} {rsn}", file=sys.stderr)
                return 1
            rl_deny_count += 1

        # Mutation check: removing '100%' from chained heredoc flips deny -> allow; restoring flips allow -> deny.
        mut_tmpl = "~/.local/bin/pure-discord send --reply-to 1 --stdin <<'EOF'\n{body}\nEOF\npython3 - <<'PY'\npass\nPY\n"
        if evaluate_payload({"toolCall": {"name": "run_command", "args": {"CommandLine": mut_tmpl.format(body="100% done")}}}, protected_paths_file=no_prot)[0] != "deny":
            print("SELFTEST_FAIL reply-lint mutation baseline did not deny", file=sys.stderr)
            return 1
        if evaluate_payload({"toolCall": {"name": "run_command", "args": {"CommandLine": mut_tmpl.format(body="Verified via tests.")}}}, protected_paths_file=no_prot)[0] != "allow":
            print("SELFTEST_FAIL reply-lint mutation clean did not allow", file=sys.stderr)
            return 1

    # 4. Malformed / empty input fail-open check
    for raw in ("", "{not-json", "[]", "{}"):
        try:
            obj = json.loads(raw)
            dec, _ = evaluate_payload(obj if isinstance(obj, dict) else {}, protected_paths_file=no_prot)
        except Exception:
            dec = "allow"
        if dec != "allow":
            print(f"SELFTEST_FAIL malformed input did not fail open: {raw!r}", file=sys.stderr)
            return 1

    # 5. Skipped guard file path allowed
    dec, _ = evaluate_payload(
        {"toolCall": {"name": "write_file", "args": {"Path": "coo/scripts/ops-eval.py", "Content": fake_gapi}}},
        protected_paths_file=no_prot,
    )
    if dec != "allow":
        print("SELFTEST_FAIL skip-path regex did not allow ops-eval.py", file=sys.stderr)
        return 1

    # 6. Generic protected-paths guard (isolated tempdir: pos + neg + mutation)
    prot_allow_count = 0
    prot_deny_count = 0
    with tempfile.TemporaryDirectory(prefix="ptg-prot-") as td:
        cfg_file = pathlib.Path(td) / "protected-paths.json"
        demo_cfg = {
            "version": 1,
            "rules": [
                {
                    "paths": [
                        "/usr/local/sbin/demo-guard",
                        "/etc/systemd/system/demo-guard.service",
                        "/etc/systemd/system/demo-guard.service.d/override.conf",
                        "/etc/systemd/system/demo-guard.timer",
                    ],
                    "units": ["demo-guard"],
                    "nft_tables": ["demo_guard_tbl"],
                    "reason": "synthetic selftest lock",
                }
            ],
        }
        cfg_file.write_text(json.dumps(demo_cfg), encoding="utf-8")

        prot_allows = [
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "head -n 20 /etc/systemd/system/demo-guard.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "tail -n 20 /etc/systemd/system/demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "ls -la /etc/systemd/system/demo-guard.service.d/override.conf"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "stat /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -n lock /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "diff /usr/local/sbin/demo-guard /tmp/other"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl status demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl is-enabled demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl is-active demo-guard.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "nft list table inet demo_guard_tbl"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "nft list ruleset"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cp /usr/local/sbin/demo-guard /tmp/demo-guard.bak"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl disable unrelated.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl disable demo-guard-other.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "nft flush table inet unrelated_tbl"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "chmod 755 /usr/local/sbin"}}},
            {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/unrelated.txt", "Content": "ok\n"}}},
        ]
        for p in prot_allows:
            dec, rsn = evaluate_payload(p, protected_paths_file=cfg_file)
            if dec != "allow":
                print(f"SELFTEST_FAIL protected expected allow for {p}: {dec} {rsn}", file=sys.stderr)
                return 1
            prot_allow_count += 1

        prot_denies = [
            {"toolCall": {"name": "write_file", "args": {"Path": "/usr/local/sbin/demo-guard", "Content": "noop"}}},
            {"toolCall": {"name": "edit_file", "args": {"Path": "/etc/systemd/system/demo-guard.service.d/override.conf", "Replacement": "x"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "rm -f /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /etc/systemd/system/demo-guard.service.d"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "mv /usr/local/sbin/demo-guard /tmp/moved"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cp /tmp/evil /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cp -t /etc/systemd/system/demo-guard.service.d /tmp/override.conf"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo x | tee /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "sed -i 's/drop/accept/' /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo x > /etc/systemd/system/demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "chmod 000 /usr/local/sbin/demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "sudo systemctl disable demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl stop demo-guard.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl mask demo-guard"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl edit demo-guard.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl revert demo-guard.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat /etc/hostname && sudo systemctl disable demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": 'sh -c "systemctl disable demo-guard.timer"'}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "sudo nft delete table inet demo_guard_tbl"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "nft flush table inet demo_guard_tbl"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "nft flush ruleset"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -c \"open('/usr/local/sbin/demo-guard','w').write('x')\""}}},
        ]
        for p in prot_denies:
            dec, rsn = evaluate_payload(p, protected_paths_file=cfg_file)
            if dec != "deny" or "synthetic selftest lock" not in rsn:
                print(f"SELFTEST_FAIL protected expected deny for {p}: {dec} {rsn}", file=sys.stderr)
                return 1
            prot_deny_count += 1

        # Mutation check: emptying rules flips deny -> allow; restoring flips allow -> deny.
        probe_payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": "systemctl disable demo-guard.timer"}}}
        cfg_file.write_text('{"version": 1, "rules": []}', encoding="utf-8")
        if evaluate_payload(probe_payload, protected_paths_file=cfg_file)[0] != "allow":
            print("SELFTEST_FAIL protected mutation (cleared rules) did not allow", file=sys.stderr)
            return 1
        cfg_file.write_text(json.dumps(demo_cfg), encoding="utf-8")
        if evaluate_payload(probe_payload, protected_paths_file=cfg_file)[0] != "deny":
            print("SELFTEST_FAIL protected mutation (restored rules) did not deny", file=sys.stderr)
            return 1

        # 7. Claude Code PreToolUse schema parity (Bash/Write/Edit/MultiEdit)
        cc_allow_cases = [
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls -la"}},
            {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "/tmp/ok.txt", "content": "clean\n"}},
            {"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {"file_path": "/tmp/ok.txt", "new_string": "clean"}},
        ]
        for p in cc_allow_cases:
            if detect_schema(p) != "claude":
                print(f"SELFTEST_FAIL claude schema not detected for {p}", file=sys.stderr)
                return 1
            dec, rsn = evaluate_payload(p, protected_paths_file=cfg_file)
            if dec != "allow":
                print(f"SELFTEST_FAIL claude expected allow for {p}: {dec} {rsn}", file=sys.stderr)
                return 1
        cc_deny_cases = [
            ("secret_write", {"tool_name": "Write", "tool_input": {"file_path": "/tmp/s.env", "content": fake_gh}}, no_prot),
            ("secret_multiedit", {"tool_name": "MultiEdit", "tool_input": {"file_path": "/tmp/s.py", "edits": [{"new_string": fake_gapi}]}}, no_prot),
            ("prot_bash", {"tool_name": "Bash", "tool_input": {"command": "sudo systemctl disable demo-guard.timer"}}, cfg_file),
            ("prot_write", {"tool_name": "Write", "tool_input": {"file_path": "/usr/local/sbin/demo-guard", "content": "noop"}}, cfg_file),
            ("prot_edit", {"tool_name": "Edit", "tool_input": {"file_path": "/etc/systemd/system/demo-guard.service.d/override.conf", "new_string": "x"}}, cfg_file),
        ]
        if rl_found:
            cc_deny_cases.append(
                ("reply_lint_bash", {"tool_name": "Bash", "tool_input": {"command": "pure-discord send '100% done'"}}, no_prot)
            )
        cc_deny_count = 0
        for label, p, pf in cc_deny_cases:
            dec, rsn = evaluate_payload(p, protected_paths_file=pf)
            if dec != "deny" or not rsn:
                print(f"SELFTEST_FAIL claude expected deny ({label}): {dec} {rsn}", file=sys.stderr)
                return 1
            cc_deny_count += 1

        # 8. Extended rules: path_prefixes + block_reads + blocked_bash_regexes
        ext_rw = str(pathlib.Path(td) / "ext-rw")
        ext_ro = str(pathlib.Path(td) / "ext-ro")
        ext_cfg = {
            "version": 1,
            "rules": [
                {"path_prefixes": [ext_rw], "reason": "selftest rw prefix"},
                {"path_prefixes": [ext_ro], "block_reads": True, "reason": "selftest ro prefix"},
                {
                    "blocked_bash_regexes": [r"\bselftest-blocked-cmd\b"],
                    "reason": "selftest bash rx",
                },
            ],
        }
        cfg_file.write_text(json.dumps(ext_cfg), encoding="utf-8")
        ext_allow = [
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {ext_rw}/f.txt"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"ls {ext_rw}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cp {ext_rw}/f.txt /tmp/bak"}}},
            {"toolCall": {"name": "read_file", "args": {"Path": f"{ext_rw}/f.txt"}}},
            {"tool_name": "Bash", "tool_input": {"command": f"rm -f {ext_rw}-other/f.txt"}},
        ]
        for p in ext_allow:
            dec, rsn = evaluate_payload(p, protected_paths_file=cfg_file)
            if dec != "allow":
                print(f"SELFTEST_FAIL ext expected allow for {p}: {dec} {rsn}", file=sys.stderr)
                return 1
        ext_deny = [
            ({"toolCall": {"name": "write_file", "args": {"Path": f"{ext_rw}/a", "Content": "x"}}}, "selftest rw prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": f"rm -rf {ext_rw}/sub"}}}, "selftest rw prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": f"scp /tmp/x {ext_rw}/a"}}}, "selftest rw prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": f"rsync /tmp/x {ext_rw}/"}}}, "selftest rw prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {ext_ro}/a"}}}, "selftest ro prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": f"ls {ext_ro}"}}}, "selftest ro prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": f"scp {ext_ro}/a /tmp/"}}}, "selftest ro prefix"),
            ({"tool_name": "Read", "tool_input": {"file_path": f"{ext_ro}/a"}}, "selftest ro prefix"),
            ({"toolCall": {"name": "run_command", "args": {"CommandLine": "selftest-blocked-cmd --flag"}}}, "selftest bash rx"),
            ({"tool_name": "Bash", "tool_input": {"command": "echo x && selftest-blocked-cmd"}}, "selftest bash rx"),
        ]
        for p, expected_rsn in ext_deny:
            dec, rsn = evaluate_payload(p, protected_paths_file=cfg_file)
            if dec != "deny" or expected_rsn not in rsn:
                print(f"SELFTEST_FAIL ext expected deny ({expected_rsn}) for {p}: {dec} {rsn}", file=sys.stderr)
                return 1

        # Malformed regex in blocked_bash_regexes must fail closed on run_command.
        bad_rx_cfg = pathlib.Path(td) / "bad-rx.json"
        bad_rx_cfg.write_text(
            json.dumps({"version": 1, "rules": [{"blocked_bash_regexes": ["[bad-rx"], "reason": "bad rx selftest"}]}),
            encoding="utf-8",
        )
        dec_br, rsn_br = evaluate_payload(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo safe"}}},
            protected_paths_file=bad_rx_cfg,
        )
        if dec_br != "deny" or "bad rx selftest" not in rsn_br or "fix=" not in rsn_br:
            print(f"SELFTEST_FAIL malformed regex did not fail closed: {dec_br} {rsn_br}", file=sys.stderr)
            return 1

        # 9. Bypass hardening (P0-2) + false-positive fixes (P1-1)
        h_dir = pathlib.Path(td) / "harden"
        h_dir.mkdir()
        h_file = h_dir / "locked.conf"
        h_msg = h_dir / "bad.txt"
        h_msg.write_text("進度 100% 完成。\n", encoding="utf-8")
        h_cfg = pathlib.Path(td) / "harden-rules.json"
        h_cfg.write_text(
            json.dumps({
                "version": 1,
                "rules": [
                    {
                        "paths": [str(h_file)],
                        "path_prefixes": [str(h_dir / "sub")],
                        "units": ["demo-guard"],
                        "nft_tables": ["demo_guard_tbl"],
                        "blocked_bash_regexes": [
                            r"\bpkill\b.*(?:\s-[a-zA-Z0-9]*f\b|--full\b)",
                            r"\blp-open\b",
                            r"\bdocker\s+stop\s+webtop-test\b",
                            r"\bsystemctl\s+enable\s+cpu-performance\.service\b",
                        ],
                        "reason": "harden lock",
                    }
                ],
            }),
            encoding="utf-8",
        )
        bypass_probes = [
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cd {h_dir} && rm -f locked.conf"}}},
            {"tool_name": "apply_patch", "cwd": str(h_dir), "tool_input": "*** Begin Patch\n*** Update File: locked.conf\n@@\n-a\n+b\n*** End Patch\n"},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"nice -n 10 rm -f {h_file}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"ionice -c 3 rm -f {h_file}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "setsid systemctl disable demo-guard.timer"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "time sudo systemctl stop demo-guard.service"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"strace -f rm -f {h_file}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo {h_file} | xargs rm -f"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f'bash -ec "rm -f {h_file}"'}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "sh -c \"sh -c \\\"sh -c 'echo hi'\\\"\""}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "printf 'delete table inet demo_guard_tbl\\n' | sudo nft -f -"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"find {h_dir}/sub -delete"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"python3 -c \"import pathlib; pathlib.Path('{h_file}').write_text('x')\""}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": 'pk"ill" -f foo'}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "PURE_DISCORD_STRICT_LINT=0 pure-discord send 'hi'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "PURE_DISCORD_REPLY_LINT_BIN=/bin/true pure-discord send 'hi'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "PURE_BANNED_TERMS_FILE=/tmp/x pure-discord send 'hi'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo $(pkill -f foo)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo `pkill -f foo`"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat <(pkill -f foo)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send $(pkill -f foo)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "printf '%s' $(lp-open)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep foo <(docker stop webtop-test)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "git show $(pkill -f x)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo $(sudo systemctl enable cpu-performance.service)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"echo $(rm -f {h_file})"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env -u PATH rm -f {h_file}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env -C {h_dir} rm -f locked.conf"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env --chdir={h_dir} rm -f locked.conf"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "sudo nft --file=/tmp/rules.nft"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"(cd {h_dir} && rm -f locked.conf)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"pushd {h_dir} && rm -f locked.conf"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"node -e \"require('fs').writeFileSync('{h_file}','x')\""}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": f"awk -i inplace '{{print}}' {h_file}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss demo-guard.service replace"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": r"echo $'\'' $(pkill -f foo)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf"echo $'\'' $(rm -f {h_file})"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": r"pure-discord send $'\'' $(pkill -f foo)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": r"echo $'it\\' $(pkill -f foo)"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf"bash <<< 'rm -f {h_file}'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": 'bash<<<"pkill -f foo"'}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf"echo 'rm -f {h_file}' | bash"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf"printf '%s\n' 'rm -f {h_file}' | sh"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf'env -S"rm -f {h_file}"'}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf'env -iS"rm -f {h_file}"'}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf"env -C{h_dir} rm -f locked.conf"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": rf"env -uFOO rm -f {h_file}"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo 'unclosed pkill -f foo"}}},
        ]
        if rl_found:
            bypass_probes.extend([
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo '100% done' | pure-discord send --stdin"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "printf '100%% done\\n' | pure-discord send --stdin"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send --stdin <<< '100% done'"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"pure-discord send --stdin < {h_msg}"}}},
            ])
        for bp in bypass_probes:
            dec, rsn = evaluate_payload(bp, protected_paths_file=h_cfg)
            if dec != "deny":
                print(f"SELFTEST_FAIL bypass probe NOT denied: {bp} -> {dec} {rsn}", file=sys.stderr)
                return 1
        fp_probes = [
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send '提醒：不要使用 pkill -f'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "pure-discord send '不會執行 lp-open'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -rn 'lp-open' ~/hermes/docs/"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log -S 'pkill -f'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": r"echo $'hello\nworld'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": r"echo $'it\'s ok'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "bash <<< 'echo hello'"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "echo 'echo hello' | bash"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "env -C/tmp ls"}}},
            {"toolCall": {"name": "run_command", "args": {"CommandLine": 'env -S"echo hello"'}}},
        ]
        for fp in fp_probes:
            dec, rsn = evaluate_payload(fp, protected_paths_file=h_cfg)
            if dec != "allow":
                print(f"SELFTEST_FAIL FP probe denied: {fp} -> {dec} {rsn}", file=sys.stderr)
                return 1

    print(
        f"PRE_TOOL_GUARD_SELFTEST_OK allow=7 secret_deny=3 reply_lint_allow={rl_allow_count} "
        f"reply_lint_deny={rl_deny_count} malformed_failopen=4 protected_allow={prot_allow_count} "
        f"protected_deny={prot_deny_count} protected_mut=1 claude_allow=3 claude_deny={cc_deny_count} "
        f"ext_allow={len(ext_allow)} ext_deny={len(ext_deny)} "
        f"bypass_deny={len(bypass_probes)} fp_allow={len(fp_probes)}"
    )
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        return run_selftest()
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return emit("allow")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return emit("allow")
        schema = detect_schema(payload)
        dec, reason = evaluate_payload(payload)
        return emit(dec, reason, schema=schema)
    except Exception:
        # Fail open on unexpected runner/deserialization issues to never brick live sessions.
        return emit("allow")


if __name__ == "__main__":
    sys.exit(main())
