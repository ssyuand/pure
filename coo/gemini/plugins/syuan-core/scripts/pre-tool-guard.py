#!/usr/bin/env python3
"""agy PreToolUse hook: fast, fail-open secret guard + reply-lint for pure-discord send.

Official contract (agy-customizations/docs/hooks.md):
  - Reads camelCase protojson on stdin.
  - Exits 0 with {"decision": "allow"} or {"decision": "deny", "reason": "..."}.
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
INTERPRETER_WRITE_RE = re.compile(
    r"(?:\bwrite\s*\(|\bwritelines\s*\(|\bunlink\s*\(|\bremove\s*\(|\brename\s*\(|\breplace\s*\(|"
    r"\bshutil\.|\bchmod\s*\(|\bchown\s*\(|\bopen\s*\([^)]*['\"][wax+])"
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
    "--channel",
    "--mood",
    "--thread",
    "--color",
    "--title",
    "--image",
}


def emit(decision: str, reason: str = "") -> int:
    payload: dict[str, str] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return 0


def _norm_path(raw: str) -> str:
    return os.path.normpath(os.path.expanduser(raw.strip()))


def load_protected_rules(config_path: pathlib.Path | None = None) -> list[dict]:
    cfg_path = PROTECTED_PATHS_CONFIG if config_path is None else config_path
    if not cfg_path.is_file():
        return []
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    raw_rules = data.get("rules", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    rules: list[dict] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            continue
        paths = [_norm_path(p) for p in item.get("paths", []) if isinstance(p, str) and p.strip()]
        units = [u.strip() for u in item.get("units", []) if isinstance(u, str) and u.strip()]
        nft_tables = [t.strip() for t in item.get("nft_tables", []) if isinstance(t, str) and t.strip()]
        reason = str(item.get("reason") or "protected resource").strip()
        if paths or units or nft_tables:
            rules.append({"paths": paths, "units": units, "nft_tables": nft_tables, "reason": reason})
    return rules


def _match_protected_path(candidate: str, rules: list[dict], allow_parent_dir: bool = False) -> tuple[str, str] | None:
    if not candidate or candidate.startswith("-"):
        return None
    norm = _norm_path(candidate)
    real = os.path.realpath(norm) if norm.startswith("/") else norm
    for rule in rules:
        for pp in rule["paths"]:
            pp_real = os.path.realpath(pp)
            if norm == pp or real == pp_real:
                return pp, rule["reason"]
            if allow_parent_dir and norm not in SYSTEM_DIR_GUARD_EXEMPT:
                prefix = norm.rstrip("/") + "/"
                if pp.startswith(prefix) or pp_real.startswith(real.rstrip("/") + "/"):
                    return pp, rule["reason"]
    return None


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


def _strip_cmd_wrappers(tokens: list[str]) -> list[str]:
    i = 0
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
        if base in ("env", "command", "exec", "nohup"):
            i += 1
            while i < len(tokens) and (tokens[i].startswith("-") or ENV_ASSIGN_RE.match(tokens[i])):
                if tokens[i] == "--":
                    i += 1
                    break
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
    return tokens[i:]


def _check_segment_protected(seg: str, rules: list[dict], depth: int = 0) -> str | None:
    if depth > 2:
        return None
    # 1. Shell output redirection targets (`>`, `>>`, `>|`, `&>`, `1>`)
    for m in REDIRECT_RE.finditer(seg):
        raw_target = m.group(1)
        if len(raw_target) >= 2 and raw_target[0] == raw_target[-1] and raw_target[0] in ("'", '"'):
            raw_target = raw_target[1:-1]
        hit = _match_protected_path(raw_target, rules, allow_parent_dir=False)
        if hit:
            return f"blocked redirect write to protected path {hit[0]}: {hit[1]}"

    try:
        raw_tokens = shlex.split(seg)
    except ValueError:
        raw_tokens = seg.split()
    tokens = _strip_cmd_wrappers(raw_tokens)
    if not tokens:
        return None
    cmd_name = pathlib.Path(tokens[0]).name
    args = tokens[1:]

    # 2. Nested shell (`sh -c "..."` / `bash -c "..."`)
    if cmd_name in ("sh", "bash", "dash", "zsh"):
        for idx, tok in enumerate(args):
            if tok in ("-c", "-lc") and idx + 1 < len(args):
                nested = check_protected_command(args[idx + 1], rules, depth=depth + 1)
                if nested:
                    return nested
        return None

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
                    return f"blocked `systemctl {verb}` on protected unit {hit[0]}: {hit[1]}"
        return None

    # 4. nftables mutations
    if cmd_name == "nft":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] == "--":
                i += 1
                break
            if args[i] in ("-f", "--file", "-I", "--includepath", "-D", "--define"):
                i += 2
            else:
                i += 1
        if i < len(args) and args[i] in NFT_MUTATE_VERBS:
            verb = args[i]
            rest = " ".join(args[i + 1 :])
            if verb == "flush" and re.search(r"\bruleset\b", rest):
                for rule in rules:
                    if rule["nft_tables"]:
                        return f"blocked `nft flush ruleset` affecting protected table {rule['nft_tables'][0]}: {rule['reason']}"
            for rule in rules:
                for tbl in rule["nft_tables"]:
                    if re.search(rf"\b{re.escape(tbl)}\b", rest):
                        return f"blocked `nft {verb}` on protected table {tbl}: {rule['reason']}"
        return None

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
            hit = _match_protected_path(d, rules, allow_parent_dir=False)
            if hit:
                return f"blocked `cp` overwriting protected path {hit[0]}: {hit[1]}"
        return None

    # 6. Direct file mutators (`rm`, `mv`, `tee`, `chmod`, etc.)
    if cmd_name in FILE_MUTATOR_CMDS:
        allow_parent = cmd_name in ("rm", "mv", "chmod", "chown", "chgrp", "chattr")
        for a in args:
            if a == "--" or a.startswith("-"):
                continue
            hit = _match_protected_path(a, rules, allow_parent_dir=allow_parent)
            if hit:
                return f"blocked `{cmd_name}` on protected path {hit[0]}: {hit[1]}"
        return None

    # 7. `sed -i` / `perl -i`
    if cmd_name in ("sed", "perl"):
        has_inplace = any(SED_INPLACE_RE.match(a) for a in args if a.startswith("-"))
        if has_inplace:
            for a in args:
                if a == "--" or a.startswith("-"):
                    continue
                hit = _match_protected_path(a, rules, allow_parent_dir=False)
                if hit:
                    return f"blocked `{cmd_name} -i` on protected path {hit[0]}: {hit[1]}"
        return None

    # 8. `dd of=<path>`
    if cmd_name == "dd":
        for a in args:
            if a.startswith("of="):
                hit = _match_protected_path(a[3:], rules, allow_parent_dir=False)
                if hit:
                    return f"blocked `dd` write to protected path {hit[0]}: {hit[1]}"
        return None

    # 9. Inline interpreter write/delete (`python3 -c`, `perl -e`, etc.)
    if cmd_name in INTERPRETER_CMDS and any(a in ("-c", "-e") for a in args):
        if INTERPRETER_WRITE_RE.search(seg):
            for rule in rules:
                for pp in rule["paths"]:
                    if pp in seg:
                        return f"blocked `{cmd_name}` mutation referencing protected path {pp}: {rule['reason']}"

    return None


def check_protected_command(cmd: str, rules: list[dict], depth: int = 0) -> str | None:
    if not cmd or not rules:
        return None
    for seg in _split_shell_segments(cmd):
        reason = _check_segment_protected(seg, rules, depth=depth)
        if reason:
            return reason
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


def extract_pure_discord_send_text(cmd: str) -> str | None:
    if "pure-discord" not in cmd or "send" not in cmd:
        return None
    # Strip single-quoted literal content before checking bash chaining/substitution operators,
    # so single-quoted markdown backticks (e.g. `https://...`) can still be linted safely.
    unquoted = re.sub(r"'[^']*'", "", cmd)
    for tok in ("--dry-run", "--help", "-h", "$(", "`", "&&", "||", ";", "|"):
        if tok in unquoted:
            return None
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return None
    if not tokens:
        return None
    bin_base = pathlib.Path(tokens[0]).name
    if bin_base != "pure-discord":
        return None
    if len(tokens) < 3 or tokens[1] != "send":
        return None

    # Gather unambiguous positional message argument(s).
    i = 2
    positionals: list[str] = []
    while i < len(tokens):
        t = tokens[i]
        if t == "--":
            positionals.extend(tokens[i + 1 :])
            break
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
    if not positionals:
        return None
    return " ".join(positionals)


def check_pure_discord_send(cmd: str, reply_lint_bin: pathlib.Path | None = None) -> str | None:
    msg = extract_pure_discord_send_text(cmd)
    if not msg:
        return None
    rl = reply_lint_bin or REPLY_LINT_BIN
    if not (rl.is_file() and os.access(rl, os.X_OK)):
        return None
    try:
        r = subprocess.run(
            [str(rl), "-"],
            input=msg + "\n",
            text=True,
            capture_output=True,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode == 1 and r.stdout.strip():
        first_line = r.stdout.strip().splitlines()[0][:240]
        return f"reply-lint blocked pure-discord send: {first_line}"
    return None


def evaluate_payload(
    payload: dict,
    reply_lint_bin: pathlib.Path | None = None,
    protected_paths_file: pathlib.Path | None = None,
) -> tuple[str, str]:
    tc = payload.get("toolCall")
    if not isinstance(tc, dict):
        return "allow", ""
    name = str(tc.get("name") or "")
    args = tc.get("args")
    if not isinstance(args, dict):
        return "allow", ""

    rules = load_protected_rules(protected_paths_file)

    if name == "write_file":
        path_str = str(args.get("Path") or "")
        if rules:
            hit = _match_protected_path(path_str, rules, allow_parent_dir=False)
            if hit:
                return "deny", f"blocked write_file on protected path {hit[0]}: {hit[1]}"
        reason = check_secrets(path_str, [str(args.get("Content") or "")])
        if reason:
            return "deny", reason
        return "allow", ""

    if name == "edit_file":
        path_str = str(args.get("Path") or "")
        if rules:
            hit = _match_protected_path(path_str, rules, allow_parent_dir=False)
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

    if name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        if rules:
            prot_reason = check_protected_command(cmd, rules)
            if prot_reason:
                return "deny", prot_reason
        reason = check_pure_discord_send(cmd, reply_lint_bin=reply_lint_bin)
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

    # 3. Negative pure-discord send reply-lint cases (if reply-lint installed)
    rl_found = REPLY_LINT_BIN.is_file() and os.access(REPLY_LINT_BIN, os.X_OK)
    if rl_found:
        for bad_cmd in [
            "pure-discord send --no-settle '其实這個很棒'",
            "pure-discord send 'See `https://example.com`'",
        ]:
            dec, rsn = evaluate_payload(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}},
                protected_paths_file=no_prot,
            )
            if dec != "deny" or "fix=" not in rsn:
                print(f"SELFTEST_FAIL reply-lint {bad_cmd}: {dec} {rsn}", file=sys.stderr)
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

    print(
        f"PRE_TOOL_GUARD_SELFTEST_OK allow=7 secret_deny=3 reply_lint_deny={2 if rl_found else 0} "
        f"malformed_failopen=4 protected_allow={prot_allow_count} protected_deny={prot_deny_count} protected_mut=1"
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
        dec, reason = evaluate_payload(payload)
        return emit(dec, reason)
    except Exception:
        # Fail open on unexpected runner/deserialization issues to never brick live sessions.
        return emit("allow")


if __name__ == "__main__":
    sys.exit(main())
