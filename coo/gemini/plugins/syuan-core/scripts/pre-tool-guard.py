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


def evaluate_payload(payload: dict, reply_lint_bin: pathlib.Path | None = None) -> tuple[str, str]:
    tc = payload.get("toolCall")
    if not isinstance(tc, dict):
        return "allow", ""
    name = str(tc.get("name") or "")
    args = tc.get("args")
    if not isinstance(args, dict):
        return "allow", ""

    if name == "write_file":
        reason = check_secrets(str(args.get("Path") or ""), [str(args.get("Content") or "")])
        if reason:
            return "deny", reason
        return "allow", ""

    if name == "edit_file":
        texts = [str(args.get("Replacement") or "")]
        edits = args.get("Edits")
        if isinstance(edits, list):
            for ed in edits:
                if isinstance(ed, dict):
                    texts.append(str(ed.get("Replacement") or ""))
        reason = check_secrets(str(args.get("Path") or ""), texts)
        if reason:
            return "deny", reason
        return "allow", ""

    if name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        reason = check_pure_discord_send(cmd, reply_lint_bin=reply_lint_bin)
        if reason:
            return "deny", reason
        return "allow", ""

    return "allow", ""


def run_selftest() -> int:
    # 1. Positive allow cases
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
        dec, rsn = evaluate_payload(p)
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
        dec, rsn = evaluate_payload(payload)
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
            dec, rsn = evaluate_payload({"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}})
            if dec != "deny" or "fix=" not in rsn:
                print(f"SELFTEST_FAIL reply-lint {bad_cmd}: {dec} {rsn}", file=sys.stderr)
                return 1

    # 4. Malformed / empty input fail-open check
    for raw in ("", "{not-json", "[]", "{}"):
        try:
            obj = json.loads(raw)
            dec, _ = evaluate_payload(obj if isinstance(obj, dict) else {})
        except Exception:
            dec = "allow"
        if dec != "allow":
            print(f"SELFTEST_FAIL malformed input did not fail open: {raw!r}", file=sys.stderr)
            return 1

    # 5. Skipped guard file path allowed
    dec, _ = evaluate_payload({"toolCall": {"name": "write_file", "args": {"Path": "coo/scripts/ops-eval.py", "Content": fake_gapi}}})
    if dec != "allow":
        print("SELFTEST_FAIL skip-path regex did not allow ops-eval.py", file=sys.stderr)
        return 1

    print(f"PRE_TOOL_GUARD_SELFTEST_OK allow=7 secret_deny=3 reply_lint_deny={2 if rl_found else 0} malformed_failopen=4")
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
