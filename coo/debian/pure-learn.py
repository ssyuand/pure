#!/usr/bin/env python3
"""pure-learn.py — zero-dependency markdown doc digest & drift tracker for pure.

Scans local markdown docs/runbooks configured in ~/.config/pure/learn-sources.json
(or passed via --source), tracks SHA-256 hashes in
~/.local/state/pure/doc-learn-state.json (0600 atomic write), and rebuilds a
local digest overlay (default ~/.config/pure/LEARNED-INDEX.local.md, 0600 atomic
write) with secret/key/token redaction.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "pure" / "learn-sources.json"
DEFAULT_STATE_PATH = Path.home() / ".local" / "state" / "pure" / "doc-learn-state.json"
DEFAULT_OUT_PATH = Path.home() / ".config" / "pure" / "LEARNED-INDEX.local.md"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

# Patterns used to redact sensitive material before writing the digest overlay.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys (single-line or multi-line)
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # Common provider / token prefixes
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"), "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{16,}\b", re.IGNORECASE), "Bearer [REDACTED:TOKEN]"),
    # Generic key=value / key: value assignments
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd|private[_-]?key)"
            r"(\s*[:=]\s*)"
            r"(['\"]?)([^\s'\",;]{8,})\3"
        ),
        r"\1\2[REDACTED]",
    ),
]


def redact(text: str) -> str:
    """Strip synthetic or real secret/key/token patterns from extracted text."""
    result = text
    for pattern, repl in _SECRET_PATTERNS:
        result = pattern.sub(repl, result)
    return result


def atomic_write_0600(path: Path, content: str) -> None:
    """Atomically write UTF-8 text to path with mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_config(config_path: Path) -> dict[str, Any]:
    """Load optional JSON config; return empty dict if missing."""
    if not config_path.exists():
        return {}
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config must be a JSON object: {config_path}")
    return data


def load_state(state_path: Path) -> dict[str, Any]:
    """Load previous scan state JSON; return empty state if missing."""
    if not state_path.exists():
        return {"version": 1, "files": {}}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"version": 1, "files": {}}
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return {"version": 1, "files": {}}
    return data


def discover_markdown_files(sources: list[str]) -> list[Path]:
    """Expand source directories/files into sorted unique .md file paths."""
    found: dict[Path, None] = {}
    for raw in sources:
        p = Path(raw).expanduser()
        if not p.exists():
            continue
        if p.is_file():
            if p.suffix.lower() == ".md":
                found[p.resolve()] = None
            continue
        if p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for fname in sorted(files):
                    if fname.lower().endswith(".md"):
                        found[(Path(root) / fname).resolve()] = None
    return sorted(found.keys())


def extract_doc_metadata(path: Path) -> dict[str, Any]:
    """Extract title, H2 headings, and last-modified date with redaction."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    redacted = redact(raw)

    title = path.stem
    h2s: list[str] = []
    in_fence = False

    for line in redacted.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if stripped.startswith("# ") and title == path.stem:
            candidate = stripped[2:].strip()
            if candidate:
                title = candidate
        elif stripped.startswith("## "):
            heading = stripped[3:].strip()
            if heading:
                h2s.append(heading)

    mtime = dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.timezone.utc)
    return {
        "path": str(path),
        "title": redact(title),
        "h2": [redact(h) for h in h2s],
        "mtime": mtime.strftime("%Y-%m-%d"),
    }


def compute_diff(
    current_hashes: dict[str, str], previous_hashes: dict[str, str]
) -> tuple[list[str], list[str], list[str]]:
    """Return (added, modified, removed) sorted path lists."""
    cur_keys = set(current_hashes)
    prev_keys = set(previous_hashes)
    added = sorted(cur_keys - prev_keys)
    removed = sorted(prev_keys - cur_keys)
    modified = sorted(k for k in (cur_keys & prev_keys) if current_hashes[k] != previous_hashes[k])
    return added, modified, removed


def render_digest(entries: list[dict[str, Any]]) -> str:
    """Render the markdown digest overlay."""
    generated = dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Learned Documentation Index (auto-generated)",
        "",
        f"> Generated by `pure-learn.py` at {generated}.",
        f"> Sources indexed: {len(entries)} markdown file(s). Sensitive values redacted.",
        "",
    ]
    if not entries:
        lines.append("_No markdown sources configured or found._")
        lines.append("")
        return "\n".join(lines)

    for entry in entries:
        lines.append(f"## {entry['title']}")
        lines.append(f"- Path: `{entry['path']}`")
        lines.append(f"- Last modified: `{entry['mtime']}`")
        if entry["h2"]:
            lines.append("- Sections: " + " | ".join(entry["h2"]))
        lines.append("")
    return "\n".join(lines)


def resolve_sources_and_out(args: argparse.Namespace) -> tuple[list[str], Path, Path]:
    """Resolve effective sources list, state path, and output digest path."""
    cfg = load_config(Path(args.config).expanduser())
    if args.source:
        sources = list(args.source)
    else:
        cfg_sources = cfg.get("sources", [])
        sources = [str(s) for s in cfg_sources] if isinstance(cfg_sources, list) else []

    out_path = (
        Path(args.out).expanduser()
        if args.out
        else Path(str(cfg.get("out", DEFAULT_OUT_PATH))).expanduser()
    )
    state_path = Path(args.state).expanduser()
    return sources, state_path, out_path


def cmd_init(config_path: Path, force: bool = False) -> int:
    """Write a starter learn-sources.json config."""
    if config_path.exists() and not force:
        print(f"Config already exists: {config_path} (use --force to overwrite)")
        return 0
    template = {
        "sources": [],
        "out": str(DEFAULT_OUT_PATH),
    }
    atomic_write_0600(config_path, json.dumps(template, indent=2) + "\n")
    print(f"Initialized config: {config_path}")
    return 0


def cmd_check(sources: list[str], state_path: Path, out_path: Path) -> int:
    """Check if the digest is up to date; exit 0 if clean, 1 if drift detected."""
    files = discover_markdown_files(sources)
    current_hashes = {str(p): sha256_file(p) for p in files}
    state = load_state(state_path)
    prev_files = state.get("files", {})
    prev_hashes = {
        k: (v["sha256"] if isinstance(v, dict) else str(v))
        for k, v in prev_files.items()
    }

    added, modified, removed = compute_diff(current_hashes, prev_hashes)
    if not added and not modified and not removed and out_path.exists():
        print(f"OK: digest up to date ({len(current_hashes)} file(s)).")
        return 0

    parts = []
    if added:
        parts.append(f"+{len(added)} added")
    if modified:
        parts.append(f"~{len(modified)} modified")
    if removed:
        parts.append(f"-{len(removed)} removed")
    if not out_path.exists() and not parts:
        parts.append("digest missing")
    print("DRIFT: " + ", ".join(parts))
    for p in added:
        print(f"  + {p}")
    for p in modified:
        print(f"  ~ {p}")
    for p in removed:
        print(f"  - {p}")
    return 1


def cmd_sync(sources: list[str], state_path: Path, out_path: Path) -> int:
    """Rebuild the digest overlay and persist updated SHA-256 state (0600)."""
    files = discover_markdown_files(sources)
    entries = [extract_doc_metadata(p) for p in files]
    digest = render_digest(entries)
    atomic_write_0600(out_path, digest)

    now = dt.datetime.now(tz=dt.timezone.utc).isoformat()
    state_payload = {
        "version": 1,
        "updated_at": now,
        "out": str(out_path),
        "files": {
            str(p): {"sha256": sha256_file(p), "mtime": e["mtime"]}
            for p, e in zip(files, entries)
        },
    }
    atomic_write_0600(state_path, json.dumps(state_payload, indent=2, sort_keys=True) + "\n")
    print(f"SYNCED: {len(entries)} file(s) -> {out_path} (state: {state_path})")
    return 0


def run_selftest() -> int:
    """Positive + negative self-tests executed in an isolated temp directory."""
    with tempfile.TemporaryDirectory(prefix="pure-learn-selftest-") as td:
        root = Path(td)
        docs_dir = root / "docs"
        docs_dir.mkdir()
        state_path = root / "state" / "doc-learn-state.json"
        out_path = root / "out" / "LEARNED-INDEX.local.md"

        doc1 = docs_dir / "runbook.md"
        doc1.write_text(
            "# Service Runbook\n"
            "\n"
            "## Deployment\n"
            "api_key=SYNTHETIC_SECRET_VALUE_123456\n"
            "Token: sk-abcdefghijklmnop1234567890\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "SYNTHETICKEYDATA\n"
            "-----END PRIVATE KEY-----\n"
            "\n"
            "## Rollback\n"
            "Revert to previous tag.\n",
            encoding="utf-8",
        )
        doc2 = docs_dir / "notes.md"
        doc2.write_text("# Ops Notes\n\n## Checks\nAll green.\n", encoding="utf-8")

        sources = [str(docs_dir)]

        # 1. Negative: fresh docs not yet synced -> --check must exit 1
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 1, f"Expected DRIFT (1) for new docs, got {rc}"

        # 2. Positive: --sync builds digest & state with 0600 permissions
        rc = cmd_sync(sources, state_path, out_path)
        assert rc == 0, f"Expected sync (0), got {rc}"
        assert out_path.exists(), "Digest file was not created"
        assert state_path.exists(), "State file was not created"
        out_mode = stat.S_IMODE(out_path.stat().st_mode)
        state_mode = stat.S_IMODE(state_path.stat().st_mode)
        assert out_mode == 0o600, f"Expected digest mode 0600, got {oct(out_mode)}"
        assert state_mode == 0o600, f"Expected state mode 0600, got {oct(state_mode)}"

        # 3. Positive: digest includes titles & H2s, second --check exits 0
        digest_text = out_path.read_text(encoding="utf-8")
        assert "Service Runbook" in digest_text
        assert "Deployment" in digest_text
        assert "Rollback" in digest_text
        assert "Ops Notes" in digest_text
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 0, f"Expected OK (0) after sync, got {rc}"

        # 4. Negative: secret redaction strips synthetic tokens / private keys
        doc_secret = docs_dir / "secret-heading.md"
        doc_secret.write_text(
            "# Key Guide\n"
            "## Using sk-abcdefghijklmnop1234567890\n"
            "## api_key=SYNTHETIC_SECRET_VALUE_123456\n",
            encoding="utf-8",
        )
        cmd_sync(sources, state_path, out_path)
        digest_text = out_path.read_text(encoding="utf-8")
        assert "sk-abcdefghijklmnop1234567890" not in digest_text, "OpenAI-style token leaked!"
        assert "SYNTHETIC_SECRET_VALUE_123456" not in digest_text, "api_key value leaked!"
        assert "[REDACTED:API_KEY]" in digest_text
        assert "[REDACTED]" in digest_text
        redacted_key = redact(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE_SYNTHETIC\n-----END RSA PRIVATE KEY-----"
        )
        assert "MIIE_SYNTHETIC" not in redacted_key, "PEM private key leaked!"
        assert "[REDACTED:PRIVATE_KEY]" in redacted_key

        # 5. Negative: modified doc detected by --check
        doc1.write_text(doc1.read_text(encoding="utf-8") + "\n## Postmortem\n", encoding="utf-8")
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 1, f"Expected DRIFT (1) for modified doc, got {rc}"

        # Resync, then test deletion
        assert cmd_sync(sources, state_path, out_path) == 0
        assert cmd_check(sources, state_path, out_path) == 0

        # 6. Negative: deleted doc detected by --check
        doc2.unlink()
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 1, f"Expected DRIFT (1) for deleted doc, got {rc}"

    print("SELFTEST PASS: 6/6 checks passed.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pure-learn.py",
        description="Build and drift-check a local markdown digest overlay for pure.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Exit 0 if up to date, 1 if drift.")
    mode.add_argument("--sync", action="store_true", help="Rebuild digest overlay and state JSON.")
    mode.add_argument("--init", action="store_true", help="Create starter learn-sources.json.")
    mode.add_argument("--selftest", action="store_true", help="Run isolated self-tests.")

    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Config JSON path.")
    parser.add_argument("--state", default=str(DEFAULT_STATE_PATH), help="State JSON path.")
    parser.add_argument("--out", default=None, help="Override digest output path.")
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        help="Markdown file or directory to scan (repeatable; overrides config sources).",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing config on --init.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.init:
        return cmd_init(Path(args.config).expanduser(), force=args.force)

    sources, state_path, out_path = resolve_sources_and_out(args)
    if args.check:
        return cmd_check(sources, state_path, out_path)
    if args.sync:
        return cmd_sync(sources, state_path, out_path)
    return 2


if __name__ == "__main__":
    sys.exit(main())
