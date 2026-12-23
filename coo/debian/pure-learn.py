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

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from pure_lib import atomic_write_0600, redact  # noqa: E402

_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")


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


def discover_markdown_files_checked(sources: list[str]) -> tuple[list[Path], list[str]]:
    """Expand sources into sorted unique .md file paths, reporting missing sources safely."""
    found: dict[Path, None] = {}
    missing: list[str] = []
    for raw in sources:
        p = Path(raw).expanduser()
        try:
            rp = p.resolve(strict=True)
        except (OSError, RuntimeError):
            missing.append(raw)
            continue
        if rp.is_file():
            if p.suffix.lower() == ".md" or rp.suffix.lower() == ".md":
                found[rp] = None
            continue
        if rp.is_dir():
            for root, dirs, files in os.walk(rp):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for fname in sorted(files):
                    if not fname.lower().endswith(".md"):
                        continue
                    try:
                        rf = (Path(root) / fname).resolve(strict=True)
                    except (OSError, RuntimeError):
                        continue
                    if rf.is_file():
                        found[rf] = None
    return sorted(found.keys()), missing


def discover_markdown_files(sources: list[str]) -> list[Path]:
    """Expand source directories/files into sorted unique .md file paths."""
    files, _missing = discover_markdown_files_checked(sources)
    return files


def extract_doc_metadata(path: Path) -> dict[str, Any]:
    """Extract title, H2 headings, SHA-256 of exact bytes read, and mtime with redaction."""
    raw_bytes = path.read_bytes()
    digest_hex = hashlib.sha256(raw_bytes).hexdigest()
    raw = raw_bytes.decode("utf-8", errors="replace")
    redacted = redact(raw)

    title = path.stem
    title_found = False
    h2s: list[str] = []
    fence_char = ""
    fence_len = 0

    for line in redacted.splitlines():
        stripped = line.strip()
        if fence_char:
            if stripped and len(stripped) >= fence_len and set(stripped) == {fence_char}:
                fence_char = ""
                fence_len = 0
            continue
        fm = _FENCE_OPEN_RE.match(stripped)
        if fm:
            token = fm.group(1)
            fence_char = token[0]
            fence_len = len(token)
            continue
        if stripped.startswith("# ") and not title_found:
            candidate = stripped[2:].strip()
            if candidate:
                title = candidate
                title_found = True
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
        "sha256": digest_hex,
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


def resolve_sources_and_out(args: argparse.Namespace) -> tuple[list[str], Path, Path, bool]:
    """Resolve effective sources list, state path, output digest path, and config_missing flag."""
    cfg_path = Path(args.config).expanduser()
    config_missing = (not args.source) and (not cfg_path.exists())
    cfg = load_config(cfg_path)
    if args.source:
        sources = list(args.source)
    else:
        cfg_sources = cfg.get("sources", [])
        sources = [str(s) for s in cfg_sources] if isinstance(cfg_sources, list) else []

    raw_out = args.out if args.out else (cfg.get("out") or DEFAULT_OUT_PATH)
    out_path = Path(str(raw_out)).expanduser()
    state_path = Path(args.state).expanduser()
    return sources, state_path, out_path, config_missing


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
    files, missing_sources = discover_markdown_files_checked(sources)
    for ms in missing_sources:
        print(f"WARN: missing source: {ms}", file=sys.stderr)
    current_hashes = {str(p): sha256_file(p) for p in files}
    state = load_state(state_path)
    prev_files = state.get("files", {})
    prev_hashes = {
        k: (v["sha256"] if isinstance(v, dict) else str(v))
        for k, v in prev_files.items()
    }

    added, modified, removed = compute_diff(current_hashes, prev_hashes)
    if not added and not modified and not removed and out_path.exists() and not missing_sources:
        print(f"OK: digest up to date ({len(current_hashes)} file(s)).")
        return 0

    parts = []
    if added:
        parts.append(f"+{len(added)} added")
    if modified:
        parts.append(f"~{len(modified)} modified")
    if removed:
        parts.append(f"-{len(removed)} removed")
    if missing_sources:
        parts.append(f"!{len(missing_sources)} missing source(s)")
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


def cmd_sync(
    sources: list[str],
    state_path: Path,
    out_path: Path,
    *,
    allow_empty: bool = False,
    config_missing: bool = False,
) -> int:
    """Rebuild the digest overlay and persist updated SHA-256 state (0600) idempotently."""
    files, missing_sources = discover_markdown_files_checked(sources)
    for ms in missing_sources:
        print(f"WARN: missing source: {ms}", file=sys.stderr)

    prev_state = load_state(state_path)
    prev_files = prev_state.get("files", {})
    prev_hashes = {
        k: (v["sha256"] if isinstance(v, dict) else str(v))
        for k, v in prev_files.items()
    }

    if not files and not allow_empty and (prev_hashes or missing_sources or config_missing):
        print(
            "ERROR: 0 markdown files resolved with missing/empty sources; refusing to wipe existing digest "
            "(pass --allow-empty to override).",
            file=sys.stderr,
        )
        return 1

    entries = [extract_doc_metadata(p) for p in files]
    current_hashes = {e["path"]: e["sha256"] for e in entries}

    if (
        current_hashes == prev_hashes
        and out_path.exists()
        and state_path.exists()
        and prev_state.get("out") == str(out_path)
    ):
        print(f"UNCHANGED: {len(entries)} file(s) already synced -> {out_path}")
        return 0

    digest = render_digest(entries)
    atomic_write_0600(out_path, digest)

    now = dt.datetime.now(tz=dt.timezone.utc).isoformat()
    state_payload = {
        "version": 1,
        "updated_at": now,
        "out": str(out_path),
        "files": {
            e["path"]: {"sha256": e["sha256"], "mtime": e["mtime"]}
            for e in entries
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

        pem_sample = "-----BEGIN " + "PRIVATE KEY-----\nSYNTHETICKEYDATA\n-----END " + "PRIVATE KEY-----"
        rsa_sample = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE_SYNTHETIC\n-----END " + "RSA PRIVATE KEY-----"
        fake_sk = "sk-" + "abcdefghijklmnop1234567890"
        fake_gkey = "AIza" + "Sy" + "0123456789abcdef0123456789abcde"
        fake_wh = "https://discord.com/api/webhooks/123456789/SyntheticWebhookTokenXYZ"

        doc1 = docs_dir / "runbook.md"
        doc1.write_text(
            "# Service Runbook\n"
            "\n"
            "## Deployment\n"
            "api_key=SYNTHETIC_SECRET_VALUE_123456\n"
            f"Token: {fake_sk}\n"
            f"{pem_sample}\n"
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

        # 3. Positive: digest includes titles & H2s, second --check exits 0, second --sync is truly idempotent
        digest_text = out_path.read_text(encoding="utf-8")
        assert "Service Runbook" in digest_text
        assert "Deployment" in digest_text
        assert "Rollback" in digest_text
        assert "Ops Notes" in digest_text
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 0, f"Expected OK (0) after sync, got {rc}"
        before_out_stat = out_path.stat()
        before_state_stat = state_path.stat()
        assert cmd_sync(sources, state_path, out_path) == 0
        assert out_path.stat().st_mtime_ns == before_out_stat.st_mtime_ns, "non-idempotent rewrite of digest"
        assert state_path.stat().st_mtime_ns == before_state_stat.st_mtime_ns, "non-idempotent rewrite of state"

        # 4. Negative: unified secret redaction strips prefixed env vars, Gemini keys, webhooks, tokens & PEM
        doc_secret = docs_dir / "secret-heading.md"
        doc_secret.write_text(
            "# Key Guide\n"
            f"## Using {fake_sk}\n"
            "## api_key=SYNTHETIC_SECRET_VALUE_123456\n"
            "## DISCORD_BOT_TOKEN=SYNTHETIC_BOT_TOKEN_987654\n"
            f"## GEMINI_API_KEY={fake_gkey}\n"
            "## DB_PASSWORD=SyntheticPassword999\n"
            f"## Hook {fake_wh}\n",
            encoding="utf-8",
        )
        cmd_sync(sources, state_path, out_path)
        digest_text = out_path.read_text(encoding="utf-8")
        for leaked in (
            fake_sk,
            "SYNTHETIC_SECRET_VALUE_123456",
            "SYNTHETIC_BOT_TOKEN_987654",
            fake_gkey,
            "SyntheticPassword999",
            "SyntheticWebhookTokenXYZ",
        ):
            assert leaked not in digest_text, f"secret leaked: {leaked}"
        assert "[REDACTED:API_KEY]" in digest_text
        assert "[REDACTED:GEMINI_KEY]" in digest_text
        assert "[REDACTED:DISCORD_WEBHOOK]" in digest_text
        assert "[REDACTED]" in digest_text
        redacted_key = redact(rsa_sample)
        assert "MIIE_SYNTHETIC" not in redacted_key, "PEM private key leaked!"
        assert "[REDACTED:PRIVATE_KEY]" in redacted_key

        # 5. Negative: broken symlink and symlink loop inside source dir do not crash --check or --sync
        (docs_dir / "broken.md").symlink_to(docs_dir / "does-not-exist.md")
        loop_a = docs_dir / "loop_a.md"
        loop_b = docs_dir / "loop_b.md"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        assert cmd_check(sources, state_path, out_path) == 0
        assert cmd_sync(sources, state_path, out_path) == 0

        # 6. Positive: nested code fences (~~~~ containing ```) do not leak fake headings
        doc_fence = docs_dir / "fenced.md"
        doc_fence.write_text(
            "# Real Title\n"
            "~~~~markdown\n"
            "```bash\n"
            "# Not A Title\n"
            "## Not A Section\n"
            "```\n"
            "## Still Inside Tilde Fence\n"
            "~~~~\n"
            "## Real Section\n",
            encoding="utf-8",
        )
        assert cmd_sync(sources, state_path, out_path) == 0
        digest_text = out_path.read_text(encoding="utf-8")
        assert "Real Section" in digest_text
        assert "Not A Section" not in digest_text
        assert "Still Inside Tilde Fence" not in digest_text

        # 7. Negative: modified doc detected by --check
        doc1.write_text(doc1.read_text(encoding="utf-8") + "\n## Postmortem\n", encoding="utf-8")
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 1, f"Expected DRIFT (1) for modified doc, got {rc}"

        # Resync, then test deletion
        assert cmd_sync(sources, state_path, out_path) == 0
        assert cmd_check(sources, state_path, out_path) == 0

        # 8. Negative: deleted doc detected by --check
        doc2.unlink()
        rc = cmd_check(sources, state_path, out_path)
        assert rc == 1, f"Expected DRIFT (1) for deleted doc, got {rc}"

        # 9. Negative+Positive: missing/empty sources refuse to wipe non-empty state unless --allow-empty
        assert cmd_sync(sources, state_path, out_path) == 0
        saved_digest = out_path.read_text(encoding="utf-8")
        rc_wipe = cmd_sync([str(root / "nonexistent-dir")], state_path, out_path)
        assert rc_wipe == 1, "Expected refusal (rc=1) when all sources missing"
        assert out_path.read_text(encoding="utf-8") == saved_digest, "Digest was wiped despite refusal!"
        rc_allow = cmd_sync([str(root / "nonexistent-dir")], state_path, out_path, allow_empty=True)
        assert rc_allow == 0, "Expected --allow-empty to permit empty sync"

    print("SELFTEST PASS: 9/9 checks passed.")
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
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow --sync to overwrite an existing digest with 0 files when sources are empty/missing.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.init:
        return cmd_init(Path(args.config).expanduser(), force=args.force)

    sources, state_path, out_path, config_missing = resolve_sources_and_out(args)
    if args.check:
        return cmd_check(sources, state_path, out_path)
    if args.sync:
        return cmd_sync(
            sources,
            state_path,
            out_path,
            allow_empty=args.allow_empty,
            config_missing=config_missing,
        )
    return 2


if __name__ == "__main__":
    sys.exit(main())
