#!/usr/bin/env python3
"""Smart Risk-Aware Wave Delivery & ADR Guard + Auto-Split Recommender (zero-dep stdlib).

Inspects a git commit range (`--base <ref> --head <ref>`) and evaluates coupling,
blast-radius risk, and architectural decision record (ADR) coverage rather than
relying on naive flat file-count limits:
  - Classifies every non-excluded production file into both its deterministic
    `subsystem` and its deployment/runtime `surface` (`client`, `server`,
    `infra`, `guards`, `rust-bin:<crate>`, `rust-workspace`, `pkg:*`, `area:*`,
    `root`).
  - Cohesive single-surface changes PASS cleanly (even with 15-30+ files) so
    focused single-surface refactors or features are never mechanically split.
  - Computes a transparent risk-weighted blast-radius score incorporating:
      * Deployment-surface mixing (`>= 2` surfaces compounds rollback risk),
      * Subsystem spread (`>= 3` subsystems with `>= 8` prod files),
      * Critical-surface 2x path weighting (`killswitch`, `firewall`, `auth`,
        `security`, `deploy`, `hooks`, `pre-push`, `pre-tool-guard`, `systemd`,
        `migration`, `update`, `fsm`, `ratchet`, `.service`/`.timer`/`.nft`),
      * Multi-surface churn scatter (`>= 1500` prod lines across `>= 2` surfaces),
      * Extreme multi-subsystem sprawl (`>= 30` prod files across `>= 2` subsystems).
  - Smart ADR enforcement (auto-enabled when repo tracks `docs/DECISIONS.md` or
    `docs/**/ADR-*.md`): triggers ONLY on genuine structural/architectural
    changes (new guard/spec/workflow, new crate/service/subsystem, high-risk
    cross-surface changes `risk_score >= 26`, or critical-surface churn
    `>= 300` lines) — never nagging on routine bugfixes, helper edits, docs, or
    tests. Requires net additions (`added > 0`) to `docs/DECISIONS.md` or a
    `docs/**/ADR-*.md` file.
  - Automatically groups changed files into dependency-ordered waves
    (foundation -> server/guards -> client/binaries -> infra/CI) and emits a
    concrete `recommended_waves` structure plus a ready-to-run
    `pure-tasks.py plan-waves ...` command (`--suggest-plan` or on FAIL/JSON).
  - Supports an explicit, auditable commit trailer `Wave-Scope: <reason>`
    (>= 16 non-whitespace chars; rejects empty, short, space-padded, low-entropy,
    and boilerplate reasons) surfaced explicitly in both JSON and text output.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile

# Blast-radius & ADR gate defaults (transparent, deterministic, mutation-tested).
MAX_CROSS_SUBSYSTEMS = 3
MAX_CROSS_FILES = 8
MAX_MULTI_SURFACE_RISK_SCORE = 36
MAX_MULTI_SURFACE_CHURN = 1500
MAX_MULTI_SUBSYSTEM_SPRAWL = 30
CRITICAL_FILE_WEIGHT = 2
CRITICAL_CROSS_BONUS = 3
SURFACE_COUPLING_WEIGHT = 10
SUBSYSTEM_COUPLING_WEIGHT = 4
CHURN_SCATTER_MEDIUM_THRESHOLD = 600
CHURN_SCATTER_MEDIUM_BONUS = 6
CHURN_SCATTER_HIGH_BONUS = 15
ADR_RISK_THRESHOLD = 26
ADR_CRITICAL_CHURN_THRESHOLD = 300
MIN_WAVE_SCOPE_NON_WS = 16

# Test file conventions matched to coo/scripts/check-test-ratchet.py.
_TEST_SUFFIXES = (
    "_test.py",
    "_test.rs",
    "_test.go",
    ".test.js",
    ".test.mjs",
    ".test.cjs",
    ".test.ts",
    ".test.jsx",
    ".test.tsx",
    ".spec.js",
    ".spec.mjs",
    ".spec.cjs",
    ".spec.ts",
    ".spec.jsx",
    ".spec.tsx",
)

_LOCKFILE_NAMES = frozenset(
    {
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "go.sum",
        "flake.lock",
    }
)

_BINARY_ASSET_EXTS = frozenset(
    {
        ".gz",
        ".tgz",
        ".zip",
        ".tar",
        ".zst",
        ".br",
        ".xz",
        ".bz2",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".avif",
        ".bmp",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".pdf",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".ogg",
        ".opus",
        ".flac",
    }
)

_CRITICAL_SUBSTRINGS: tuple[tuple[str, str], ...] = (
    ("killswitch", "killswitch"),
    ("kill-switch", "killswitch"),
    ("kill_switch", "killswitch"),
    ("firewall", "firewall"),
    ("nftables", "firewall"),
    ("iptables", "firewall"),
    ("pre-push", "pre-push"),
    ("pre_push", "pre-push"),
    ("pre-tool-guard", "pre-tool-guard"),
    ("pre_tool_guard", "pre-tool-guard"),
    ("systemd", "systemd"),
    ("migration", "migration"),
    ("ratchet", "ratchet"),
)

_CRITICAL_TOKENS = frozenset(
    {
        "auth",
        "authn",
        "authz",
        "security",
        "deploy",
        "hook",
        "hooks",
        "update",
        "updater",
        "fsm",
        "service",
        "timer",
        "nft",
    }
)

_FOUNDATION_CRATES = frozenset({"pure-common", "pure-fsm"})
_SERVER_INFRA_SUBDIRS = frozenset({"ops", "scripts", "deploy", "infra", "systemd"})
_CLIENT_TOP_DIRS = frozenset({"client-ref", "client", "frontend", "web", "ui", "mobile", "desktop"})
_SERVER_TOP_DIRS = frozenset({"server", "backend", "api", "services"})
_INFRA_TOP_DIRS = frozenset({"openwrt", "infra", "ops", "deploy", "systemd", "docker", "k8s", "terraform", "ansible"})
_PKG_TOP_DIRS = frozenset({"packages", "crates", "libs", "apps", "modules"})
_INFRA_EXTS = frozenset({".service", ".timer", ".path", ".plist", ".nft"})

_ADR_BASENAME_RE = re.compile(r"^adr-.+\.(?:md|json)$", re.IGNORECASE)
_TRAILER_KEY_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$")
_CHERRY_PICK_TRAILER_RE = re.compile(r"^\(cherry picked from commit [0-9a-f]+\)$")
_TEMPLATE_PLACEHOLDER_RE = re.compile(r"<[^>\n]{1,120}>")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_ADR_MIN_ALNUM_CHARS = 20
_ADR_MIN_ALPHA_CHARS = 12
_ADR_MIN_UNIQUE_CHARS = 6
WAVE_SCOPE_LINE_RE = re.compile(r"^Wave-Scope:[ \t]*(.*)$", re.MULTILINE)
_DECISION_EN_RE = re.compile(
    r"^[ \t]*(?:[-*][ \t]+)?(?:\*\*)?Decision(?:\s*/\s*Change)?(?:\*\*)?[ \t]*:[ \t]*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_DECISION_ZH_RE = re.compile(
    r"^[ \t]*(?:[-*][ \t]+)?(?:\*\*)?(?:決議|決定)(?:\*\*)?[ \t]*[：:][ \t]*(.+)$",
    re.MULTILINE,
)
_TRADEOFF_EN_RE = re.compile(
    r"^[ \t]*(?:[-*][ \t]+)?(?:\*\*)?(?:Trade-?offs?(?:\s*(?:&|and|/)\s*Why)?|Why|Rationale)(?:\*\*)?[ \t]*:[ \t]*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_TRADEOFF_ZH_RE = re.compile(
    r"^[ \t]*(?:[-*][ \t]+)?(?:\*\*)?(?:取捨(?:與原因|與理由)?|原因|理由|為何)(?:\*\*)?[ \t]*[：:][ \t]*(.+)$",
    re.MULTILINE,
)
_RATIONALE_STUB_EXACT = frozenset({"ok", "yes", "no", "na", "none", "todo", "tbd", "wip", "fix", "skip", "test", "idk", "same"})
_BOILERPLATE_EXACT = frozenset(
    {
        "todo",
        "tbd",
        "wip",
        "temp",
        "temporary",
        "test",
        "testing",
        "skip",
        "bypass",
        "override",
        "ignore",
        "disable",
        "none",
        "na",
        "idk",
        "misc",
        "other",
        "update",
        "updates",
        "refactor",
        "cleanup",
        "changes",
        "bigchange",
        "largechange",
        "monolithic",
        "monolithicpush",
        "needed",
        "necessary",
        "urgent",
        "hotfix",
        "fix",
        "fixes",
        "because",
        "justbecause",
        "trustme",
        "approved",
        "noreason",
        "placeholder",
        "placeholderreason",
        "placeholderreasonhere",
        "dummy",
        "dummyreason",
        "loremipsum",
        "bypasswaveguard",
        "bypasswaveguardnow",
        "skipwaveguard",
        "skipwaveguardnow",
        "overridewaveguard",
        "overridewaveguardnow",
        "ignorewaveguard",
        "disablewaveguard",
        "waveguardskip",
        "waveguardoverride",
        "waveguardbypass",
    }
)
_BOILERPLATE_PREFIX_RE = re.compile(
    r"^(?:todo|tbd|wip|placeholder|dummy|lorem\s+ipsum|n/?a|no\s+reason|just\s+because|trust\s+me)\b",
    re.IGNORECASE,
)
_BOILERPLATE_BYPASS_RE = re.compile(
    r"\b(?:bypass|skip|override|ignore|disable)\s+(?:the\s+)?wave[\s-]?guard\b",
    re.IGNORECASE,
)


def _norm_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_adr_doc_path(rel_path: str) -> bool:
    """Return True iff `rel_path` is `docs/DECISIONS.md` or `docs/**/ADR-*.{md,json}`."""
    norm = _norm_path(rel_path)
    if norm == "docs/DECISIONS.md":
        return True
    if norm.startswith("docs/"):
        name = norm.rsplit("/", 1)[-1]
        if _ADR_BASENAME_RE.match(name):
            return True
    return False


def is_test_file(rel_path: str) -> bool:
    norm = _norm_path(rel_path)
    parts = norm.split("/")
    name = parts[-1]
    if "tests" in parts[:-1] or "__tests__" in parts[:-1]:
        return True
    if name.startswith("test_") or name.endswith(_TEST_SUFFIXES):
        return True
    if name in ("ops-eval.py", "check-test-ratchet.py") or "selftest" in name:
        return True
    return False


def exclusion_reason(rel_path: str) -> str | None:
    """Return non-None exclusion category if `rel_path` is a non-production file."""
    norm = _norm_path(rel_path)
    parts = norm.split("/")
    name = parts[-1]
    lower_name = name.lower()
    ext = pathlib.PurePosixPath(norm).suffix.lower()

    if is_test_file(norm):
        return "test_file"
    if ext == ".md" or is_adr_doc_path(norm):
        return "docs"
    if lower_name.startswith("llms") and lower_name.endswith(".txt"):
        return "llms_bundle"
    if name in _LOCKFILE_NAMES:
        return "lockfile"
    if ext in _BINARY_ASSET_EXTS:
        return "binary_asset"
    return None


def classify_subsystem(rel_path: str) -> str:
    """Deterministically classify `rel_path` into its subsystem boundary."""
    norm = _norm_path(rel_path)
    parts = [p for p in norm.split("/") if p]
    if len(parts) <= 1:
        return "root"
    dirs = parts[:-1]
    if dirs[0] == "coo" and len(dirs) >= 2 and dirs[1] == "rust":
        if len(dirs) >= 3:
            return f"coo/rust/{dirs[2]}"
        return "coo/rust"
    if dirs[0] == "coo" and len(dirs) >= 4 and dirs[1] == "gemini" and dirs[2] == "plugins":
        return f"coo/gemini/plugins/{dirs[3]}"
    if dirs[0] == "client-ref":
        return "client-ref"
    if dirs[0] == "server" and len(dirs) >= 2:
        return f"server/{dirs[1]}"
    if dirs[0] == ".github" and len(dirs) >= 2 and dirs[1] == "workflows":
        return ".github/workflows"
    if len(dirs) >= 2:
        return f"{dirs[0]}/{dirs[1]}"
    return dirs[0]


def classify_surface(rel_path: str) -> str:
    """Classify `rel_path` into its deployment/runtime/rollback surface."""
    norm = _norm_path(rel_path)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return "root"
    name = parts[-1]
    ext = pathlib.PurePosixPath(norm).suffix.lower()
    dirs = parts[:-1]

    if not dirs:
        if name == "launch.sh" or ext in _INFRA_EXTS or name.startswith(("Dockerfile", "docker-compose")):
            return "infra"
        return "root"

    d0 = dirs[0]
    d1 = dirs[1] if len(dirs) >= 2 else ""

    if d0 == "coo":
        if d1 == "rust":
            if len(dirs) >= 3:
                return f"rust-bin:{dirs[2]}"
            return "rust-workspace"
        if d1 in ("scripts", "hooks", "specs", "gemini"):
            return "guards"
        if d1 in ("debian", "macos", "windows", "bin"):
            return "infra"
        return f"area:coo/{d1}" if d1 else "area:coo"

    if d0 == ".githooks" or (d0 == ".github" and d1 == "workflows"):
        return "guards"

    if d0 in _CLIENT_TOP_DIRS:
        return "client"

    if d0 == "server":
        if d1 in _SERVER_INFRA_SUBDIRS:
            return "infra"
        return "server"

    if d0 in _SERVER_TOP_DIRS:
        return "server"

    if d0 in _INFRA_TOP_DIRS or ext in _INFRA_EXTS or name.startswith(("Dockerfile", "docker-compose")):
        return "infra"

    if d0 in _PKG_TOP_DIRS and d1:
        return f"pkg:{d0}/{d1}"

    return f"area:{d0}"


def detect_critical_tags(rel_path: str) -> list[str]:
    """Return sorted high-risk surface tags matched by `rel_path`."""
    norm_low = _norm_path(rel_path).lower()
    found: set[str] = set()
    for needle, label in _CRITICAL_SUBSTRINGS:
        if needle in norm_low:
            found.add(label)
    tokens = [tok for tok in re.split(r"[/._-]+", norm_low) if tok]
    for tok in tokens:
        if tok in _CRITICAL_TOKENS:
            found.add(tok)
    return sorted(found)


def make_file_entry(
    rel_path: str,
    churn_lines: int,
    *,
    status: str = "M",
    is_new_subsystem: bool = False,
) -> dict[str, object]:
    """Construct a normalized production file record for scoring, ADR checks, and planning."""
    norm = _norm_path(rel_path)
    tags = detect_critical_tags(norm)
    return {
        "path": norm,
        "status": status,
        "subsystem": classify_subsystem(norm),
        "surface": classify_surface(norm),
        "churn_lines": max(0, int(churn_lines)),
        "critical_tags": tags,
        "weight": CRITICAL_FILE_WEIGHT if tags else 1,
        "is_new_subsystem": bool(is_new_subsystem),
    }


def extract_final_trailer_values(commit_body: str, key: str) -> list[str]:
    """Extract values for `key` strictly from the final git trailer paragraph.

    Never matches the subject line (requires a preceding blank line) or mid-body
    prose paragraphs; every line in the final paragraph must be a valid RFC822-
    style trailer (`Key: value`), continuation (`  ...`), or git cherry-pick note.
    """
    lines = (commit_body or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return []
    start = len(lines)
    while start > 0 and lines[start - 1].strip():
        start -= 1
    # Must be separated from the subject line by at least one blank line.
    if start == 0:
        return []
    para = lines[start:]

    parsed: list[tuple[str, str]] = []
    for idx, ln in enumerate(para):
        m = _TRAILER_KEY_RE.match(ln)
        if m:
            parsed.append((m.group(1), m.group(2).strip()))
            continue
        if _CHERRY_PICK_TRAILER_RE.match(ln.strip()):
            continue
        if idx > 0 and parsed and ln[:1] in (" ", "\t") and ln.strip():
            prev_k, prev_v = parsed[-1]
            parsed[-1] = (prev_k, f"{prev_v} {ln.strip()}".strip())
            continue
        # Non-trailer prose inside the final paragraph => not a git trailer block.
        return []

    if not parsed:
        return []
    return [val for k, val in parsed if k == key]


def validate_wave_scope_reason(
    raw_reason: str,
    *,
    min_non_ws: int = MIN_WAVE_SCOPE_NON_WS,
) -> tuple[bool, str]:
    """Validate a `Wave-Scope:` trailer reason fail-closed.

    Requires at least `min_non_ws` non-whitespace characters and rejects empty,
    template placeholders (`<...>`), low-entropy, non-descriptive, repeated-token,
    low-word-diversity, and boilerplate/bypass justifications.
    """
    reason = (raw_reason or "").strip()
    if not reason:
        return False, "empty"
    if _TEMPLATE_PLACEHOLDER_RE.search(reason):
        return False, "template_placeholder"
    compact = "".join(reason.split())
    if len(compact) < min_non_ws:
        return False, f"too_short({len(compact)}<{min_non_ws}_non_ws)"
    alpha_count = sum(1 for ch in compact if ch.isalpha())
    if alpha_count < min(8, min_non_ws):
        return False, "non_descriptive"
    if len(set(compact.lower())) < min(5, min_non_ws):
        return False, "low_entropy"
    words = [re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", w.lower()) for w in reason.split()]
    non_empty_words = [w for w in words if w]
    if len(non_empty_words) >= 2 and len(set(non_empty_words)) == 1:
        return False, "repeated_tokens"
    if len(non_empty_words) >= 4:
        uniq_words = len(set(non_empty_words))
        if uniq_words <= 2 or (uniq_words / len(non_empty_words)) < 0.45:
            return False, "low_word_diversity"
    norm_alnum = re.sub(r"[^a-z0-9]+", "", reason.lower())
    if norm_alnum in _BOILERPLATE_EXACT:
        return False, "boilerplate"
    if _BOILERPLATE_PREFIX_RE.search(reason):
        return False, "boilerplate_prefix"
    if _BOILERPLATE_BYPASS_RE.search(reason):
        return False, "boilerplate_bypass"
    return True, "ok"


def _has_rationale_substance(raw_val: str, *, is_cjk: bool) -> bool:
    cleaned = re.sub(r"[*_`~]+", "", (raw_val or "").strip()).strip()
    if not cleaned:
        return False
    if _TEMPLATE_PLACEHOLDER_RE.search(cleaned):
        return False
    compact = "".join(cleaned.split())
    norm = re.sub(r"[^a-z0-9]+", "", cleaned.lower())
    if norm in _RATIONALE_STUB_EXACT:
        return False
    min_chars = 4 if is_cjk else 6
    if len(compact) < min_chars:
        return False
    if sum(1 for ch in compact if ch.isalpha()) < (3 if is_cjk else 4):
        return False
    if len(set(compact.lower())) < (3 if is_cjk else 4):
        return False
    words = [re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", w.lower()) for w in cleaned.split()]
    non_empty_words = [w for w in words if w]
    if len(non_empty_words) >= 2 and len(set(non_empty_words)) == 1:
        return False
    return True


def extract_decision_rationale(commit_body: str) -> dict[str, str] | None:
    """Return `{"decision": ..., "tradeoff_why": ...}` iff body states both Decision and Trade-off/Why with substance."""
    body = commit_body or ""
    decision_val: str | None = None
    for rx, is_cjk in ((_DECISION_EN_RE, False), (_DECISION_ZH_RE, True)):
        for m in rx.finditer(body):
            cand = m.group(1).strip()
            if _has_rationale_substance(cand, is_cjk=is_cjk):
                decision_val = cand
                break
        if decision_val is not None:
            break

    tradeoff_val: str | None = None
    for rx, is_cjk in ((_TRADEOFF_EN_RE, False), (_TRADEOFF_ZH_RE, True)):
        for m in rx.finditer(body):
            cand = m.group(1).strip()
            if _has_rationale_substance(cand, is_cjk=is_cjk):
                tradeoff_val = cand
                break
        if tradeoff_val is not None:
            break

    if decision_val is not None and tradeoff_val is not None:
        return {"decision": decision_val[:120], "tradeoff_why": tradeoff_val[:120]}
    return None


def _wave_tier_for_entry(entry: dict[str, object]) -> tuple[int, str, str]:
    surface = str(entry["surface"])
    subsystem = str(entry["subsystem"])
    if subsystem == "coo/specs" or surface == "rust-workspace":
        return (0, "foundation", surface)
    if surface.startswith("rust-bin:") and surface.split(":", 1)[1] in _FOUNDATION_CRATES:
        return (0, "foundation", surface)
    if surface == "server":
        return (1, "server", surface)
    if surface == "guards" and subsystem != ".github/workflows":
        return (1, "guards", surface)
    if surface == "client":
        return (2, "client", surface)
    if surface.startswith("rust-bin:"):
        return (2, "binary", surface)
    if surface.startswith(("pkg:", "area:")):
        return (2, "module", surface)
    if surface == "infra":
        return (3, "infra", surface)
    if subsystem == ".github/workflows":
        return (3, "ci", ".github/workflows")
    return (3, "root", surface)


def _wave_label(idx: int) -> str:
    if idx < 26:
        return f"wave-{chr(ord('a') + idx)}"
    return f"wave-{idx + 1}"


def build_recommended_waves(
    entries: list[dict[str, object]],
    *,
    repo_name: str = "repo",
) -> tuple[list[dict[str, object]], str]:
    """Group changed files into deterministic dependency-ordered waves + CLI command."""
    if not entries:
        return [], ""

    distinct_surfaces = {str(e["surface"]) for e in entries}
    distinct_subsystems = {str(e["subsystem"]) for e in entries}
    split_by_subsystem = len(distinct_surfaces) == 1 and len(distinct_subsystems) >= 2

    grouped: dict[tuple[int, str, str], list[dict[str, object]]] = {}
    for entry in entries:
        tier_rank, tier_label, default_key = _wave_tier_for_entry(entry)
        group_key = str(entry["subsystem"]) if split_by_subsystem else default_key
        grouped.setdefault((tier_rank, tier_label, group_key), []).append(entry)

    sorted_keys = sorted(grouped.keys(), key=lambda k: (k[0], k[2], k[1]))
    waves: list[dict[str, object]] = []
    for idx, (tier_rank, tier_label, group_key) in enumerate(sorted_keys):
        items = sorted(grouped[(tier_rank, tier_label, group_key)], key=lambda x: str(x["path"]))
        wave_id = _wave_label(idx)
        letter = chr(ord("A") + idx) if idx < 26 else str(idx + 1)
        subs = sorted({str(it["subsystem"]) for it in items})
        surf = str(items[0]["surface"])
        churn = sum(int(it["churn_lines"]) for it in items)
        crit_files = [str(it["path"]) for it in items if it["critical_tags"]]
        crit_tags = sorted({tag for it in items for tag in it["critical_tags"]})
        depends_on = [waves[-1]["wave"]] if waves else []

        sub_summary = ", ".join(subs[:3]) + (f" (+{len(subs) - 3})" if len(subs) > 3 else "")
        title = re.sub(r":{2,}", ":", f"Wave {letter} ({group_key}): {sub_summary}")
        crit_note = f"; critical={','.join(crit_tags)}" if crit_tags else ""
        if idx == 0:
            raw_why = f"Land {tier_label} surface {group_key} first ({len(items)} files, {churn} churn lines{crit_note})"
        else:
            raw_why = (
                f"Isolate {tier_label} surface {group_key} ({len(items)} files, {churn} churn lines{crit_note}) "
                f"after {depends_on[0]} is verified"
            )
        why = re.sub(r":{2,}", ":", raw_why)
        waves.append(
            {
                "wave": wave_id,
                "order": idx + 1,
                "tier_rank": tier_rank,
                "tier": tier_label,
                "surface": surf,
                "group": group_key,
                "subsystems": subs,
                "files": [str(it["path"]) for it in items],
                "file_count": len(items),
                "churn_lines": churn,
                "critical_files": crit_files,
                "depends_on": depends_on,
                "title": title,
                "why": why,
            }
        )

    if len(waves) >= 2:
        raw_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", repo_name.strip().lower()).strip("-._")
        slug = (raw_slug[:48].rstrip("-._")) or "work"
        cmd_parts = [
            "python3",
            "coo/scripts/pure-tasks.py",
            "plan-waves",
            "--prefix",
            f"{slug}-split",
            "--repo",
            repo_name,
            "--src-msg",
            "<msg_id>",
        ]
        for w in waves[:26]:
            cmd_parts.extend(["--wave", f"{w['title']}::{w['why']}"])
        suggested_cmd = " ".join(shlex.quote(p) for p in cmd_parts)
    else:
        suggested_cmd = ""

    return waves, suggested_cmd


def evaluate_blast_radius(
    entries: list[dict[str, object]],
    wave_scope_overrides: list[dict[str, str]],
    rejected_trailers: list[dict[str, str]],
    *,
    max_cross_subsystems: int = MAX_CROSS_SUBSYSTEMS,
    max_cross_files: int = MAX_CROSS_FILES,
    max_risk_score: int = MAX_MULTI_SURFACE_RISK_SCORE,
    max_multi_surface_churn: int = MAX_MULTI_SURFACE_CHURN,
    max_sprawl_files: int = MAX_MULTI_SUBSYSTEM_SPRAWL,
    critical_weight: int = CRITICAL_FILE_WEIGHT,
    critical_cross_bonus: int = CRITICAL_CROSS_BONUS,
    repo_has_adr: bool = False,
    adr_files_updated: list[str] | None = None,
    adr_risk_threshold: int = ADR_RISK_THRESHOLD,
    adr_critical_churn: int = ADR_CRITICAL_CHURN_THRESHOLD,
    rationale_commits: list[dict[str, str]] | None = None,
    require_rationale: bool = True,
    repo_name: str = "repo",
) -> dict[str, object]:
    """Compute transparent risk-weighted blast-radius + smart ADR + rationale verdict."""
    prod_files = len(entries)
    subsystems: dict[str, int] = {}
    surfaces: dict[str, int] = {}
    surface_churn: dict[str, int] = {}
    critical_files: list[dict[str, object]] = []
    prod_churn_lines = 0
    weighted_files = 0
    new_guard_files: list[str] = []
    new_subsystems: set[str] = set()

    for entry in entries:
        path_s = str(entry["path"])
        st = str(entry.get("status", "M"))
        sub = str(entry["subsystem"])
        surf = str(entry["surface"])
        churn = int(entry["churn_lines"])
        tags = list(entry["critical_tags"])
        w = critical_weight if tags else 1
        subsystems[sub] = subsystems.get(sub, 0) + 1
        surfaces[surf] = surfaces.get(surf, 0) + 1
        surface_churn[surf] = surface_churn.get(surf, 0) + churn
        prod_churn_lines += churn
        weighted_files += w
        if tags:
            critical_files.append({"path": path_s, "surface": surf, "tags": tags})
        if st == "A" and surf == "guards":
            new_guard_files.append(path_s)
        if st == "A" and bool(entry.get("is_new_subsystem")) and sub != "root":
            new_subsystems.add(sub)

    subsystems = dict(sorted(subsystems.items()))
    surfaces = dict(sorted(surfaces.items()))
    surface_churn = dict(sorted(surface_churn.items()))
    critical_files.sort(key=lambda item: str(item["path"]))
    new_guard_files.sort()
    sorted_new_subsystems = sorted(new_subsystems)

    subsystem_count = len(subsystems)
    surface_count = len(surfaces)
    critical_file_count = len(critical_files)

    if prod_churn_lines > 0 and surface_churn:
        max_surf_churn = max(surface_churn.values())
        churn_concentration = round(max_surf_churn / prod_churn_lines, 3)
        secondary_surface_churn = prod_churn_lines - max_surf_churn
    else:
        churn_concentration = 1.0
        secondary_surface_churn = 0

    surface_coupling_points = max(0, surface_count - 1) * SURFACE_COUPLING_WEIGHT
    subsystem_coupling_points = max(0, subsystem_count - 1) * SUBSYSTEM_COUPLING_WEIGHT
    critical_cross_points = (critical_file_count * critical_cross_bonus) if surface_count >= 2 else 0
    if surface_count >= 2 and prod_churn_lines >= max_multi_surface_churn:
        churn_scatter_points = CHURN_SCATTER_HIGH_BONUS + ((prod_churn_lines - max_multi_surface_churn) // 500) * 5
    elif surface_count >= 2 and prod_churn_lines >= CHURN_SCATTER_MEDIUM_THRESHOLD:
        churn_scatter_points = CHURN_SCATTER_MEDIUM_BONUS
    else:
        churn_scatter_points = 0

    risk_score = (
        weighted_files
        + surface_coupling_points
        + subsystem_coupling_points
        + critical_cross_points
        + churn_scatter_points
    )
    risk_breakdown = {
        "weighted_files": weighted_files,
        "surface_coupling": surface_coupling_points,
        "subsystem_coupling": subsystem_coupling_points,
        "critical_cross_surface": critical_cross_points,
        "churn_scatter": churn_scatter_points,
    }

    cohesive = surface_count <= 1 and subsystem_count <= 1

    triggered: list[str] = []
    if subsystem_count >= max_cross_subsystems and prod_files >= max_cross_files:
        triggered.append(
            f"cross_subsystem_entanglement:subsystems={subsystem_count}>={max_cross_subsystems},"
            f"prod_files={prod_files}>={max_cross_files}"
        )
    if surface_count >= 2 and risk_score >= max_risk_score:
        triggered.append(
            f"high_risk_multi_surface:surfaces={surface_count}>=2,"
            f"risk_score={risk_score}>={max_risk_score}"
        )
    if surface_count >= 2 and prod_churn_lines >= max_multi_surface_churn:
        triggered.append(
            f"high_churn_multi_surface:surfaces={surface_count}>=2,"
            f"prod_churn_lines={prod_churn_lines}>={max_multi_surface_churn}"
        )
    if subsystem_count >= 2 and prod_files >= max_sprawl_files:
        triggered.append(
            f"extreme_multi_subsystem_sprawl:subsystems={subsystem_count}>=2,"
            f"prod_files={prod_files}>={max_sprawl_files}"
        )

    # Smart ADR enforcement: only when repo tracks ADRs AND push makes a genuine structural change.
    adr_updated = sorted(adr_files_updated or [])
    adr_triggers: list[str] = []
    if repo_has_adr and prod_files > 0:
        if new_guard_files:
            adr_triggers.append(f"new_guard_or_spec:{','.join(new_guard_files[:3])}")
        if sorted_new_subsystems:
            adr_triggers.append(f"new_subsystem:{','.join(sorted_new_subsystems[:3])}")
        if surface_count >= 2 and risk_score >= adr_risk_threshold:
            adr_triggers.append(f"cross_surface_architectural:surfaces={surface_count},risk_score={risk_score}>={adr_risk_threshold}")
        if critical_file_count >= 1 and prod_churn_lines >= adr_critical_churn:
            adr_triggers.append(f"critical_surface_churn:critical={critical_file_count},churn={prod_churn_lines}>={adr_critical_churn}")

    adr_required = bool(adr_triggers)
    adr_satisfied = (not adr_required) or bool(adr_updated)
    if adr_required and not adr_updated:
        triggered.append(f"missing_adr:{';'.join(adr_triggers)}")

    # Per-push decision & trade-off rationale gate: any push touching prod files must
    # either update an ADR file OR include Decision + Trade-off/Why in a prod commit message.
    rat_commits = list(rationale_commits or [])
    rationale_required = bool(require_rationale and prod_files > 0)
    rationale_satisfied = (not rationale_required) or bool(adr_updated) or bool(rat_commits)
    if rationale_required and not rationale_satisfied:
        triggered.append("missing_decision_rationale:prod_change_lacks_decision_and_tradeoff_or_adr")

    overridden = bool(triggered and wave_scope_overrides)
    ok = (not triggered) or overridden
    violations = [] if ok else list(triggered)
    if not ok and rejected_trailers:
        for rej in rejected_trailers:
            violations.append(f"invalid_wave_scope_trailer:{rej['commit']}:{rej['error']}")

    status = "PASS_OVERRIDE" if overridden else ("PASS" if ok else "FAIL")
    recommended_waves, suggested_plan_cmd = build_recommended_waves(entries, repo_name=repo_name)

    return {
        "ok": ok,
        "status": status,
        "cohesive": cohesive,
        "overridden": overridden,
        "prod_files": prod_files,
        "weighted_files": weighted_files,
        "critical_file_count": critical_file_count,
        "critical_files": critical_files,
        "subsystems": subsystems,
        "subsystem_count": subsystem_count,
        "surfaces": surfaces,
        "surface_count": surface_count,
        "surface_churn": surface_churn,
        "prod_churn_lines": prod_churn_lines,
        "churn_concentration": churn_concentration,
        "secondary_surface_churn": secondary_surface_churn,
        "risk_score": risk_score,
        "risk_threshold": max_risk_score,
        "risk_breakdown": risk_breakdown,
        "repo_has_adr": bool(repo_has_adr),
        "adr_required": adr_required,
        "adr_satisfied": adr_satisfied,
        "adr_triggers": adr_triggers,
        "adr_files_updated": adr_updated,
        "rationale_required": rationale_required,
        "rationale_satisfied": rationale_satisfied,
        "rationale_commits": rat_commits,
        "triggered_violations": triggered,
        "violations": violations,
        "wave_scope_overrides": list(wave_scope_overrides),
        "rejected_wave_scope_trailers": list(rejected_trailers),
        "recommended_waves": recommended_waves,
        "suggested_plan_cmd": suggested_plan_cmd,
    }


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        timeout=30,
    )


def _parse_name_status_z(raw: bytes) -> list[tuple[str, str | None, str]]:
    tokens = raw.decode("utf-8", errors="replace").split("\0")
    out: list[tuple[str, str | None, str]] = []
    i = 0
    n = len(tokens)
    while i < n:
        st = tokens[i]
        if not st:
            i += 1
            continue
        if st[0] in ("R", "C"):
            if i + 2 >= n:
                break
            out.append((st, tokens[i + 1], tokens[i + 2]))
            i += 3
        else:
            if i + 1 >= n:
                break
            out.append((st, None, tokens[i + 1]))
            i += 2
    return out


def _parse_numstat_z(raw: bytes) -> dict[str, tuple[int, int, bool]]:
    tokens = raw.decode("utf-8", errors="replace").split("\0")
    stats: dict[str, tuple[int, int, bool]] = {}
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.split("\t", 2)
        if len(parts) < 3:
            i += 1
            continue
        add_s, del_s, path_s = parts
        is_bin = add_s == "-" or del_s == "-"
        added = 0 if is_bin else int(add_s)
        deleted = 0 if is_bin else int(del_s)
        if path_s == "":
            if i + 2 >= n:
                break
            new_path = tokens[i + 2]
            stats[new_path] = (added, deleted, is_bin)
            i += 3
        else:
            stats[path_s] = (added, deleted, is_bin)
            i += 1
    return stats


_RATCHET_MOD_CACHE: object = None
_RATCHET_MOD_LOADED = False


def _load_ratchet_module():
    global _RATCHET_MOD_CACHE, _RATCHET_MOD_LOADED
    if _RATCHET_MOD_LOADED:
        return _RATCHET_MOD_CACHE
    _RATCHET_MOD_LOADED = True
    ratchet_path = pathlib.Path(__file__).resolve().with_name("check-test-ratchet.py")
    if not ratchet_path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("pure_wave_guard_ratchet", ratchet_path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _RATCHET_MOD_CACHE = mod
    except Exception:
        _RATCHET_MOD_CACHE = None
    return _RATCHET_MOD_CACHE


def _git_show_utf8_strict(repo: pathlib.Path, spec: str) -> tuple[bool, str]:
    r = _git(repo, "show", spec)
    if r.returncode != 0 or b"\x00" in r.stdout:
        return False, ""
    try:
        return True, r.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return False, ""


def _is_pure_rust_cfg_test_range_diff(
    repo: pathlib.Path,
    diff_base: str,
    head: str,
    rel_path: str,
) -> bool:
    """Return True iff an in-place `.rs` diff lies 100% strictly inside `#[cfg(test)]` items (fail-closed)."""
    mod = _load_ratchet_module()
    if mod is None:
        return False
    r_diff = _git(repo, "-c", "core.quotePath=false", "diff", "--unified=0", diff_base, head, "--", rel_path)
    if r_diff.returncode != 0 or b"\x00" in r_diff.stdout:
        return False
    try:
        diff_txt = r_diff.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return False
    old_ok, old_src = _git_show_utf8_strict(repo, f"{diff_base}:{rel_path}")
    new_ok, new_src = _git_show_utf8_strict(repo, f"{head}:{rel_path}")
    if not (old_ok and new_ok):
        return False
    removed_lines, added_lines = mod._parse_diff_lines(diff_txt)
    return bool(mod.is_pure_rust_cfg_test_diff(old_src, new_src, removed_lines, added_lines))


def _adr_added_text_has_substance(added_lines: list[str]) -> bool:
    """Return True iff added ADR lines contain real prose (not blank lines, HTML comments, or punctuation)."""
    joined = "\n".join(added_lines)
    stripped = _HTML_COMMENT_RE.sub("", joined)
    if "<!--" in stripped:
        stripped = stripped.split("<!--", 1)[0]
    alnum = [ch for ch in stripped if ch.isalnum()]
    if len(alnum) < _ADR_MIN_ALNUM_CHARS:
        return False
    if sum(1 for ch in alnum if ch.isalpha()) < _ADR_MIN_ALPHA_CHARS:
        return False
    if len(set(ch.lower() for ch in alnum)) < _ADR_MIN_UNIQUE_CHARS:
        return False
    return True


def _adr_diff_has_substance(repo: pathlib.Path, diff_base: str, head: str, rel_path: str) -> bool:
    r = _git(repo, "-c", "core.quotePath=false", "diff", "--unified=0", diff_base, head, "--", rel_path)
    if r.returncode != 0 or b"\x00" in r.stdout:
        return False
    txt = r.stdout.decode("utf-8", errors="replace")
    added_lines = [
        ln[1:]
        for ln in txt.split("\n")
        if ln.startswith("+") and not ln.startswith("+++")
    ]
    if not _adr_added_text_has_substance(added_lines):
        return False
    if _norm_path(rel_path).lower().endswith(".json"):
        ok_blob, blob_txt = _git_show_utf8_strict(repo, f"{head}:{rel_path}")
        if not ok_blob:
            return False
        try:
            obj = json.loads(blob_txt)
        except Exception:
            return False
        if not isinstance(obj, dict):
            return False
        decision = obj.get("decision")
        tradeoff = obj.get("tradeoff_why")
        if not isinstance(decision, str) or not isinstance(tradeoff, str):
            return False
        for field_val in (decision, tradeoff):
            s = field_val.strip()
            if len(s) < 20:
                return False
            if _TEMPLATE_PLACEHOLDER_RE.search(s) or _BOILERPLATE_PREFIX_RE.search(s):
                return False
            if not _adr_added_text_has_substance([s]):
                return False
    return True


def _detect_repo_has_adr(repo: pathlib.Path, ref: str) -> bool:
    r = _git(repo, "ls-tree", "-r", "--name-only", "-z", ref, "--", "docs")
    if r.returncode != 0:
        return False
    paths = [p for p in r.stdout.decode("utf-8", errors="replace").split("\0") if p]
    return any(is_adr_doc_path(p) for p in paths)


def _list_existing_prod_subsystems(repo: pathlib.Path, ref: str) -> set[str]:
    r = _git(repo, "ls-tree", "-r", "--name-only", "-z", ref)
    if r.returncode != 0:
        return set()
    paths = [p for p in r.stdout.decode("utf-8", errors="replace").split("\0") if p]
    return {classify_subsystem(p) for p in paths if exclusion_reason(p) is None}


def _commit_touches_prod_file(repo: pathlib.Path, sha: str) -> bool:
    r = _git(
        repo,
        "-c",
        "core.quotePath=false",
        "diff-tree",
        "--no-commit-id",
        "--name-status",
        "-r",
        "-M",
        "-m",
        "--first-parent",
        "--root",
        "-z",
        sha,
    )
    if r.returncode != 0:
        return False
    for st, _old_p, new_p in _parse_name_status_z(r.stdout):
        if st == "R100":
            continue
        if exclusion_reason(new_p) is None:
            return True
    return False


def _extract_commit_metadata(
    repo: pathlib.Path,
    base: str,
    head: str,
) -> tuple[bool, int, list[dict[str, str]], list[dict[str, str]], list[dict[str, str]], str]:
    r_log = _git(repo, "log", "--reverse", "--format=%H%x1f%B%x1e", f"{base}..{head}")
    if r_log.returncode != 0:
        detail = (r_log.stderr or r_log.stdout).decode("utf-8", errors="replace").strip()[:200]
        return False, 0, [], [], [], detail
    raw = r_log.stdout.decode("utf-8", errors="replace")
    records = [rec for rec in raw.split("\x1e") if rec.strip()]
    overrides: list[dict[str, str]] = []
    rejected: list[dict[str, str]] = []
    rationale_commits: list[dict[str, str]] = []
    for rec in records:
        if "\x1f" not in rec:
            continue
        sha_part, body = rec.split("\x1f", 1)
        sha = sha_part.strip()
        for reason_raw in extract_final_trailer_values(body, "Wave-Scope"):
            ok, err = validate_wave_scope_reason(reason_raw)
            if ok:
                overrides.append({"commit": sha[:12], "reason": reason_raw})
            else:
                rejected.append({"commit": sha[:12], "reason": reason_raw[:80], "error": err})
        rat = extract_decision_rationale(body)
        if rat is not None and _commit_touches_prod_file(repo, sha):
            rationale_commits.append({"commit": sha[:12], **rat})
    return True, len(records), overrides, rejected, rationale_commits, ""


def evaluate_range(repo: pathlib.Path, base: str, head: str) -> dict[str, object]:
    """Inspect git range `base..head` fail-closed and return structured report."""
    for ref_label, ref_val in (("base", base), ("head", head)):
        r_ref = _git(repo, "rev-parse", "--verify", "--quiet", f"{ref_val}^{{commit}}")
        if r_ref.returncode != 0:
            return {
                "ok": False,
                "status": "FAIL",
                "reason": "git_ref_failed",
                "detail": f"invalid {ref_label} commit ref: {ref_val}",
                "commits": 0,
                "violations": [f"git_ref_failed:{ref_label}"],
            }

    log_ok, commit_count, overrides, rejected, rationale_commits, log_err = _extract_commit_metadata(repo, base, head)
    if not log_ok:
        return {
            "ok": False,
            "status": "FAIL",
            "reason": "git_log_failed",
            "detail": log_err,
            "commits": 0,
            "violations": ["git_log_failed"],
        }

    # Align diff base with `base..head` commits via merge-base when histories diverged.
    r_mb = _git(repo, "merge-base", base, head)
    diff_base = r_mb.stdout.decode("utf-8", errors="replace").strip() if r_mb.returncode == 0 else base
    if not diff_base:
        diff_base = base

    r_ns = _git(repo, "-c", "core.quotePath=false", "diff", "-M", "--name-status", "-z", diff_base, head)
    r_num = _git(repo, "-c", "core.quotePath=false", "diff", "-M", "--numstat", "-z", diff_base, head)
    if r_ns.returncode != 0 or r_num.returncode != 0:
        detail = (r_ns.stderr or r_num.stderr or r_ns.stdout).decode("utf-8", errors="replace").strip()[:200]
        return {
            "ok": False,
            "status": "FAIL",
            "reason": "git_diff_failed",
            "detail": detail,
            "commits": commit_count,
            "violations": ["git_diff_failed"],
        }

    status_rows = _parse_name_status_z(r_ns.stdout)
    numstat_map = _parse_numstat_z(r_num.stdout)
    # Check both head AND diff_base so deleting docs/DECISIONS.md cannot disable the ADR gate.
    repo_has_adr = _detect_repo_has_adr(repo, head) or _detect_repo_has_adr(repo, diff_base)
    existing_subsystems = _list_existing_prod_subsystems(repo, diff_base) if repo_has_adr else set()

    entries: list[dict[str, object]] = []
    excluded_files: list[dict[str, str]] = []
    adr_files_updated: set[str] = set()

    for st, _old_p, new_p in status_rows:
        added, deleted, is_bin = numstat_map.get(new_p, (0, 0, False))
        norm_p = _norm_path(new_p)
        if st != "D" and is_adr_doc_path(norm_p) and added > 0:
            if _adr_diff_has_substance(repo, diff_base, head, new_p):
                adr_files_updated.add(norm_p)
        if st == "R100" and (is_bin or (added == 0 and deleted == 0)):
            excluded_files.append({"path": norm_p, "reason": "pure_rename"})
            continue
        excl = exclusion_reason(norm_p)
        if excl is not None:
            excluded_files.append({"path": norm_p, "reason": excl})
            continue
        if st == "M" and not is_bin and norm_p.lower().endswith(".rs"):
            if _is_pure_rust_cfg_test_range_diff(repo, diff_base, head, new_p):
                excluded_files.append({"path": norm_p, "reason": "rust_cfg_test_only"})
                continue
        sub = classify_subsystem(norm_p)
        is_new_sub = (st == "A") and bool(repo_has_adr) and (sub not in existing_subsystems)
        entries.append(make_file_entry(norm_p, added + deleted, status=st, is_new_subsystem=is_new_sub))

    report = evaluate_blast_radius(
        entries,
        overrides,
        rejected,
        repo_has_adr=repo_has_adr,
        adr_files_updated=sorted(adr_files_updated),
        rationale_commits=rationale_commits,
        require_rationale=True,
        repo_name=repo.resolve().name,
    )
    report["commits"] = commit_count
    report["excluded_files"] = sorted(excluded_files, key=lambda x: x["path"])
    return report


def format_text_report(res: dict[str, object], *, suggest_plan: bool = False) -> str:
    lines: list[str] = []
    if res.get("reason") in ("git_ref_failed", "git_log_failed", "git_diff_failed"):
        lines.append(f"WAVE_GUARD FAIL reason={res['reason']} detail={res.get('detail', '')}")
        return "\n".join(lines)

    status = str(res["status"])
    label = "PASS (OVERRIDE)" if status == "PASS_OVERRIDE" else status
    adr_s = (
        "required+ok"
        if (res.get("adr_required") and res.get("adr_satisfied"))
        else ("MISSING" if (res.get("adr_required") and not res.get("adr_satisfied")) else "not_required")
    )
    lines.append(
        f"WAVE_GUARD {label} commits={res.get('commits', 0)} prod_files={res['prod_files']} "
        f"surfaces={res['surface_count']} subsystems={res['subsystem_count']} "
        f"critical={res['critical_file_count']} prod_churn={res['prod_churn_lines']} "
        f"risk_score={res['risk_score']}/{res['risk_threshold']} adr={adr_s} "
        f"violations={res['violations']}"
    )

    overrides = list(res.get("wave_scope_overrides") or [])
    if overrides:
        ov_str = "; ".join(f"{o['commit']}: {o['reason']}" for o in overrides)
        lines.append(f"Wave-Scope overrides (auditable): {ov_str}")
        if res.get("triggered_violations"):
            lines.append(f"  Triggered rules overridden: {res['triggered_violations']}")

    rejected = list(res.get("rejected_wave_scope_trailers") or [])
    if rejected and not res["ok"]:
        rej_str = "; ".join(f"{r['commit']} ({r['error']})" for r in rejected)
        lines.append(f"Rejected Wave-Scope trailers: {rej_str}")

    if (not res["ok"]) and res.get("adr_required") and not res.get("adr_satisfied"):
        lines.append(f"ADR required ({', '.join(res.get('adr_triggers') or [])}):")
        lines.append(
            "  Record the decision in docs/DECISIONS.md (or docs/ADR-*.md) with:\n"
            "  Decision / Change, Trade-off & Why, Observed Positive Effect, Caveat, and Enforced By."
        )

    if (not res["ok"]) and res.get("rationale_required") and not res.get("rationale_satisfied"):
        lines.append("Decision & trade-off rationale required for production changes:")
        lines.append(
            "  Either update docs/DECISIONS.md (or docs/ADR-*.md), OR include explicit rationale in a prod commit message:\n"
            "    Decision: <what was chosen and implemented>\n"
            "    Trade-off & why: <why this approach won and what alternative was rejected>\n"
            "  (Traditional Chinese also accepted: 決議：... + 取捨：... / 原因：...)"
        )

    if (not res["ok"]) or suggest_plan:
        surfaces = dict(res.get("surfaces") or {})
        subsystems = dict(res.get("subsystems") or {})
        if surfaces:
            lines.append(f"Deployment surfaces touched ({len(surfaces)}):")
            for surf, cnt in surfaces.items():
                lines.append(f"  - {surf}: {cnt} file(s)")
        if subsystems:
            lines.append(f"Subsystems touched ({len(subsystems)}):")
            for sub, cnt in subsystems.items():
                lines.append(f"  - {sub}: {cnt} file(s)")
        waves = list(res.get("recommended_waves") or [])
        if waves:
            lines.append(f"Recommended dependency-ordered waves ({len(waves)}):")
            for w in waves:
                dep_s = ",".join(w["depends_on"]) if w["depends_on"] else "none"
                lines.append(
                    f"  {w['order']}. {w['wave']} [{w['tier']}/{w['group']}] "
                    f"files={w['file_count']} churn={w['churn_lines']} depends_on={dep_s}"
                )
        plan_cmd = str(res.get("suggested_plan_cmd") or "")
        if plan_cmd:
            lines.append("Suggested plan-waves command:")
            lines.append(f"  {plan_cmd}")
        if not res["ok"]:
            lines.append(
                "Or, if an atomic cross-surface release is genuinely indivisible, add a commit trailer:\n"
                "  Wave-Scope: <specific architectural reason, >= 16 non-whitespace chars>"
            )

    return "\n".join(lines)


def _selftest_git(repo: pathlib.Path, *args: str) -> str:
    r = _git(repo, *args)
    if r.returncode != 0:
        raise RuntimeError(f"selftest git {' '.join(args)} failed: {r.stderr.decode('utf-8', errors='replace')}")
    return r.stdout.decode("utf-8", errors="replace").strip()


def _selftest_init(repo: pathlib.Path) -> str:
    _selftest_git(repo, "init", "-b", "main")
    _selftest_git(repo, "config", "user.name", "Selftest")
    _selftest_git(repo, "config", "user.email", "selftest@example.invalid")
    (repo / "README.md").write_text("# selftest\n", encoding="utf-8")
    _selftest_git(repo, "add", "README.md")
    _selftest_git(repo, "commit", "-m", "chore: init")
    return _selftest_git(repo, "rev-parse", "HEAD")


_SELFTEST_RATIONALE_FOOTER = (
    "\n\nDecision: keep change scoped to verified surface boundary"
    "\nTrade-off & why: avoids cross-surface rollback coupling vs monolithic edits"
)


def _selftest_commit(repo: pathlib.Path, files: dict[str, str], msg: str, *, add_rationale: bool = True) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _selftest_git(repo, "add", "-A")
    full_msg = msg + (_SELFTEST_RATIONALE_FOOTER if add_rationale else "")
    _selftest_git(repo, "commit", "-m", full_msg)
    return _selftest_git(repo, "rev-parse", "HEAD")


def run_selftest() -> int:
    # --- Positive cases (8) ---
    # P1: Cohesive single-surface 15-file feature PASSES without dumb mechanical splitting.
    with tempfile.TemporaryDirectory(prefix="wave-st-p1-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {f"client-ref/src/comp_{i:02d}.tsx": "export const x = 1;\n" * 60 for i in range(15)},
            "feat: cohesive 15-file client feature",
        )
        r = evaluate_range(repo, base, "HEAD")
        if not r["ok"] or not r["cohesive"] or r["prod_files"] != 15 or r["surface_count"] != 1:
            print(f"WAVE_GUARD_SELFTEST_FAIL P1 cohesive_15: {r}", file=sys.stderr)
            return 1

    # P2: Small focused 2-surface fix PASSES.
    with tempfile.TemporaryDirectory(prefix="wave-st-p2-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {
                "server/netlog/a.py": "x = 1\n",
                "server/netlog/b.py": "y = 2\n",
                "client-ref/src/a.ts": "export const a = 1;\n",
                "client-ref/src/b.ts": "export const b = 2;\n",
            },
            "fix: focused 2-surface bugfix",
        )
        r = evaluate_range(repo, base, "HEAD")
        if not r["ok"] or r["surface_count"] != 2:
            print(f"WAVE_GUARD_SELFTEST_FAIL P2 small_2surf: {r}", file=sys.stderr)
            return 1

    # P3: Docs, llms*.txt, tests, lockfiles, binary assets, and pure -M 0-diff renames excluded.
    with tempfile.TemporaryDirectory(prefix="wave-st-p3-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(
            repo,
            {f"server/netlog/old_{i}.py": f"v_net_{i} = {i}\n" for i in range(5)}
            | {f"client-ref/src/old_{i}.ts": f"export const v_cli_{i} = {i};\n" for i in range(5)}
            | {f"server/ops/old_{i}.sh": f"echo ops_{i}\n" for i in range(5)},
            "chore: seed rename files",
        )
        for pfx, ext in (("server/netlog", ".py"), ("client-ref/src", ".ts"), ("server/ops", ".sh")):
            for i in range(5):
                _selftest_git(repo, "mv", f"{pfx}/old_{i}{ext}", f"{pfx}/new_{i}{ext}")
        _selftest_commit(
            repo,
            {
                "docs/NOTES.md": "# docs\n" * 200,
                "llms-full.txt": "bundle\n" * 2000,
                "coo/rust/Cargo.lock": "lock\n" * 2000,
                "client-ref/package-lock.json": "{}\n" * 2000,
                "coo/scripts/test_sample.py": "assert 1 == 1\n" * 500,
                "assets/icon.png": "PNG",
                "assets/logo.svg": "<svg/>",
                "assets/data.tar.gz": "GZ",
                "assets/fav.ico": "ICO",
            },
            "chore: excluded files and pure renames",
        )
        r = evaluate_range(repo, base, "HEAD")
        if not r["ok"] or r["prod_files"] != 0:
            print(f"WAVE_GUARD_SELFTEST_FAIL P3 exclusions: {r}", file=sys.stderr)
            return 1

    # P4: Valid auditable Wave-Scope trailer overrides entangled push transparently.
    with tempfile.TemporaryDirectory(prefix="wave-st-p4-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {f"server/netlog/f{i}.py": "x = 1\n" for i in range(3)}
            | {f"client-ref/src/f{i}.ts": "export const x = 1;\n" for i in range(3)}
            | {f"server/ops/f{i}.sh": "echo 1\n" for i in range(3)},
            "release: protocol v2\n\nWave-Scope: Atomic synchronized protocol v2 rollout across server and client",
            add_rationale=False,
        )
        r = evaluate_range(repo, base, "HEAD")
        if not r["ok"] or not r["overridden"] or len(r["wave_scope_overrides"]) != 1:
            print(f"WAVE_GUARD_SELFTEST_FAIL P4 valid_override: {r}", file=sys.stderr)
            return 1

    # P5: Boundary passes (3 subsystems x 7 normal files; 2 surfaces x 1499 churn).
    with tempfile.TemporaryDirectory(prefix="wave-st-p5-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {
                "coo/rust/a/src/f1.rs": "pub fn f() {}\n",
                "coo/rust/a/src/f2.rs": "pub fn f() {}\n",
                "coo/rust/a/src/f3.rs": "pub fn f() {}\n",
                "coo/rust/b/src/f1.rs": "pub fn f() {}\n",
                "coo/rust/b/src/f2.rs": "pub fn f() {}\n",
                "coo/rust/c/src/f1.rs": "pub fn f() {}\n",
                "coo/rust/c/src/f2.rs": "pub fn f() {}\n",
            },
            "refactor: 7-file 3-crate boundary",
        )
        r_b1 = evaluate_range(repo, base, "HEAD")
        if not r_b1["ok"]:
            print(f"WAVE_GUARD_SELFTEST_FAIL P5 boundary_7: {r_b1}", file=sys.stderr)
            return 1
        base2 = _selftest_git(repo, "rev-parse", "HEAD")
        _selftest_commit(
            repo,
            {
                "server/netlog/big.py": "".join(f"a_{i} = {i}\n" for i in range(750)),
                "client-ref/src/big.ts": "".join(f"export const b_{i} = {i};\n" for i in range(749)),
            },
            "feat: 1499-line 2-surface boundary",
        )
        r_b2 = evaluate_range(repo, base2, "HEAD")
        if not r_b2["ok"]:
            print(f"WAVE_GUARD_SELFTEST_FAIL P5 boundary_1499: {r_b2}", file=sys.stderr)
            return 1

    # P6: Routine bugfix in ADR-tracked repo PASSES with zero ADR nag.
    with tempfile.TemporaryDirectory(prefix="wave-st-p6-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(
            repo,
            {
                "docs/DECISIONS.md": "# Decisions\n",
                "server/netlog/ingest.py": "def run(): return 1\n",
            },
            "chore: seed adr repo",
        )
        _selftest_commit(repo, {"server/netlog/ingest.py": "def run(): return 2\n"}, "fix: small bugfix")
        r = evaluate_range(repo, base, "HEAD")
        if not r["ok"] or not r["repo_has_adr"] or r["adr_required"]:
            print(f"WAVE_GUARD_SELFTEST_FAIL P6 routine_bugfix_no_adr_nag: {r}", file=sys.stderr)
            return 1

    # P7: Adding a new guard WITH docs/DECISIONS.md update PASSES cleanly.
    with tempfile.TemporaryDirectory(prefix="wave-st-p7-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(repo, {"docs/DECISIONS.md": "# Decisions\n"}, "chore: seed adr")
        _selftest_commit(
            repo,
            {
                "coo/scripts/check-new-guard.py": "#!/usr/bin/env python3\nprint('ok')\n",
                "docs/DECISIONS.md": "# Decisions\n\n### 2027-01-02 — New guard\n- Decision: add guard\n",
            },
            "feat: add new guard with ADR",
            add_rationale=False,
        )
        r = evaluate_range(repo, base, "HEAD")
        if not r["ok"] or not r["adr_required"] or not r["adr_satisfied"] or not r["rationale_satisfied"]:
            print(f"WAVE_GUARD_SELFTEST_FAIL P7 new_guard_with_adr: {r}", file=sys.stderr)
            return 1

    # P8: Small prod fix with Traditional Chinese 決議 + 取捨 passes without ADR file nag;
    # pure test/docs commit passes without rationale markers.
    with tempfile.TemporaryDirectory(prefix="wave-st-p8-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(
            repo,
            {"docs/DECISIONS.md": "# Decisions\n", "server/netlog/ingest.py": "def run(): return 1\n"},
            "chore: seed",
        )
        _selftest_commit(
            repo,
            {"server/netlog/ingest.py": "def run(): return 2\n"},
            "fix: clamp retry\n\n決議：將重試上限鎖在三次\n取捨：避免無限重試打爆資源而非放寬逾時",
            add_rationale=False,
        )
        r_zh = evaluate_range(repo, base, "HEAD")
        if not r_zh["ok"] or not r_zh["rationale_satisfied"] or r_zh["adr_required"]:
            print(f"WAVE_GUARD_SELFTEST_FAIL P8 zh_rationale: {r_zh}", file=sys.stderr)
            return 1
        base_doc = _selftest_git(repo, "rev-parse", "HEAD")
        _selftest_commit(repo, {"README.md": "# doc tweak\n"}, "docs: fix typo", add_rationale=False)
        r_doc = evaluate_range(repo, base_doc, "HEAD")
        if not r_doc["ok"] or r_doc["rationale_required"]:
            print(f"WAVE_GUARD_SELFTEST_FAIL P8 doc_only_no_rationale: {r_doc}", file=sys.stderr)
            return 1

    # --- Negative cases (9) ---
    # N1: Entangled 3-surface push (client + server + infra) blocked with ordered recommended_waves.
    with tempfile.TemporaryDirectory(prefix="wave-st-n1-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {f"client-ref/src/f{i}.ts": "export const x = 1;\n" for i in range(3)}
            | {f"server/netlog/f{i}.py": "x = 1\n" for i in range(3)}
            | {f"server/ops/f{i}.sh": "echo 1\n" for i in range(3)},
            "feat: entangled 3-surface mega push",
        )
        r = evaluate_range(repo, base, "HEAD")
        order = [w["surface"] for w in r["recommended_waves"]]
        if r["ok"] or order != ["server", "client", "infra"] or "plan-waves" not in str(r["suggested_plan_cmd"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N1 entangled_3surf: {r}", file=sys.stderr)
            return 1

    # N2: High-risk critical-path 2-surface push (6 files, 4 critical) blocked.
    with tempfile.TemporaryDirectory(prefix="wave-st-n2-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {
                "server/netlog/auth.py": "def a(): pass\n",
                "server/netlog/killswitch.py": "def k(): pass\n",
                "server/netlog/helper.py": "def h(): pass\n",
                "server/ops/firewall.nft": "table inet f {}\n",
                "server/ops/deploy.sh": "echo d\n",
                "server/ops/env.sh": "echo e\n",
            },
            "feat: critical 2-surface push",
        )
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not any(str(v).startswith("high_risk_multi_surface:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N2 critical_2surf: {r}", file=sys.stderr)
            return 1

    # N3: High-churn 2-surface push (1500 lines) blocked.
    with tempfile.TemporaryDirectory(prefix="wave-st-n3-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {
                "server/netlog/big.py": "".join(f"a_{i} = {i}\n" for i in range(750)),
                "client-ref/src/big.ts": "".join(f"export const b_{i} = {i};\n" for i in range(750)),
            },
            "feat: 1500-line 2-surface churn",
        )
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not any(str(v).startswith("high_churn_multi_surface:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N3 churn_1500: {r}", file=sys.stderr)
            return 1

    # N4: Extreme multi-subsystem sprawl (30 files across 2 subsystems) blocked.
    with tempfile.TemporaryDirectory(prefix="wave-st-n4-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        files_n4 = {f"coo/scripts/m_{i:02d}.py": "x = 1\n" for i in range(29)}
        files_n4[".github/workflows/extra.yml"] = "name: x\n"
        _selftest_commit(repo, files_n4, "feat: 30-file multi-subsystem sprawl")
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not any(str(v).startswith("extreme_multi_subsystem_sprawl:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N4 sprawl_30: {r}", file=sys.stderr)
            return 1

    # N5: Short/empty/boilerplate/placeholder/mid-body Wave-Scope trailers rejected on entangled push.
    with tempfile.TemporaryDirectory(prefix="wave-st-n5-") as td:
        repo = pathlib.Path(td)
        base = _selftest_init(repo)
        _selftest_commit(
            repo,
            {f"server/netlog/f{i}.py": "x = 1\n" for i in range(3)}
            | {f"client-ref/src/f{i}.ts": "export const x = 1;\n" for i in range(3)}
            | {f"server/ops/f{i}.sh": "echo 1\n" for i in range(3)},
            "feat: bad override\n\n"
            "Wave-Scope: Atomic mid-body prose must never act as a git trailer\n\n"
            "Follow-up paragraph.\n\n"
            "Wave-Scope: bypass wave guard now\n"
            "Wave-Scope: <specific architectural reason, >= 16 non-whitespace chars>",
            add_rationale=False,
        )
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or len(r["rejected_wave_scope_trailers"]) != 2:
            print(f"WAVE_GUARD_SELFTEST_FAIL N5 bad_trailer: {r}", file=sys.stderr)
            return 1

    # N6: Adding a new guard without ADR update (or with blank/comment-only ADR, or deleting ADR) is BLOCKED.
    with tempfile.TemporaryDirectory(prefix="wave-st-n6-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(repo, {"docs/DECISIONS.md": "# Decisions\n"}, "chore: seed adr")
        _selftest_commit(
            repo,
            {
                "coo/scripts/check-new-guard.py": "#!/usr/bin/env python3\nprint('ok')\n",
                "docs/DECISIONS.md": "# Decisions\n\n<!-- placeholder comment only -->\n   \n",
            },
            "feat: add new guard with comment-only ADR",
        )
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not any(str(v).startswith("missing_adr:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N6 missing_adr_comment: {r}", file=sys.stderr)
            return 1

    # N7: Deleting docs/DECISIONS.md in same push cannot disable ADR gate.
    with tempfile.TemporaryDirectory(prefix="wave-st-n7del-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(repo, {"docs/DECISIONS.md": "# Decisions\n"}, "chore: seed adr")
        (repo / "docs/DECISIONS.md").unlink()
        _selftest_commit(
            repo,
            {"coo/scripts/check-new-guard.py": "#!/usr/bin/env python3\nprint('ok')\n"},
            "feat: delete ADR while adding guard",
        )
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not r["repo_has_adr"] or not any(str(v).startswith("missing_adr:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N7 delete_adr_bypass: {r}", file=sys.stderr)
            return 1

    # N8: Bare 1-line prod commit without decision/trade-off rationale & without ADR is BLOCKED.
    with tempfile.TemporaryDirectory(prefix="wave-st-n8-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(repo, {"server/netlog/ingest.py": "def run(): return 1\n"}, "chore: seed")
        _selftest_commit(repo, {"server/netlog/ingest.py": "def run(): return 2\n"}, "fix stuff", add_rationale=False)
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not any(str(v).startswith("missing_decision_rationale:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N8 bare_commit_blocked: {r}", file=sys.stderr)
            return 1

    # N9: Low-entropy rationale filler (aaaaaa / 哈哈哈哈) is rejected.
    with tempfile.TemporaryDirectory(prefix="wave-st-n9-") as td:
        repo = pathlib.Path(td)
        _selftest_init(repo)
        base = _selftest_commit(repo, {"server/netlog/ingest.py": "def run(): return 1\n"}, "chore: seed")
        _selftest_commit(
            repo,
            {"server/netlog/ingest.py": "def run(): return 2\n"},
            "fix: entropy\n\nDecision: aaaaaa\nWhy: bbbbbb",
            add_rationale=False,
        )
        r = evaluate_range(repo, base, "HEAD")
        if r["ok"] or not any(str(v).startswith("missing_decision_rationale:") for v in r["violations"]):
            print(f"WAVE_GUARD_SELFTEST_FAIL N9 low_entropy_rationale: {r}", file=sys.stderr)
            return 1

    # --- Mutation checks (6) ---
    ok_rat = [{"commit": "selftest", "decision": "keep focused", "tradeoff_why": "avoid coupling"}]
    crit_entries = [
        make_file_entry("server/netlog/auth.py", 20),
        make_file_entry("server/netlog/killswitch.py", 20),
        make_file_entry("server/netlog/helper.py", 20),
        make_file_entry("server/ops/firewall.nft", 20),
        make_file_entry("server/ops/deploy.sh", 20),
        make_file_entry("server/ops/env.sh", 20),
    ]
    if evaluate_blast_radius(crit_entries, [], [], rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M1 base_crit_must_fail", file=sys.stderr)
        return 1
    if not evaluate_blast_radius(crit_entries, [], [], critical_weight=1, critical_cross_bonus=0, rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M1 mut_crit_must_flip", file=sys.stderr)
        return 1

    churn_entries = [
        make_file_entry("server/netlog/a.py", 750),
        make_file_entry("client-ref/src/b.ts", 750),
    ]
    if evaluate_blast_radius(churn_entries, [], [], rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M2 base_churn_must_fail", file=sys.stderr)
        return 1
    if not evaluate_blast_radius(churn_entries, [], [], max_multi_surface_churn=99999, rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M2 mut_churn_must_flip", file=sys.stderr)
        return 1

    cross_entries = [
        make_file_entry(f"coo/rust/{c}/src/f{i}.rs", 10)
        for c, n in (("a", 3), ("b", 2), ("c", 3))
        for i in range(n)
    ]
    if evaluate_blast_radius(cross_entries, [], [], rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M3 base_cross_must_fail", file=sys.stderr)
        return 1
    if not evaluate_blast_radius(cross_entries, [], [], max_cross_files=99, max_risk_score=999, rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M3 mut_cross_must_flip", file=sys.stderr)
        return 1

    if validate_wave_scope_reason("short reason")[0]:
        print("WAVE_GUARD_SELFTEST_FAIL M4 base_trailer_must_reject", file=sys.stderr)
        return 1
    if not validate_wave_scope_reason("short reason", min_non_ws=4)[0]:
        print("WAVE_GUARD_SELFTEST_FAIL M4 mut_trailer_must_flip", file=sys.stderr)
        return 1

    adr_crit_entries = [make_file_entry("server/netlog/auth.py", 320, status="M")]
    if evaluate_blast_radius(adr_crit_entries, [], [], repo_has_adr=True, adr_files_updated=[], rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M5 base_adr_must_fail", file=sys.stderr)
        return 1
    if not evaluate_blast_radius(adr_crit_entries, [], [], repo_has_adr=True, adr_files_updated=[], adr_critical_churn=99999, rationale_commits=ok_rat)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M5 mut_adr_must_flip", file=sys.stderr)
        return 1

    small_entry = [make_file_entry("server/netlog/ingest.py", 5, status="M")]
    if evaluate_blast_radius(small_entry, [], [], rationale_commits=[], require_rationale=True)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M6 base_rationale_must_fail", file=sys.stderr)
        return 1
    if not evaluate_blast_radius(small_entry, [], [], rationale_commits=[], require_rationale=False)["ok"]:
        print("WAVE_GUARD_SELFTEST_FAIL M6 mut_rationale_must_flip", file=sys.stderr)
        return 1

    print("WAVE_GUARD_SELFTEST_OK positive=8 negative=9 mutation=6")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Smart Risk-Aware Wave Delivery & ADR Guard + Auto-Split Recommender"
    )
    parser.add_argument("--repo", default=".", help="Path to git repository")
    parser.add_argument("--base", help="Base git ref (exclusive)")
    parser.add_argument("--head", default="HEAD", help="Head git ref (inclusive)")
    parser.add_argument(
        "--suggest-plan",
        action="store_true",
        help="Always print dependency-ordered wave split recommendation and plan-waves command",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--selftest", action="store_true", help="Run temp-repo positive/negative/mutation self-tests")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()
    if not args.base:
        parser.error("--base is required (unless --selftest)")

    res = evaluate_range(pathlib.Path(args.repo).resolve(), args.base, args.head)
    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(format_text_report(res, suggest_plan=bool(args.suggest_plan)))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
