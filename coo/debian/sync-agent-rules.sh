#!/usr/bin/env bash
# Single-source-of-truth global AI agent rules syncer.
# Symlinks all 4 global harness entrypoints directly to ~/pure's canonical AGENTS.md.
# Intentionally does NOT create ~/.gemini/GEMINI.md (avoids double-injection with syuan-core plugin).
#
# Usage:
#   sync-agent-rules.sh                       Sync (create parent dirs, back up regular files, then replace drifted files with symlinks)
#   sync-agent-rules.sh --check               Verify all 4 targets resolve cleanly to master (exit non-zero on drift)
#   sync-agent-rules.sh --export <dest> [--force]  Export canonical AGENTS.md (never *.local.md overlays) to <dest>
#   sync-agent-rules.sh --import <src>        Validate <src>, back up existing AGENTS.md, replace it, and run --check

set -euo pipefail

MODE="sync"
MODE_SET=0
ARG_PATH=""
FORCE=0

usage() {
  echo "Usage: $0 [--check | --export <dest> [--force] | --import <src>]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      if (( MODE_SET )); then usage; fi
      MODE="check"
      MODE_SET=1
      shift
      ;;
    --export)
      if (( MODE_SET )); then usage; fi
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == --* ]]; then
        echo "[FAIL] --export requires a destination path" >&2
        exit 2
      fi
      MODE="export"
      MODE_SET=1
      ARG_PATH="$2"
      shift 2
      ;;
    --import)
      if (( MODE_SET )); then usage; fi
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == --* ]]; then
        echo "[FAIL] --import requires a source file path" >&2
        exit 2
      fi
      MODE="import"
      MODE_SET=1
      ARG_PATH="$2"
      shift 2
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--check | --export <dest> [--force] | --import <src>]"
      exit 0
      ;;
    *)
      usage
      ;;
  esac
done

if (( FORCE )) && [[ "$MODE" != "export" ]]; then
  echo "[FAIL] --force is only valid with --export" >&2
  exit 2
fi

# readlink -f is missing on macOS < 12.3; fall back to python3's realpath.
realpath_f() {
  readlink -f "$1" 2>/dev/null || python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1" 2>/dev/null
}

fsync_path() {
  python3 -c '
import os, sys
p = sys.argv[1]
fd = os.open(p, os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
' "$1"
}

atomic_symlink() {
  python3 -c '
import os, secrets, sys
target, dst = sys.argv[1], sys.argv[2]
parent = os.path.dirname(dst) or "."
base = os.path.basename(dst)
tmp = None
for _ in range(32):
    cand = os.path.join(parent, f".{base}.{secrets.token_hex(6)}.sym")
    try:
        os.symlink(target, cand)
        tmp = cand
        break
    except FileExistsError:
        continue
if tmp is None:
    raise RuntimeError(f"failed to allocate temp symlink for {dst}")
try:
    os.replace(tmp, dst)
    dfd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except Exception:
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    raise
' "$1" "$2"
}

next_backup_path() {
  local base="$1.bak.$(date +%Y%m%d-%H%M%S)"
  local cand="$base"
  local seq=1
  while [[ -e "$cand" || -L "$cand" ]]; do
    cand="${base}-${seq}"
    seq=$((seq + 1))
  done
  printf '%s\n' "$cand"
}

if [[ -n "${AGENT_RULES_MASTER:-}" ]]; then
  MASTER="$AGENT_RULES_MASTER"
else
  SCRIPT_REAL="$(realpath_f "${BASH_SOURCE[0]:-$0}")"
  SCRIPT_DIR="$(dirname "$SCRIPT_REAL")"
  CANDIDATE_MASTER="$(dirname "$SCRIPT_DIR")/gemini/plugins/syuan-core/rules/AGENTS.md"
  if [[ -f "$CANDIDATE_MASTER" ]]; then
    MASTER="$CANDIDATE_MASTER"
  else
    MASTER="$HOME/pure/coo/gemini/plugins/syuan-core/rules/AGENTS.md"
  fi
fi
if [[ ! -f "$MASTER" ]]; then
  echo "[FAIL] master rules file missing: $MASTER" >&2
  exit 1
fi
MASTER_REAL="$(realpath_f "$MASTER")"

TARGETS=(
  "$HOME/.gemini/config/plugins/syuan-core/rules/AGENTS.md"
  "$HOME/.claude/CLAUDE.md"
  "$HOME/CLAUDE.md"
  "$HOME/.codex/AGENTS.md"
)

GEMINI_MD="$HOME/.gemini/GEMINI.md"

# Optional sibling skills directory (syuan-core/skills/*.md).
# Active only when the directory exists alongside rules/AGENTS.md.
SKILLS_SRC="${AGENT_SKILLS_SRC:-$(dirname "$(dirname "$MASTER_REAL")")/skills}"
SKILLS_DST="${AGENT_SKILLS_DST:-$HOME/.gemini/config/plugins/syuan-core/skills}"

# Optional machine-local private overlay (personal voice / business specifics).
# Never tracked in this repo; absent on public clones. A dangling link is drift.
OVERLAY="${AGENT_RULES_OVERLAY:-$HOME/.gemini/config/plugins/syuan-core/rules/VOICE.local.md}"

if [[ "$MODE" == "export" ]]; then
  dest="$ARG_PATH"
  if [[ -d "$dest" ]]; then
    echo "[FAIL] export destination is a directory: $dest" >&2
    exit 1
  fi
  if [[ -e "$dest" || -L "$dest" ]]; then
    if (( ! FORCE )); then
      echo "[FAIL] export destination already exists (use --force to overwrite): $dest" >&2
      exit 1
    fi
  fi
  dest_real="$(realpath_f "$dest" || true)"
  if [[ -n "$dest_real" && "$dest_real" == "$MASTER_REAL" ]]; then
    echo "[FAIL] export destination resolves to master rules file: $dest" >&2
    exit 1
  fi
  dest_dir="$(dirname "$dest")"
  mkdir -p "$dest_dir"
  tmp_export="$(mktemp "$dest_dir/.agents-export.XXXXXX")"
  trap 'rm -f "$tmp_export"' EXIT
  cp "$MASTER_REAL" "$tmp_export"
  chmod 644 "$tmp_export"
  fsync_path "$tmp_export"
  mv -f "$tmp_export" "$dest"
  fsync_path "$dest_dir"
  trap - EXIT
  echo "[EXPORT] $MASTER_REAL -> $dest"
  echo "RULES_EXPORT_OK dest=$dest master=$MASTER_REAL"
  exit 0
fi

if [[ "$MODE" == "import" ]]; then
  src="$ARG_PATH"
  if [[ ! -e "$src" ]]; then
    echo "[FAIL] import source missing: $src" >&2
    exit 1
  fi
  if [[ -d "$src" ]]; then
    echo "[FAIL] import source is a directory: $src" >&2
    exit 1
  fi
  if [[ ! -f "$src" ]]; then
    echo "[FAIL] import source is not a regular file: $src" >&2
    exit 1
  fi
  if [[ ! -r "$src" ]]; then
    echo "[FAIL] import source is not readable: $src" >&2
    exit 1
  fi
  if [[ ! -s "$src" ]]; then
    echo "[FAIL] import source is empty: $src" >&2
    exit 1
  fi
  if ! grep -q '[^[:space:]]' "$src"; then
    echo "[FAIL] import source contains only whitespace: $src" >&2
    exit 1
  fi
  src_real="$(realpath_f "$src" || true)"
  if [[ -n "$src_real" && "$src_real" == "$MASTER_REAL" ]]; then
    echo "[FAIL] import source is the master rules file itself: $src" >&2
    exit 1
  fi
  master_dir="$(dirname "$MASTER_REAL")"
  bak="$(next_backup_path "$MASTER_REAL")"
  cp -p "$MASTER_REAL" "$bak"
  fsync_path "$bak"
  fsync_path "$master_dir"
  echo "[BACKUP] $MASTER_REAL -> $bak"
  tmp_import="$(mktemp "$master_dir/.agents-import.XXXXXX")"
  trap 'rm -f "$tmp_import"' EXIT
  cp "$src" "$tmp_import"
  chmod 644 "$tmp_import"
  fsync_path "$tmp_import"
  mv -f "$tmp_import" "$MASTER_REAL"
  fsync_path "$master_dir"
  trap - EXIT
  echo "[IMPORT] $src -> $MASTER_REAL"
  if "$0" --check; then
    exit 0
  else
    rc=$?
    tmp_rb=""
    if tmp_rb="$(mktemp "$master_dir/.agents-rollback.XXXXXX")" && cp -p "$bak" "$tmp_rb" && fsync_path "$tmp_rb" && mv -f "$tmp_rb" "$MASTER_REAL" && fsync_path "$master_dir"; then
      echo "[ROLLBACK] post-import --check failed (exit $rc); rollback restored $MASTER_REAL from $bak" >&2
    else
      if [[ -n "${tmp_rb:-}" ]]; then
        rm -f "$tmp_rb" || true
      fi
      echo "[CRITICAL] post-import --check failed (exit $rc) AND rollback failed; backup preserved at $bak" >&2
    fi
    exit "$rc"
  fi
fi

if [[ "$MODE" == "check" ]]; then
  fails=0
  for t in "${TARGETS[@]}"; do
    if [[ ! -L "$t" ]]; then
      echo "[FAIL] not a symlink: $t"
      fails=$((fails + 1))
      continue
    fi
    resolved="$(realpath_f "$t" || true)"
    if [[ "$resolved" != "$MASTER_REAL" ]]; then
      echo "[FAIL] drifted symlink: $t -> ${resolved:-broken} (expected $MASTER_REAL)"
      fails=$((fails + 1))
    else
      echo "[OK]   $t -> $MASTER_REAL"
    fi
  done
  if [[ -e "$GEMINI_MD" || -L "$GEMINI_MD" ]]; then
    echo "[FAIL] forbidden duplicate file exists: $GEMINI_MD"
    fails=$((fails + 1))
  fi
  overlay_state="none"
  if [[ -L "$OVERLAY" || -e "$OVERLAY" ]]; then
    if [[ -f "$OVERLAY" && -r "$OVERLAY" ]]; then
      overlay_state="ok"
      echo "[OK]   private overlay present: $OVERLAY"
    else
      overlay_state="broken"
      echo "[FAIL] private overlay is dangling/unreadable: $OVERLAY"
      fails=$((fails + 1))
    fi
  else
    echo "[INFO] no private overlay (optional): $OVERLAY"
  fi
  skills_total=0
  skills_ok=0
  if [[ -d "$SKILLS_SRC" ]]; then
    for skill_src in "$SKILLS_SRC"/*.md; do
      [[ -f "$skill_src" ]] || continue
      skills_total=$((skills_total + 1))
      skill_real="$(realpath_f "$skill_src")"
      skill_dst="$SKILLS_DST/$(basename "$skill_src")"
      if [[ -L "$skill_dst" ]]; then
        skill_resolved="$(realpath_f "$skill_dst" || true)"
        if [[ "$skill_resolved" == "$skill_real" ]]; then
          echo "[OK]   skill $skill_dst -> $skill_real"
          skills_ok=$((skills_ok + 1))
        else
          echo "[FAIL] drifted skill symlink: $skill_dst -> ${skill_resolved:-broken} (expected $skill_real)"
          fails=$((fails + 1))
        fi
      elif [[ -f "$skill_dst" ]] && cmp -s "$skill_real" "$skill_dst"; then
        echo "[OK]   skill copy current: $skill_dst"
        skills_ok=$((skills_ok + 1))
      else
        echo "[FAIL] skill missing or stale: $skill_dst (expected $skill_real)"
        fails=$((fails + 1))
      fi
    done
  fi
  if (( fails > 0 )); then
    echo "RULES_CHECK_FAIL failures=$fails"
    exit 1
  fi
  if (( skills_total > 0 )); then
    echo "RULES_CHECK_OK linked=${#TARGETS[@]}/${#TARGETS[@]} skills=${skills_ok}/${skills_total} overlay=$overlay_state master=$MASTER_REAL"
  else
    echo "RULES_CHECK_OK linked=${#TARGETS[@]}/${#TARGETS[@]} overlay=$overlay_state master=$MASTER_REAL"
  fi
  exit 0
fi

# Sync mode (idempotent)
for t in "${TARGETS[@]}"; do
  mkdir -p "$(dirname "$t")"
  if [[ -L "$t" && "$(realpath_f "$t" || true)" == "$MASTER_REAL" ]]; then
    echo "[OK]   already linked: $t"
    continue
  fi
  if [[ -e "$t" && ! -L "$t" ]]; then
    bak="$(next_backup_path "$t")"
    cp -p "$t" "$bak"
    fsync_path "$bak"
    fsync_path "$(dirname "$bak")"
    echo "[BACKUP] $t -> $bak"
  fi
  atomic_symlink "$MASTER_REAL" "$t"
  echo "[SYNC] linked: $t -> $MASTER_REAL"
done

if [[ -d "$SKILLS_SRC" ]]; then
  for skill_src in "$SKILLS_SRC"/*.md; do
    [[ -f "$skill_src" ]] || continue
    mkdir -p "$SKILLS_DST"
    skill_real="$(realpath_f "$skill_src")"
    skill_dst="$SKILLS_DST/$(basename "$skill_src")"
    if [[ -L "$skill_dst" && "$(realpath_f "$skill_dst" || true)" == "$skill_real" ]]; then
      echo "[OK]   skill already linked: $skill_dst"
      continue
    fi
    if [[ -e "$skill_dst" && ! -L "$skill_dst" ]]; then
      if ! cmp -s "$skill_real" "$skill_dst"; then
        bak="$(next_backup_path "$skill_dst")"
        cp -p "$skill_dst" "$bak"
        fsync_path "$bak"
        fsync_path "$(dirname "$bak")"
        echo "[BACKUP] $skill_dst -> $bak"
      fi
    fi
    atomic_symlink "$skill_real" "$skill_dst"
    echo "[SYNC] skill linked: $skill_dst -> $skill_real"
  done
fi

if [[ -e "$GEMINI_MD" || -L "$GEMINI_MD" ]]; then
  echo "[WARN] unexpected duplicate file present (not created by this script): $GEMINI_MD" >&2
fi

exec "$0" --check
