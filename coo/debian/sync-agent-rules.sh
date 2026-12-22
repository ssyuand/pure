#!/usr/bin/env bash
# Single-source-of-truth global AI agent rules syncer.
# Symlinks all 4 global harness entrypoints directly to ~/pure's canonical AGENTS.md.
# Intentionally does NOT create ~/.gemini/GEMINI.md (avoids double-injection with syuan-core plugin).
#
# Usage:
#   sync-agent-rules.sh          Sync (create parent dirs, back up regular files, then replace drifted files with symlinks)
#   sync-agent-rules.sh --check  Verify all 4 targets resolve cleanly to master (exit non-zero on drift)

set -euo pipefail

MODE="sync"
if [[ "${1:-}" == "--check" ]]; then
  MODE="check"
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--check]" >&2
  exit 2
fi

# readlink -f is missing on macOS < 12.3; fall back to python3's realpath.
realpath_f() {
  readlink -f "$1" 2>/dev/null || python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1" 2>/dev/null
}

MASTER="${AGENT_RULES_MASTER:-$HOME/pure/coo/gemini/plugins/syuan-core/rules/AGENTS.md}"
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

# Optional machine-local private overlay (personal voice / business specifics).
# Never tracked in this repo; absent on public clones. A dangling link is drift.
OVERLAY="${AGENT_RULES_OVERLAY:-$HOME/.gemini/config/plugins/syuan-core/rules/VOICE.local.md}"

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
  if (( fails > 0 )); then
    echo "RULES_CHECK_FAIL failures=$fails"
    exit 1
  fi
  echo "RULES_CHECK_OK linked=${#TARGETS[@]}/${#TARGETS[@]} overlay=$overlay_state master=$MASTER_REAL"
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
    bak="$t.bak.$(date +%Y%m%d-%H%M%S)"
    mv "$t" "$bak"
    echo "[BACKUP] $t -> $bak"
  fi
  ln -sfn "$MASTER_REAL" "$t"
  echo "[SYNC] linked: $t -> $MASTER_REAL"
done

if [[ -e "$GEMINI_MD" || -L "$GEMINI_MD" ]]; then
  echo "[WARN] unexpected duplicate file present (not created by this script): $GEMINI_MD" >&2
fi

exec "$0" --check
