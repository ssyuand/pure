#!/usr/bin/env bash
# Public-repo hygiene guard: fail if any tracked text file contains private LAN
# addresses, credential-shaped strings, or symlinks. Runs in CI and locally:
#   .github/scripts/hygiene-check.sh            # scan tracked files (git ls-files)
#   .github/scripts/hygiene-check.sh FILE...    # scan specific files
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Bash 3.2 compatible (macOS default /bin/bash lacks `declare -A` and `mapfile`).
LABELS=(
  "private IPv4 192.168/16"
  "private IPv4 10/8"
  "private IPv4 172.16/12"
  "GitHub token"
  "AWS access key"
  "Google API key"
  "Google AI Studio Auth key"
  "Slack token"
  "Discord bot token"
  "private key block"
)
PATTERNS=(
  '(^|[^0-9.])192\.168\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
  '(^|[^0-9.])10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
  '(^|[^0-9.])172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
  '(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}'
  'AKIA[0-9A-Z]{16}'
  'AIza[0-9A-Za-z_-]{35}'
  'AQ\.[0-9A-Za-z_-]{30,}'
  'xox[baprs]-[A-Za-z0-9-]{10,}'
  '[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}'
  '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
)

files=()
fails=0
if (( $# > 0 )); then
  for _f in "$@"; do
    if [[ -L "$_f" ]]; then
      echo "[FAIL] symlink argument (not followed): $_f"
      fails=$((fails + 1))
      continue
    fi
    files+=("$_f")
  done
else
  # Reject tracked symlinks (mode 120000) so scans never follow links out of the repo.
  tracked_symlinks=$(git ls-files -s | awk '$1 == "120000"' | cut -f2-)
  if [[ -n "$tracked_symlinks" ]]; then
    echo "[FAIL] tracked symlink:"
    while IFS= read -r _s; do
      [[ -n "$_s" ]] && echo "  $_s"
    done <<<"$tracked_symlinks"
    fails=$((fails + 1))
  fi
  while IFS= read -r _f; do
    [[ -n "$_f" && ! -L "$_f" ]] && files+=("$_f")
  done < <(git ls-files)
fi

if (( ${#files[@]} > 0 )); then
  i=0
  while (( i < ${#LABELS[@]} )); do
    label="${LABELS[$i]}"
    pattern="${PATTERNS[$i]}"
    # -I skips binary files (e.g. font archives); -H/-n give file:line for triage.
    if hits=$(grep -IHnE -- "$pattern" "${files[@]}" 2>/dev/null); then
      echo "[FAIL] $label:"
      awk -F: '{print "  " $1 ":" $2}' <<<"$hits"
      fails=$((fails + 1))
    fi
    i=$((i + 1))
  done
fi

if (( fails > 0 )); then
  echo "HYGIENE_FAIL categories=$fails"
  exit 1
fi
echo "HYGIENE_OK files=${#files[@]} patterns=${#PATTERNS[@]}"
