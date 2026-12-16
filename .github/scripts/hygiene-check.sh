#!/usr/bin/env bash
# Public-repo hygiene guard: fail if any tracked text file contains private LAN
# addresses or credential-shaped strings. Runs in CI and locally:
#   .github/scripts/hygiene-check.sh            # scan tracked files (git ls-files)
#   .github/scripts/hygiene-check.sh FILE...    # scan specific files
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

declare -A PATTERNS=(
  ["private IPv4 192.168/16"]='(^|[^0-9.])192\.168\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
  ["private IPv4 10/8"]='(^|[^0-9.])10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
  ["private IPv4 172.16/12"]='(^|[^0-9.])172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
  ["GitHub token"]='(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}'
  ["AWS access key"]='AKIA[0-9A-Z]{16}'
  ["Google API key"]='AIza[0-9A-Za-z_-]{35}'
  ["Slack token"]='xox[baprs]-[A-Za-z0-9-]{10,}'
  ["Discord bot token"]='[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}'
  ["private key block"]='-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
)

if (( $# > 0 )); then
  files=("$@")
else
  mapfile -t files < <(git ls-files)
fi

fails=0
for label in "${!PATTERNS[@]}"; do
  # -I skips binary files (e.g. font archives); -H/-n give file:line for triage.
  if hits=$(grep -IHnE -- "${PATTERNS[$label]}" "${files[@]}" 2>/dev/null); then
    echo "[FAIL] $label:"
    sed 's/^/  /' <<<"$hits" | cut -c1-200
    fails=$((fails + 1))
  fi
done

if (( fails > 0 )); then
  echo "HYGIENE_FAIL categories=$fails"
  exit 1
fi
echo "HYGIENE_OK files=${#files[@]} patterns=${#PATTERNS[@]}"
