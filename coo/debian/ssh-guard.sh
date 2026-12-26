#!/usr/bin/env bash
# ssh-guard.sh — enforce single SSH ControlMaster for win-dev.
# Symlink as ~/.local/bin/ssh to shadow /usr/bin/ssh for interactive/agent calls.
# Bypass for testing only via SSH_BIN=/bin/echo.

set -euo pipefail

run_selftest() {
  local self="$0"
  local pass=0 fail=0

  assert_case() {
    local name="$1" expect_rc="$2" expect_out="$3"
    shift 3
    local out rc
    set +e
    out="$(SSH_BIN=/bin/echo "$self" "$@" 2>/dev/null)"
    rc=$?
    set -e
    if [ "$rc" -eq "$expect_rc" ] && [ "$out" = "$expect_out" ]; then
      printf 'PASS: %s (rc=%d, out=%q)\n' "$name" "$rc" "$out"
      pass=$((pass + 1))
    else
      printf 'FAIL: %s (expected rc=%d out=%q, got rc=%d out=%q)\n' \
        "$name" "$expect_rc" "$expect_out" "$rc" "$out" >&2
      fail=$((fail + 1))
    fi
  }

  assert_case "win-dev passthrough" \
    0 "win-dev echo ok" win-dev echo ok
  assert_case "saita@192.168.3.2 normalized" \
    0 "win-dev echo ok" saita@192.168.3.2 echo ok
  assert_case "block ControlMaster=no on win-dev" \
    2 "" -o ControlMaster=no win-dev echo ok
  assert_case "block ControlPath=none on saita@192.168.3.2" \
    2 "" -o ControlPath=none saita@192.168.3.2 echo ok
  assert_case "block compact -oControlMaster=no" \
    2 "" -oControlMaster=no win-dev echo ok
  assert_case "other-host untouched" \
    0 "other-host echo ok" other-host echo ok
  assert_case "other-host ControlMaster=no untouched" \
    0 "-o ControlMaster=no other-host echo ok" -o ControlMaster=no other-host echo ok

  printf 'SELFTEST: %d passed, %d failed\n' "$pass" "$fail"
  [ "$fail" -eq 0 ]
}

if [ "${1:-}" = "--selftest" ]; then
  run_selftest
  exit $?
fi

SSH_BIN="${SSH_BIN:-/usr/bin/ssh}"

args=("$@")
n=${#args[@]}
i=0
dest_idx=-1
blocked_opt=""

check_opt() {
  local lower
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    controlmaster=no|controlmaster=*no)
      blocked_opt="$1"
      ;;
    controlpath=none)
      blocked_opt="$1"
      ;;
  esac
}

while [ "$i" -lt "$n" ]; do
  a="${args[$i]}"
  case "$a" in
    --)
      if [ $((i + 1)) -lt "$n" ]; then
        dest_idx=$((i + 1))
      fi
      break
      ;;
    -o)
      if [ $((i + 1)) -lt "$n" ]; then
        check_opt "${args[$((i + 1))]}"
        i=$((i + 2))
        continue
      fi
      ;;
    -o*)
      check_opt "${a#-o}"
      i=$((i + 1))
      continue
      ;;
    -[BbcDEeFIiJLlmOpQRSWw])
      i=$((i + 2))
      continue
      ;;
    -*)
      i=$((i + 1))
      continue
      ;;
    *)
      dest_idx="$i"
      break
      ;;
  esac
  i=$((i + 1))
done

if [ "$dest_idx" -ge 0 ]; then
  dest="${args[$dest_idx]}"
  host="${dest#*@}"
  if [ "$host" = "win-dev" ] || [ "$host" = "192.168.3.2" ]; then
    if [ -n "$blocked_opt" ]; then
      printf 'ssh-guard: blocked %s for %s (Single SSH ControlMaster rule)\n' "$blocked_opt" "$dest" >&2
      exit 2
    fi
    if [ "$dest" = "saita@192.168.3.2" ] || [ "$dest" = "192.168.3.2" ]; then
      args[$dest_idx]="win-dev"
    fi
  fi
fi

exec "$SSH_BIN" "${args[@]}"
