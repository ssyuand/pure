#!/usr/bin/env bash
# scp-guard.sh — enforce single SSH ControlMaster for win-dev on scp calls.
# Shares target resolution and option-blocking logic with ssh-guard.sh.
# Symlink as ~/.local/bin/scp to shadow /usr/bin/scp for interactive/agent calls.
# Bypass for testing only via SCP_BIN=/bin/echo.

set -euo pipefail

_src="${BASH_SOURCE[0]}"
while [ -L "$_src" ]; do
  _dir="$(cd -P "$(dirname "$_src")" && pwd)"
  _src="$(readlink "$_src")"
  case "$_src" in
    /*) ;;
    *) _src="${_dir}/${_src}" ;;
  esac
done
SCRIPT_DIR="$(cd -P "$(dirname "$_src")" && pwd)"

# shellcheck source=coo/debian/ssh-guard.sh
SSH_GUARD_LIB_ONLY=1 source "${SCRIPT_DIR}/ssh-guard.sh"

run_selftest() {
  local self="$0"
  local pass=0 fail=0
  local tmp_cfg
  tmp_cfg="$(mktemp)"
  trap 'rm -f "${tmp_cfg:-}"' RETURN
  cat > "$tmp_cfg" <<'EOF'
# Test SSH config using RFC 5737 TEST-NET-3 address
Host win-dev
  HostName 203.0.113.2
  User testuser
  ControlMaster auto
  ControlPath ~/.ssh/cm-%C
EOF

  assert_case() {
    local name="$1" expect_rc="$2" expect_out="$3"
    shift 3
    local out rc
    set +e
    out="$(SCP_BIN=/bin/echo SSH_GUARD_CONFIG="$tmp_cfg" SSH_GUARD_TARGET_IP="" SSH_GUARD_TARGET_USER="" "$self" "$@" 2>/dev/null)"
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

  assert_case "win-dev upload passthrough" \
    0 "local.txt win-dev:/tmp/" local.txt win-dev:/tmp/
  assert_case "user@ip upload normalized" \
    0 "local.txt win-dev:/tmp/" local.txt testuser@203.0.113.2:/tmp/
  assert_case "bare ip download normalized" \
    0 "win-dev:/tmp/out.log ./out.log" 203.0.113.2:/tmp/out.log ./out.log
  assert_case "scp:// URI normalized" \
    0 "local.txt scp://win-dev/tmp/" local.txt scp://testuser@203.0.113.2/tmp/
  assert_case "multiple files upload normalized" \
    0 "-r a.txt b.txt win-dev:/tmp/" -r a.txt b.txt testuser@203.0.113.2:/tmp/
  assert_case "block ControlMaster=no on win-dev target" \
    2 "" -o ControlMaster=no local.txt win-dev:/tmp/
  assert_case "block ControlPath=none on user@ip target" \
    2 "" -o ControlPath=none local.txt testuser@203.0.113.2:/tmp/
  assert_case "block compact -oControlMaster=no on source" \
    2 "" -oControlMaster=no 203.0.113.2:/tmp/a.txt ./
  assert_case "block spaced ControlMaster no" \
    2 "" -o "ControlMaster no" local.txt win-dev:/tmp/
  assert_case "other-host untouched" \
    0 "local.txt other-host:/tmp/" local.txt other-host:/tmp/
  assert_case "other-host ControlMaster=no untouched" \
    0 "-o ControlMaster=no local.txt other-host:/tmp/" -o ControlMaster=no local.txt other-host:/tmp/
  assert_case "local path with colon after slash untouched" \
    0 "./dir/a:b.txt ./dest/" ./dir/a:b.txt ./dest/

  if [ "$fail" -eq 0 ]; then
    printf 'SELFTEST PASS: %d passed, %d failed\n' "$pass" "$fail"
    return 0
  fi
  printf 'SELFTEST FAIL: %d passed, %d failed\n' "$pass" "$fail" >&2
  return 1
}

if [ "${1:-}" = "--selftest" ]; then
  run_selftest
  exit $?
fi

SCP_BIN="${SCP_BIN:-/usr/bin/scp}"
ssh_guard_resolve_target

args=("$@")
n=${#args[@]}
i=0
blocked_opt=""
operand_idxs=()

while [ "$i" -lt "$n" ]; do
  a="${args[$i]}"
  case "$a" in
    --)
      i=$((i + 1))
      while [ "$i" -lt "$n" ]; do
        operand_idxs+=("$i")
        i=$((i + 1))
      done
      break
      ;;
    -o)
      if [ $((i + 1)) -lt "$n" ]; then
        ssh_guard_check_opt "${args[$((i + 1))]}"
        i=$((i + 2))
        continue
      fi
      ;;
    -o*)
      ssh_guard_check_opt "${a#-o}"
      i=$((i + 1))
      continue
      ;;
    -[cDFiJlPSX])
      i=$((i + 2))
      continue
      ;;
    -*)
      i=$((i + 1))
      continue
      ;;
    *)
      operand_idxs+=("$i")
      i=$((i + 1))
      continue
      ;;
  esac
  i=$((i + 1))
done

for idx in ${operand_idxs[@]+"${operand_idxs[@]}"}; do
  op="${args[$idx]}"
  case "$op" in
    scp://*)
      rest="${op#scp://}"
      authority="${rest%%/*}"
      path_part=""
      if [ "$rest" != "$authority" ]; then
        path_part="/${rest#*/}"
      fi
      hostspec="${authority%%:*}"
      port_part=""
      if [ "$authority" != "$hostspec" ]; then
        port_part=":${authority#*:}"
      fi
      host="${hostspec#*@}"
      if ssh_guard_is_guarded_host "$host"; then
        if [ -n "$blocked_opt" ]; then
          printf 'scp-guard: blocked %s for %s (Single SSH ControlMaster rule)\n' "$blocked_opt" "$hostspec" >&2
          exit 2
        fi
        norm="$(ssh_guard_normalize_dest "$hostspec")"
        args[$idx]="scp://${norm}${port_part}${path_part}"
      fi
      ;;
    *:*)
      hostspec="${op%%:*}"
      rempath="${op#*:}"
      # Standard scp rule: a remote hostspec is non-empty and contains no '/'.
      if [ -n "$hostspec" ] && [ "${hostspec#*/}" = "$hostspec" ]; then
        host="${hostspec#*@}"
        if ssh_guard_is_guarded_host "$host"; then
          if [ -n "$blocked_opt" ]; then
            printf 'scp-guard: blocked %s for %s (Single SSH ControlMaster rule)\n' "$blocked_opt" "$hostspec" >&2
            exit 2
          fi
          norm="$(ssh_guard_normalize_dest "$hostspec")"
          args[$idx]="${norm}:${rempath}"
        fi
      fi
      ;;
  esac
done

exec "$SCP_BIN" ${args[@]+"${args[@]}"}
