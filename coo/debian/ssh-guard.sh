#!/usr/bin/env bash
# ssh-guard.sh — enforce single SSH ControlMaster for win-dev (and shared helpers for scp-guard.sh).
# Symlink as ~/.local/bin/ssh to shadow /usr/bin/ssh for interactive/agent calls.
# Resolves target HostName/User dynamically from ~/.ssh/config (no hardcoded LAN IPs).
# Bypass for testing only via SSH_BIN=/bin/echo.

set -euo pipefail

ssh_guard_resolve_target() {
  GUARD_ALIAS="${SSH_GUARD_HOST:-win-dev}"
  GUARD_IP="${SSH_GUARD_TARGET_IP:-}"
  GUARD_USER="${SSH_GUARD_TARGET_USER:-}"
  local cfg="${SSH_GUARD_CONFIG:-${HOME}/.ssh/config}"

  if [ -z "$GUARD_IP" ] || [ -z "$GUARD_USER" ]; then
    if [ -r "$cfg" ]; then
      local parsed parsed_ip parsed_user
      parsed="$(awk -v target="$GUARD_ALIAS" '
        BEGIN { in_host = 0; hn = ""; usr = "" }
        {
          sub(/#.*/, "")
          gsub(/^[ \t]+|[ \t]+$/, "")
          if ($0 == "") next
          if (match($0, /^[A-Za-z0-9]+[ \t]*=[ \t]*/)) {
            k = tolower(substr($0, 1, RLENGTH))
            gsub(/[ \t=]+$/, "", k)
            v = substr($0, RLENGTH + 1)
          } else {
            split($0, parts, /[ \t]+/)
            k = tolower(parts[1])
            sub(/^[^ \t]+[ \t]+/, "")
            v = $0
          }
          if (k == "host") {
            in_host = 0
            n = split(v, hosts, /[ \t]+/)
            for (i = 1; i <= n; i++) {
              if (hosts[i] == target) { in_host = 1; break }
            }
            next
          }
          if (k == "match") {
            in_host = 0
            next
          }
          if (in_host) {
            if (k == "hostname" && hn == "") hn = v
            if (k == "user" && usr == "") usr = v
          }
        }
        END { printf "%s|%s\n", hn, usr }
      ' "$cfg" 2>/dev/null || true)"
      IFS='|' read -r parsed_ip parsed_user <<< "$parsed"
      if [ -z "$GUARD_IP" ] && [ -n "${parsed_ip:-}" ]; then
        GUARD_IP="$parsed_ip"
      fi
      if [ -z "$GUARD_USER" ] && [ -n "${parsed_user:-}" ]; then
        GUARD_USER="$parsed_user"
      fi
    fi
  fi
}

ssh_guard_check_opt() {
  local lower
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -s '[:space:]' ' ')"
  lower="${lower# }"
  lower="${lower% }"
  case "$lower" in
    controlmaster=no|controlmaster=*no|"controlmaster no"|controlmaster=false|"controlmaster false")
      blocked_opt="$1"
      ;;
    controlpath=none|"controlpath none")
      blocked_opt="$1"
      ;;
  esac
}

ssh_guard_is_guarded_host() {
  local host="$1"
  if [ "$host" = "$GUARD_ALIAS" ]; then
    return 0
  fi
  if [ -n "$GUARD_IP" ] && [ "$host" = "$GUARD_IP" ]; then
    return 0
  fi
  return 1
}

ssh_guard_normalize_dest() {
  local dest="$1"
  if [ -n "$GUARD_IP" ]; then
    if [ "$dest" = "$GUARD_IP" ]; then
      printf '%s' "$GUARD_ALIAS"
      return 0
    fi
    if [ -n "$GUARD_USER" ] && [ "$dest" = "${GUARD_USER}@${GUARD_IP}" ]; then
      printf '%s' "$GUARD_ALIAS"
      return 0
    fi
  fi
  printf '%s' "$dest"
}

if [ "${SSH_GUARD_LIB_ONLY:-0}" = "1" ]; then
  return 0
fi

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
    out="$(SSH_BIN=/bin/echo SSH_GUARD_CONFIG="$tmp_cfg" SSH_GUARD_TARGET_IP="" SSH_GUARD_TARGET_USER="" "$self" "$@" 2>/dev/null)"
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
  assert_case "user@ip normalized to win-dev" \
    0 "win-dev echo ok" testuser@203.0.113.2 echo ok
  assert_case "bare ip normalized to win-dev" \
    0 "win-dev echo ok" 203.0.113.2 echo ok
  assert_case "block ControlMaster=no on win-dev" \
    2 "" -o ControlMaster=no win-dev echo ok
  assert_case "block ControlPath=none on user@ip" \
    2 "" -o ControlPath=none testuser@203.0.113.2 echo ok
  assert_case "block compact -oControlMaster=no" \
    2 "" -oControlMaster=no win-dev echo ok
  assert_case "block spaced ControlMaster no" \
    2 "" -o "ControlMaster no" win-dev echo ok
  assert_case "other-host untouched" \
    0 "other-host echo ok" other-host echo ok
  assert_case "other-host ControlMaster=no untouched" \
    0 "-o ControlMaster=no other-host echo ok" -o ControlMaster=no other-host echo ok

  # Missing config fallback still guards alias win-dev
  local out_missing rc_missing
  set +e
  out_missing="$(SSH_BIN=/bin/echo SSH_GUARD_CONFIG="/nonexistent/ssh_config" SSH_GUARD_TARGET_IP="" SSH_GUARD_TARGET_USER="" "$self" -o ControlMaster=no win-dev echo ok 2>/dev/null)"
  rc_missing=$?
  set -e
  if [ "$rc_missing" -eq 2 ] && [ -z "$out_missing" ]; then
    printf 'PASS: missing config still blocks win-dev (rc=%d)\n' "$rc_missing"
    pass=$((pass + 1))
  else
    printf 'FAIL: missing config still blocks win-dev (rc=%d, out=%q)\n' "$rc_missing" "$out_missing" >&2
    fail=$((fail + 1))
  fi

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

SSH_BIN="${SSH_BIN:-/usr/bin/ssh}"
ssh_guard_resolve_target

args=("$@")
n=${#args[@]}
i=0
dest_idx=-1
blocked_opt=""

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
  if ssh_guard_is_guarded_host "$host"; then
    if [ -n "$blocked_opt" ]; then
      printf 'ssh-guard: blocked %s for %s (Single SSH ControlMaster rule)\n' "$blocked_opt" "$dest" >&2
      exit 2
    fi
    args[$dest_idx]="$(ssh_guard_normalize_dest "$dest")"
  fi
fi

exec "$SSH_BIN" ${args[@]+"${args[@]}"}
