#!/usr/bin/env bash
# Ubuntu 一鍵環境建置與系統優化（由原本 Arch 版更新為 Ubuntu 24.04/26.04 通用）
# 用法：
#   ./launch.sh                             安裝個人 CLI／開發工具 + SSD/I/O/CPU 系統優化 + Catppuccin AI tmux 工作台（不動現有錄影服務）
#   ./launch.sh --dotfiles                  只同步 dotfiles、Catppuccin AI tmux 工作台與 TPM 外掛（免 sudo；macOS 僅支援此模式）
#   ./launch.sh --desktop                   額外安裝桌面工具（alacritty、fcitx5、字型、NvChad）
#   ./launch.sh --recorder [--bundle FILE]  同時建置／還原錄影主機服務（gs3、gs3-web、netlogd、invariants）
#   ./launch.sh --pack [OUT.tar.gz]         打包目前這台的機密與本機狀態（供換機 --bundle 還原，並同步備份 Chief 永久記憶）
#   ./launch.sh --pack-memory [OUT.tar.gz]  只安全備份 Chief 永久記憶（~/.local/state/assistant + usage.log，權限 600，不進 git）
set -euo pipefail

PURE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IS_MACOS=0
[ "$(uname -s)" = "Darwin" ] && IS_MACOS=1
TAIWAN_PROXY_DIR="${TAIWAN_PROXY_DIR:-$HOME/Taiwan-proxy/Taiwan-proxy}"
WITH_DESKTOP=0
WITH_RECORDER=0
DOTFILES_ONLY=0
PACK_MODE=0
PACK_MEM_MODE=0
PACK_OUT=""
BUNDLE_FILE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dotfiles|--tmux) DOTFILES_ONLY=1 ;;
    --desktop) WITH_DESKTOP=1 ;;
    --recorder) WITH_RECORDER=1 ;;
    --bundle) shift; BUNDLE_FILE="${1:-}" ;;
    --pack) PACK_MODE=1; shift; PACK_OUT="${1:-}"; break ;;
    --pack-memory) PACK_MEM_MODE=1; shift; PACK_OUT="${1:-}"; break ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "未知參數：$1" >&2; exit 2 ;;
  esac
  shift || true
done

pack_assistant_memory() {
  local out_file="${1:-$HOME/assistant-memory-backup-$(date +%Y%m%d-%H%M%S).tar.gz}"
  local items=()
  [ -d "$HOME/.local/state/assistant" ] && items+=(".local/state/assistant")
  [ -f "$HOME/.local/state/tmux-ai/usage.log" ] && items+=(".local/state/tmux-ai/usage.log")
  [ -f "$HOME/.config/pure/fleet-hosts.tsv" ] && items+=(".config/pure/fleet-hosts.tsv")
  [ -f "$HOME/.config/pure/gemini-api.env" ] && items+=(".config/pure/gemini-api.env")
  [ -f "$HOME/.config/pure/api-billing-url" ] && items+=(".config/pure/api-billing-url")
  [ -f "$HOME/.config/pure/api-spend-url" ] && items+=(".config/pure/api-spend-url")
  [ -e "$HOME/.gemini/config/plugins/syuan-core/rules/VOICE.local.md" ] && items+=(".gemini/config/plugins/syuan-core/rules/VOICE.local.md")
  if [ "${#items[@]}" -eq 0 ]; then
    echo "[pure] 找不到可備份的記憶檔（~/.local/state/assistant 或 usage.log）。" >&2
    return 1
  fi
  mkdir -p "$(dirname "$out_file")"
  (
    umask 077
    tar -C "$HOME" -czf "$out_file" "${items[@]}"
  )
  chmod 600 "$out_file"
  echo "[pure] 已安全備份 Chief 永久記憶、Gemini API 設定與私有語氣檔（權限 600，絕不進 git）：$out_file"
}

if [ "$PACK_MEM_MODE" -eq 1 ]; then
  pack_assistant_memory ${PACK_OUT:+"$PACK_OUT"}
  exit 0
fi

if [ "$PACK_MODE" -eq 1 ]; then
  pack_assistant_memory || true
  [ -x "$TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" ] || { echo "找不到 $TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" >&2; exit 1; }
  exec "$TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" pack ${PACK_OUT:+"$PACK_OUT"}
fi

install_dotfile() {
  local src="$1" dst="$2" mode="${3:-644}"
  local atomic_helper="$PURE_DIR/coo/scripts/atomic-install.py"
  local dst_real src_real bak_dir bak_base bak_path seq
  mkdir -p "$(dirname "$dst")"
  if [ -L "$dst" ]; then
    dst_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$dst" 2>/dev/null || true)"
    src_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$src" 2>/dev/null || true)"
    if [ -e "$dst" ] && [ -f "$src" ] && [ -n "$dst_real" ] && [ "$dst_real" = "$src_real" ]; then
      return 0
    fi
    echo "[pure] 錯誤：拒絕覆寫指向不同目標或懸空的符號連結：$dst" >&2
    return 1
  fi
  if [ ! -f "$atomic_helper" ]; then
    echo "[pure] 錯誤：找不到 $atomic_helper，拒絕非原子覆寫 $dst" >&2
    return 1
  fi
  if [ -e "$dst" ] && [ ! -f "$dst" ]; then
    echo "[pure] 錯誤：目標不是一般檔案，拒絕覆寫：$dst" >&2
    return 1
  fi
  if [ -f "$dst" ] && ! cmp -s "$src" "$dst"; then
    bak_dir="$HOME/.config/debian/.backups"
    mkdir -p "$bak_dir"
    bak_base="$bak_dir/$(basename "$dst").bak.$(date +%Y%m%d-%H%M%S)"
    bak_path="$bak_base"
    seq=1
    while [ -e "$bak_path" ] || [ -L "$bak_path" ]; do
      bak_path="${bak_base}-${seq}"
      seq=$((seq + 1))
    done
    cp -a "$dst" "$bak_path"
  fi
  python3 "$atomic_helper" --src "$src" --dst "$dst" --mode "$mode" >/dev/null
}

install_tmux_plugin() {
  local name="$1" repo="$2"
  local dst="$HOME/.tmux/plugins/$name"
  if [ -d "$dst/.git" ] || [ -e "$dst/${name}.tmux" ]; then
    return 0
  fi
  mkdir -p "$HOME/.tmux/plugins"
  if ! git clone --depth 1 "$repo" "$dst" >/dev/null 2>&1; then
    echo "[pure] 警告：無法下載 tmux 外掛 $name ($repo)，請確認網路後重試。" >&2
  fi
}

install_launchd_agents() {
  [ -d "$PURE_DIR/coo/macos" ] || return 0
  local py3="" pyver cand tmp f
  for cand in "$(command -v python3 || true)" /opt/homebrew/bin/python3 /usr/local/bin/python3; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
      py3="$cand"
      break
    fi
    [ -z "$py3" ] && py3="$cand"
  done
  if [ -z "$py3" ]; then
    echo "[pure] 警告：找不到 python3，launchd plist 無法產生（brew install python）。" >&2
    return 0
  fi
  pyver="$("$py3" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo 0.0)"
  if ! "$py3" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
    echo "[pure] 警告：$py3 是 Python $pyver，需要 3.12+（brew install python 後重跑 --dotfiles）。" >&2
  fi
  mkdir -p "$HOME/Library/LaunchAgents"
  mkdir -p -m 700 "$HOME/.local/state/tmux-ai/launchd"
  tmp="$(mktemp -d)"
  for f in com.pure.chief-discord.plist com.pure.tmux-fleet-patrol.plist com.pure.chief-proactive.plist; do
    [ -f "$PURE_DIR/coo/macos/$f" ] || continue
    "$py3" - "$PURE_DIR/coo/macos/$f" "$tmp/$f" "$HOME" "$py3" <<'PY'
import sys
from xml.sax.saxutils import escape
src, dst, home, py = sys.argv[1:5]
txt = open(src, encoding="utf-8").read()
txt = txt.replace("__HOME__", escape(home)).replace("__PYTHON3__", escape(py))
open(dst, "w", encoding="utf-8").write(txt)
PY
    install_dotfile "$tmp/$f" "$HOME/Library/LaunchAgents/$f" 644
  done
  rm -rf "$tmp"
  echo "[pure] 已寫入 ~/Library/LaunchAgents/com.pure.*.plist（尚未載入）。啟用：launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pure.chief-discord.plist"
}

warn_macos_prereqs() {
  local missing=() tool
  for tool in tmux fzf flock ffmpeg; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "[pure] 提示：macOS 缺少建議工具：${missing[*]}（brew install ${missing[*]}）" >&2
  fi
}

install_dotfiles_and_tmux() {
  echo "[pure] 同步基礎 dotfiles 與 Catppuccin AI tmux 工作台..."
  mkdir -p "$HOME/.local/bin" "$HOME/.config/debian"
  [ -x /usr/bin/fdfind ] && ln -sf /usr/bin/fdfind "$HOME/.local/bin/fd"
  [ -x /usr/bin/batcat ] && ln -sf /usr/bin/batcat "$HOME/.local/bin/bat"

  if [ -d "$PURE_DIR/coo/debian" ]; then
    local f
    for f in tmux.conf chief-tmux.conf bashrc assistant-brief.md pure_lib.py chat_fsm_spec_gen.py chief-core.system.service chief-watchdog.system.service chief-watchdog.system.timer chief-discord.service tmux-fleet-patrol.service tmux-fleet-patrol.timer chief-proactive.service chief-proactive.timer agy-model-watch.service agy-model-watch.timer chief-context-backup.service chief-context-backup.timer chief-auto-compact.service chief-auto-compact.timer; do
      [ -f "$PURE_DIR/coo/debian/$f" ] && install_dotfile "$PURE_DIR/coo/debian/$f" "$HOME/.config/debian/$f" 644
    done
    for f in tmux-hub tmux-ai-engine.py tmux-mcp.py chief-discord.py pure-watchdog.py pure-learn.py chief-guard chief-core chief-portal chief-watchdog sync-agent-rules.sh agy-safe agy-model-watch chief-auto-compact; do
      [ -f "$PURE_DIR/coo/debian/$f" ] && install_dotfile "$PURE_DIR/coo/debian/$f" "$HOME/.config/debian/$f" 755
    done
    if [ "$IS_MACOS" -eq 0 ]; then
      mkdir -p "$HOME/.config/systemd/user"
      for f in chief-discord.service tmux-fleet-patrol.service tmux-fleet-patrol.timer chief-proactive.service chief-proactive.timer agy-model-watch.service agy-model-watch.timer chief-context-backup.service chief-context-backup.timer chief-auto-compact.service chief-auto-compact.timer; do
        [ -f "$PURE_DIR/coo/debian/$f" ] && install_dotfile "$PURE_DIR/coo/debian/$f" "$HOME/.config/systemd/user/$f" 644
      done
      if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
        [ -f "$HOME/.config/systemd/user/agy-model-watch.timer" ] && systemctl --user enable --now agy-model-watch.timer >/dev/null 2>&1 || true
        [ -f "$HOME/.config/systemd/user/chief-context-backup.timer" ] && systemctl --user enable --now chief-context-backup.timer >/dev/null 2>&1 || true
        [ -f "$HOME/.config/systemd/user/chief-auto-compact.timer" ] && systemctl --user enable --now chief-auto-compact.timer >/dev/null 2>&1 || true
      fi
      # Retire legacy user-level chief-core.service if present (superseded by PID 1 system unit)
      if [ -e "$HOME/.config/systemd/user/chief-core.service" ]; then
        systemctl --user disable chief-core.service >/dev/null 2>&1 || true
        rm -f "$HOME/.config/systemd/user/chief-core.service" "$HOME/.config/debian/chief-core.service"
        systemctl --user daemon-reload >/dev/null 2>&1 || true
      fi
    fi
  fi
  if [ "$IS_MACOS" -eq 1 ]; then
    install_launchd_agents
  fi
  if [ -f "$PURE_DIR/coo/gemini/plugins/syuan-core/plugin.json" ]; then
    install_dotfile "$PURE_DIR/coo/gemini/plugins/syuan-core/plugin.json" "$HOME/.gemini/config/plugins/syuan-core/plugin.json" 644
  fi
  if [ -d "$PURE_DIR/coo/gemini/plugins/syuan-core/skills" ]; then
    local skill_f
    for skill_f in "$PURE_DIR/coo/gemini/plugins/syuan-core/skills/"*.md; do
      [ -f "$skill_f" ] && install_dotfile "$skill_f" "$HOME/.gemini/config/plugins/syuan-core/skills/$(basename "$skill_f")" 644
    done
  fi
  if [ -x "$HOME/.config/debian/sync-agent-rules.sh" ] && [ -f "$PURE_DIR/coo/gemini/plugins/syuan-core/rules/AGENTS.md" ]; then
    # Sync ends with its own --check; a drift report (e.g. a pre-existing ~/.gemini/GEMINI.md from Gemini CLI)
    # must not abort the rest of the install under set -e.
    AGENT_RULES_MASTER="$PURE_DIR/coo/gemini/plugins/syuan-core/rules/AGENTS.md" "$HOME/.config/debian/sync-agent-rules.sh" \
      || echo "[pure] 警告：規則檢查未通過（見上方 [FAIL]），其餘安裝繼續進行。" >&2
  fi
  local rules_dir="$HOME/.gemini/config/plugins/syuan-core/rules"
  local has_local_overlay=0 overlay_f
  if [ -d "$rules_dir" ]; then
    for overlay_f in "$rules_dir/"*.local.md; do
      if [ -f "$overlay_f" ]; then
        has_local_overlay=1
        break
      fi
    done
  fi
  if [ "$has_local_overlay" -eq 0 ] && [ -f "$PURE_DIR/coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example" ]; then
    echo "[pure] 提示：尚未設定個人語氣／脈絡檔（*.local.md）；可複製 $PURE_DIR/coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example 到 $rules_dir/VOICE.local.md 自訂回覆風格、結構與語言。"
  fi
  mkdir -p -m 700 "$HOME/.local/state/assistant" "$HOME/.local/state/tmux-ai"

  if [ "$IS_MACOS" -eq 0 ] && command -v loginctl >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
    local cur_linger=""
    cur_linger="$(loginctl show-user "$USER" -p Linger 2>/dev/null || true)"
    if [[ "$cur_linger" != "Linger=yes" ]]; then
      loginctl enable-linger "$USER" 2>/dev/null || true
    fi
  fi

  [ -f "$PURE_DIR/coo/bin/chief-watch" ] && install_dotfile "$PURE_DIR/coo/bin/chief-watch" "$HOME/.local/bin/chief-watch" 755
  [ -f "$PURE_DIR/coo/bin/chief" ] && install_dotfile "$PURE_DIR/coo/bin/chief" "$HOME/.local/bin/chief" 755
  [ -f "$PURE_DIR/coo/bin/chief-context-backup" ] && install_dotfile "$PURE_DIR/coo/bin/chief-context-backup" "$HOME/.local/bin/chief-context-backup" 700
  [ -f "$PURE_DIR/coo/bin/pure" ] && install_dotfile "$PURE_DIR/coo/bin/pure" "$HOME/.local/bin/pure" 755
  [ -f "$HOME/.config/debian/agy-safe" ] && ln -sf "$HOME/.config/debian/agy-safe" "$HOME/.local/bin/agy-safe"
  [ -f "$PURE_DIR/coo/.tmux.conf" ] && install_dotfile "$PURE_DIR/coo/.tmux.conf" "$HOME/.tmux.conf" 644
  [ -f "$PURE_DIR/coo/.gitconfig" ] && [ ! -e "$HOME/.gitconfig" ] && install_dotfile "$PURE_DIR/coo/.gitconfig" "$HOME/.gitconfig" 644

  touch "$HOME/.bashrc"
  if ! grep -Fq '.config/debian/bashrc' "$HOME/.bashrc"; then
    printf '\n[[ -r "$HOME/.config/debian/bashrc" ]] && source "$HOME/.config/debian/bashrc"\n' >> "$HOME/.bashrc"
  fi

  echo "[pure] 檢查／安裝 TPM 與 tmux 外掛..."
  install_tmux_plugin tpm "https://github.com/tmux-plugins/tpm.git"
  install_tmux_plugin tmux-resurrect "https://github.com/tmux-plugins/tmux-resurrect.git"
  install_tmux_plugin tmux-continuum "https://github.com/tmux-plugins/tmux-continuum.git"

  if command -v tmux >/dev/null 2>&1 && tmux info >/dev/null 2>&1; then
    tmux source-file "$HOME/.tmux.conf" >/dev/null 2>&1 || true
  fi
  if [ "$IS_MACOS" -eq 1 ]; then
    warn_macos_prereqs
    echo "[pure] macOS 提示：預設 shell 為 zsh（不會自動修改 ~/.zshrc）。請自行加入 PATH："
    echo "[pure]   echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
  fi
  if [ -x "$HOME/.config/debian/tmux-hub" ]; then
    echo "[pure] 執行系統自我健檢..."
    "$HOME/.config/debian/tmux-hub" --doctor --check || true
  fi
}

if [ "$DOTFILES_ONLY" -eq 1 ]; then
  install_dotfiles_and_tmux
  echo "[pure] 完成（dotfiles + Catppuccin AI tmux 工作台）！"
  exit 0
fi

if [ "$IS_MACOS" -eq 1 ]; then
  echo "[pure] macOS 目前只支援 --dotfiles（完整安裝、--desktop、--recorder 依賴 apt/systemd，僅限 Ubuntu）。" >&2
  echo "[pure] 請先安裝：brew install tmux fzf fd bat ripgrep flock python ffmpeg" >&2
  echo "[pure] 然後執行：./launch.sh --dotfiles" >&2
  exit 1
fi

echo "[pure] 更新 apt 並安裝 pkg.txt 工具..."
sudo apt-get update -qq
mapfile -t PKGS < <(awk '!/^#/ && NF {print $1}' "$PURE_DIR/pkg.txt")
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PKGS[@]}"

echo "[pure] 套用 Ubuntu SSD / I/O / CPU 效能優化..."
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=14day\n' | sudo tee /etc/systemd/journald.conf.d/50-size.conf >/dev/null
sudo systemctl restart systemd-journald

cat <<'SYSCTL' | sudo tee /etc/sysctl.d/90-gs3-ssd.conf >/dev/null
vm.swappiness = 10
vm.vfs_cache_pressure = 50
vm.dirty_background_bytes = 67108864
vm.dirty_bytes = 268435456
SYSCTL
sudo sysctl -p /etc/sysctl.d/90-gs3-ssd.conf

cat <<'UNIT' | sudo tee /etc/systemd/system/cpu-performance.service >/dev/null
[Unit]
Description=Set CPU scaling governor to performance
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do [ -w "$g" ] && echo performance > "$g" || true; done'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now cpu-performance.service
sudo systemctl disable --now multipathd.service multipathd.socket 2>/dev/null || true

sudo python3 - <<'PY'
p = "/etc/fstab"
lines = open(p, encoding="utf-8").read().splitlines()
out = []
for ln in lines:
    if ln.lstrip().startswith("#"):
        out.append(ln)
        continue
    parts = ln.split()
    if len(parts) >= 4 and parts[1] == "/" and "noatime" not in parts[3].split(","):
        parts[3] = parts[3] + ",noatime"
        ln = " ".join(parts)
    out.append(ln)
open(p, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
sudo mount -o remount,noatime / || true

install_chief_system_units() {
  local target_user="${USER:-$(id -un)}"
  local target_group target_uid target_home target_workdir
  target_group="$(id -gn "$target_user")"
  target_uid="$(id -u "$target_user")"
  target_home="$HOME"
  target_workdir="$target_home/hermes"
  [ -d "$target_workdir" ] || target_workdir="$target_home"

  echo "[pure] 安裝系統層 PID 1 Chief 守護服務與 60s Watchdog..."
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  sed \
    -e "s|__USER__|$target_user|g" \
    -e "s|__GROUP__|$target_group|g" \
    -e "s|__HOME__|$target_home|g" \
    -e "s|__UID__|$target_uid|g" \
    -e "s|__WORKDIR__|$target_workdir|g" \
    "$PURE_DIR/coo/debian/chief-core.system.service" > "$tmp_dir/chief-core.service"
  sed \
    -e "s|__USER__|$target_user|g" \
    -e "s|__GROUP__|$target_group|g" \
    -e "s|__HOME__|$target_home|g" \
    -e "s|__UID__|$target_uid|g" \
    -e "s|__WORKDIR__|$target_workdir|g" \
    "$PURE_DIR/coo/debian/chief-watchdog.system.service" > "$tmp_dir/chief-watchdog.service"

  sudo install -o root -g root -m 755 "$PURE_DIR/coo/debian/chief-watchdog" /usr/local/sbin/chief-watchdog
  sudo install -o root -g root -m 644 "$tmp_dir/chief-core.service" /etc/systemd/system/chief-core.service
  sudo install -o root -g root -m 644 "$tmp_dir/chief-watchdog.service" /etc/systemd/system/chief-watchdog.service
  sudo install -o root -g root -m 644 "$PURE_DIR/coo/debian/chief-watchdog.system.timer" /etc/systemd/system/chief-watchdog.timer
  rm -rf -- "$tmp_dir"
  sudo systemctl daemon-reload
  sudo systemctl enable chief-core.service
}

install_dotfiles_and_tmux
install_chief_system_units

if [ "$WITH_DESKTOP" -eq 1 ]; then
  echo "[pure] 安裝桌面套件、字型與 NvChad..."
  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    alacritty fcitx5 fcitx5-chewing fonts-noto-cjk
  mkdir -p "$HOME/.config/alacritty"
  install_dotfile "$PURE_DIR/coo/alacritty.toml" "$HOME/.config/alacritty/alacritty.toml" 644
  [ -f "$PURE_DIR/coo/font.tar" ] && sudo tar -xf "$PURE_DIR/coo/font.tar" -C /usr/share/fonts && sudo fc-cache -f || true
  if [ ! -d "$HOME/.config/nvim" ]; then
    git clone https://github.com/NvChad/NvChad "$HOME/.config/nvim" --depth 1
    cp -r "$PURE_DIR/coo/custom/" "$HOME/.config/nvim/lua/"
  fi
fi

if [ "$WITH_RECORDER" -eq 1 ]; then
  echo "[pure] 建置／還原錄影主機服務..."
  if [ ! -d "$TAIWAN_PROXY_DIR/.git" ]; then
    mkdir -p "$(dirname "$TAIWAN_PROXY_DIR")"
    git clone -b main https://github.com/ssyuand/Taiwan-proxy.git "$TAIWAN_PROXY_DIR"
  fi
  "$TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" apply ${BUNDLE_FILE:+--bundle "$BUNDLE_FILE"}
fi

echo "[pure] 完成！"
