#!/usr/bin/env bash
# Ubuntu 一鍵環境建置與系統優化（由原本 Arch 版更新為 Ubuntu 24.04/26.04 通用）
# 用法：
#   ./launch.sh                             安裝個人 CLI／開發工具 + SSD/I/O/CPU 系統優化 + dotfiles（不動現有錄影服務）
#   ./launch.sh --desktop                   額外安裝桌面工具（alacritty、fcitx5、字型、NvChad）
#   ./launch.sh --recorder [--bundle FILE]  同時建置／還原錄影主機服務（gs3、gs3-web、netlogd、invariants）
#   ./launch.sh --pack [OUT.tar.gz]         打包目前這台的機密與本機狀態（供換機 --bundle 還原）
set -euo pipefail

PURE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAIWAN_PROXY_DIR="${TAIWAN_PROXY_DIR:-$HOME/Taiwan-proxy/Taiwan-proxy}"
WITH_DESKTOP=0
WITH_RECORDER=0
PACK_MODE=0
PACK_OUT=""
BUNDLE_FILE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --desktop) WITH_DESKTOP=1 ;;
    --recorder) WITH_RECORDER=1 ;;
    --bundle) shift; BUNDLE_FILE="${1:-}" ;;
    --pack) PACK_MODE=1; shift; PACK_OUT="${1:-}"; break ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "未知參數：$1" >&2; exit 2 ;;
  esac
  shift || true
done

if [ "$PACK_MODE" -eq 1 ]; then
  [ -x "$TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" ] || { echo "找不到 $TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" >&2; exit 1; }
  exec "$TAIWAN_PROXY_DIR/server/scripts/recorder-host-bootstrap.sh" pack ${PACK_OUT:+"$PACK_OUT"}
fi

echo "[pure] 更新 apt 並安裝 pkg.txt 工具..."
sudo apt-get update -qq
mapfile -t PKGS < <(awk '!/^#/ && NF {print $1}' "$PURE_DIR/pkg.txt")
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PKGS[@]}"

mkdir -p "$HOME/.local/bin"
[ -x /usr/bin/fdfind ] && ln -sf /usr/bin/fdfind "$HOME/.local/bin/fd"
[ -x /usr/bin/batcat ] && ln -sf /usr/bin/batcat "$HOME/.local/bin/bat"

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

install_dotfile() {
  local src="$1" dst="$2"
  if [ -e "$dst" ] && ! cmp -s "$src" "$dst"; then
    cp -a "$dst" "${dst}.bak.$(date +%Y%m%d-%H%M%S)"
  fi
  install -m 644 "$src" "$dst"
}

echo "[pure] 同步基礎 dotfiles（若已有不同設定會先備份 .bak）..."
[ -f "$PURE_DIR/coo/.tmux.conf" ] && install_dotfile "$PURE_DIR/coo/.tmux.conf" "$HOME/.tmux.conf"
[ -f "$PURE_DIR/coo/.gitconfig" ] && [ ! -e "$HOME/.gitconfig" ] && install_dotfile "$PURE_DIR/coo/.gitconfig" "$HOME/.gitconfig"

if [ "$WITH_DESKTOP" -eq 1 ]; then
  echo "[pure] 安裝桌面套件、字型與 NvChad..."
  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    alacritty fcitx5 fcitx5-chewing fonts-noto-cjk
  mkdir -p "$HOME/.config/alacritty"
  install_dotfile "$PURE_DIR/coo/alacritty.toml" "$HOME/.config/alacritty/alacritty.toml"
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
