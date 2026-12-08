# pure

Ubuntu 24.04 / 26.04 個人工具與錄影主機一鍵建置／系統優化腳本（已從舊版 Arch `pacman` 更新為 Ubuntu `apt`）。

## 內容
- `pkg.txt`：常用 CLI／開發工具（`neovim`、`tmux`、`ripgrep`、`fd-find`、`bat`、`fzf`、`zoxide`、`git-delta`、`xclip`、`trash-cli`、`ffmpeg`、`go`、`cargo`、`nvme-cli`、`smartmontools`、`chrony` 等）。
- `launch.sh`：一鍵安裝工具、建立 `fd`/`bat` 連結、套用 SSD `noatime`、`vm.swappiness=10`、`vm.dirty_*`、`journald 200M`、CPU `performance` 調校與同步 `coo/` 設定。
- `coo/`：個人終端、tmux、alacritty、NvChad 與字型設定檔。

## 用法

```bash
git clone https://github.com/ssyuand/pure.git ~/pure
cd ~/pure

# 1. 在這台舊機先打包「不在 git 裡的機密與狀態」（DB、金鑰、auth、systemd 設定）
./launch.sh --pack

# 2. 新 Ubuntu 電腦一鍵安裝工具＋系統調校（僅 CLI／伺服器）
./launch.sh

# 3. 含桌面工具（alacritty、fcitx5、字型、NvChad）
./launch.sh --desktop

# 4. 連同錄影主機（gs3 / gs3-web / netlogd / invariants）一起重建並還原狀態包
./launch.sh --recorder --bundle ~/comrouter-state-YYYYMMDD-HHMMSS.tar.gz
```
