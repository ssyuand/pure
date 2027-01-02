# 守關系統安裝與設定指南

**繁體中文** | [English](GUARD-SETUP.md) | [決策紀錄](DECISIONS.md) | [執行邊界矩陣](../coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md)

`pure` 把機器專屬規則一律放在 git 之外的 `~/.config/pure/`（權限 `0600`），確保公開倉庫乾淨、零機密外洩。這份文件用白話說明四層設定驅動守關在做什麼、為什麼有些關卡「壞了就擋」（fail-closed）、有些「壞了就放行」（fail-open），以及三分鐘內怎麼自己裝起來。

---

## 1. 四層設定驅動守關

| 層級 | 設定檔（`~/.config/pure/`） | 執行元件 | 壞掉時的預設行為 | 為什麼這樣設計 |
|---|---|---|---|---|
| **1. 工具執行前守關** | `protected-paths.json` | `pure-pre-tool-guard`（`coo/rust/pure-guards`，支援 `agy`、Claude Code、Codex；內嵌 `pure-reply-lint` 與 Claude Code 選配 `--adr-context`） | 僅缺檔時 **fail-open**；`protected-paths.json` 損毀／不可讀、regex 寫錯（擋 `run_command`）、內嵌 `reply-lint` 違規或設定錯誤、命中規則、或巢狀 shell `depth > 2` 時一律 **fail-closed** | 沒設定的機器可正常使用；但鎖定設定檔損毀、regex 無效或 linter 異常時，絕不能靜默繞過防護。 |
| **2. 回覆與禁用詞檢查** | `banned-terms.json` | `pure-reply-lint`（`reply-lint`）＋直接內嵌於 `pure-discord` | 預設路徑不存在時**跳過**；只要顯式設了 `PURE_BANNED_TERMS_FILE` 卻缺檔／空檔／目錄／格式錯，或預設檔本身損毀，一律 **fail-closed（`rc=2`）** | 沒設定禁用詞的人不該被卡住；但你刻意指定的覆寫路徑打錯字，或禁詞檔壞掉時，絕不能靜默放行。 |
| **3. 警報豁免** | `alert-waivers.json` | `pure-alert-poller` | JSON 壞掉、缺 `reason`、缺 `expires_at`、已過期，或到期日超過 **365 天**，一律 **fail-open**（不壓警報） | 過期或寫錯的豁免絕不能把真正的故障靜靜吞掉。 |
| **4. 本機回歸檢查** | `eval-targets.json` | `coo/scripts/ops-eval.py` | 沒設定或在 `--ci` 模式時**跳過**；目標檔缺失且未標 `"required": false` 時 **fail-closed** | 正式機的關鍵檔案不見了應該大聲報錯，除非你明確標記它只是選配。 |

### 為什麼每條規則都要寫 `"reason"`

當守關擋下操作、跳過警報豁免或 eval 失敗時，輸出會直接附上你寫的 `"reason"`。這樣不管是未來的 Agent 還是你自己，不用猜 regex 在擋什麼，一眼就知道當初為什麼加這把鎖。

---

## 2. 三分鐘快速安裝

### 步驟 1：複製範本並鎖權限（`0600`）

```bash
mkdir -p ~/.config/pure
chmod 700 ~/.config/pure

cp examples/pure/protected-paths.example.json ~/.config/pure/protected-paths.json
cp examples/pure/banned-terms.example.json    ~/.config/pure/banned-terms.json
cp examples/pure/alert-waivers.example.json   ~/.config/pure/alert-waivers.json
cp examples/pure/eval-targets.example.json    ~/.config/pure/eval-targets.json

chmod 600 ~/.config/pure/*.json
```

依你的機器修改路徑、服務名稱、禁詞與 timer。**不要**把 `~/.config/pure/*.json` 提交進公開倉庫。

### 步驟 2：編譯並安裝 Rust 守關執行檔

```bash
cargo build --release --manifest-path coo/rust/Cargo.toml \
  -p pure-cli -p pure-guards -p pure-reply-lint -p pure-discord -p pure-alert-poller -p pure-hub -p pure-reflect -p pure-adr -p pure-fsm -p pure-tasks
mkdir -p ~/.local/bin
install -m 755 coo/rust/target/release/{pure,pure-guards,pure-pre-tool-guard,reply-lint,pure-discord,pure-alert-poller,pure-hub,pure-reflect,pure-adr,pure-fsm,pure-tasks,pure-task-dispatcher} ~/.local/bin/
```

### 步驟 3：接上 `PreToolUse` hook

- **Antigravity（`agy`）**：`coo/gemini/plugins/syuan-core/hooks.json` 已直接指向 `~/.local/bin/pure-pre-tool-guard`（涵蓋 `run_command|write_file|edit_file|read_file`，不帶 `--adr-context`）。
- **Claude Code（`~/.claude/settings.json`）**：合併 [`examples/hooks/claude-settings.PreToolUse.example.json`](../examples/hooks/claude-settings.PreToolUse.example.json)（`~/.local/bin/pure-pre-tool-guard --adr-context`）。
- **Codex CLI（`~/.codex/hooks.json`）**：合併 [`examples/hooks/codex-hooks.example.json`](../examples/hooks/codex-hooks.example.json)（`~/.local/bin/pure-pre-tool-guard`）。

### 步驟 4：跑一遍自測確認全過

```bash
~/.local/bin/pure-pre-tool-guard --selftest
~/.local/bin/pure-guards check-ci-pins --selftest
~/.local/bin/pure-guards check-worktree-isolation --selftest
python3 coo/scripts/check-test-ratchet.py --selftest
python3 coo/scripts/ops-eval.py
```

五條指令都應該回傳退出碼 `0`。

---

## 3. 日常怎麼跑回歸檢查與測試棘輪

- **`ops-eval.py`**：約 2–3 秒跑完內建正反例回歸檢查，加上 `~/.config/pure/eval-targets.json` 中已啟用的項目。加上 `--ci` 可略過本機限定檢查。
- **`check-test-ratchet.py --base <ref> --head HEAD`**：檢查一段 git commit 是否遵守測試先行：
  - 只在測試檔寫註解不算測試先行，必須真的新增斷言。
  - 刪減斷言或塞入永遠為真的假斷言（`assert!(true)`、`assert True`）會直接失敗，而且**不能**用 `Ratchet-Skip` 跳過。
  - 獨立測試檔即使在尚未改實作前做等量斷言改寫，也需要明確的 `Ratchet-Skip: <至少 12 字原因>`。
  - 啟用本機 `pre-push` 守關：`ln -sf ../../coo/scripts/pre-push .git/hooks/pre-push`。

---

## 4. 常見踩坑排錯 FAQ

**為什麼 `echo`、`grep`、`pure-discord` 被 `pre-tool-guard` 擋下來？**
被動讀取或發訊指令只有在**沒有**動態替換（`$(...)`、反引號、`<(...)`、`>(...)`、subshell）時才會略過 `blocked_bash_regexes`。只要文字裡包含可執行的命令替換，守關就會拆開遞迴檢查內層指令。單純想在訊息裡引用危險指令文字，請用單引號（`'...'`）包起來，shell 就不會執行它。

**為什麼設了 `PURE_DISCORD_STRICT_LINT=0` 或 `PURE_BANNED_TERMS_FILE=...` 對 `pure-discord send` 沒用？**
這是故意的。`pure-discord` 直接內嵌 `pure-reply-lint` 且固定只讀 `~/.config/pure/banned-terms.json`，不接受執行期環境變數關閉檢查或替換禁詞檔；有設這些變數時只會在 stderr 印警告並直接忽略。

**為什麼 `reply-lint` 回傳退出碼 `2`？**
當你顯式指定 `PURE_BANNED_TERMS_FILE` 但路徑不存在、是空檔、是目錄或 JSON 格式錯誤，或是預設 `~/.config/pure/banned-terms.json` 存在卻是空檔／損毀時，`reply-lint` 會 fail-closed 回傳 `2`。修正 JSON 或取消 `PURE_BANNED_TERMS_FILE` 即可。

**為什麼 `alert-waivers.json` 寫了規則但警報還是跳出來？**
檢查四點：（1）`reason` 不可為空；（2）`expires_at` 必填 `YYYY-MM-DD`，且距今（UTC）最多 **365 天**；（3）未填 `levels` 時預設只豁免 `"warn"`，`critical`/`bad`/`error` 不會被靜音；（4）頂層 JSON 壞掉會 fail-open 並印警告到 stderr。

**為什麼 `ops-eval.py` 因為 `eval-targets.json` 缺檔而失敗？**
每條 target 預設 `"required": true`。如果某個檔案只在特定機器存在，請加上 `"required": false`，缺檔時就會顯示 `SKIP` 而不是 `FAIL`。

**為什麼 `pure-hub --doctor --check` 警告某個執行檔 `(deleted)`？**
Doctor 會掃描 `/proc/*/exe` 底下所有指向 `~/.local/bin/` 的執行檔。出現 `(deleted)` 代表磁碟上的執行檔已更新，但舊行程還沒重啟；在安全時機重啟該行程即可載入新版。
