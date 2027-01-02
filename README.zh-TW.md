# pure

[English](README.md) | **繁體中文**

[![CI](https://img.shields.io/github/actions/workflow/status/ssyuand/pure/ci.yml?branch=main&style=flat-square&label=CI&labelColor=1e1e2e&color=94e2d5)](https://github.com/ssyuand/pure/actions/workflows/ci.yml) ![Runtime deps: zero (stdlib)](https://img.shields.io/badge/Runtime%20Deps-zero%20%C2%B7%20stdlib-89dceb?style=flat-square&labelColor=1e1e2e) ![Cross-CLI SSOT: 4/4 harnesses](https://img.shields.io/badge/Cross--CLI%20SSOT-4%2F4%20harnesses-89b4fa?style=flat-square&labelColor=1e1e2e) ![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-cba6f7?style=flat-square&labelColor=1e1e2e) ![Platform: Linux · macOS · tmux](https://img.shields.io/badge/Platform-Linux%20%C2%B7%20macOS%20%C2%B7%20tmux-b4befe?style=flat-square&labelColor=1e1e2e) [![License: MIT](https://img.shields.io/badge/License-MIT-b4befe?style=flat-square&labelColor=1e1e2e)](LICENSE)

**不靠 AI 記憶或 Markdown 規範 — 把營運不變量寫進確定性的 Rust／Python 守關、PreToolUse hook、定時器與 fail-closed 測試。**

`pure` 是一套極簡（Suckless）多 Agent 工程基礎設施：一份跨 CLI 規則單一真理來源（`AGENTS.md`）、零外部相依 Rust（`pure-fsm` + `pure-discord` + `pure-cli`）與純 Python 標準庫控制平面，以及 tmux 原生執行環境，讓 Antigravity、Claude Code 與 Codex 可觀測、可操控、且受程式邊界約束。所有可機械判定的規則交給程式碼守關；人類保留真正需要判斷力的決策（花錢、真實身分對外發布、架構取捨）。

不依賴 Agent 框架、不架設訊息佇列、不啟動資料庫伺服器：零外部 crate Rust、Python 標準庫、Bash 與 Unix 原生元件（`tmux`、JSONL、`fcntl.flock`、systemd timers）。

> 供網頁版 LLM／Gemini Gem 單檔讀取：[`llms.txt`](llms.txt) · [`llms-full.txt`](llms-full.txt)（由 `coo/scripts/build-llms-txt.py` 自動產生）。

---

## 守關核心（真正跑在程式裡的規則）

Markdown 寫的是你*希望* Agent 記住的事；`pure` 把每一條可機械判定的規則移進確定性守關，搭配正例、反例與變異測試驗證，並在 [`ENFORCEMENT.md`](coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md) 誠實區分哪些已由程式硬擋、哪些屬於人類判斷：

| 元件 | 守住的不變量 | 關卡／驗證 |
|---|---|---|
| [**`pure hygiene`**](coo/rust/pure-cli/src/hygiene.rs) | 攔截 17 類金鑰、webhook、API key（含 Resend）、私有／CGNAT IP、除錯標籤、PUA 字元與 symlink | Blocking `pre-push` + CI（`HYGIENE_OK files=N patterns=17`） |
| [**`pure-reply-lint`**](coo/rust/pure-reply-lint/) | 偵測簡體漏字、反引號 URL、Markdown 表格、奉承與絕對語氣，並輸出 ` \| fix=` 修正提示 | `reply-lint --selftest` + `ops-eval.py` |
| [**`pure-discord` strict-lint**](coo/rust/pure-discord/) | 送出前強制執行內嵌 `pure-reply-lint`（fail-closed，忽略環境變數覆寫） | Rust 單元測試（擋違規、Unicode/全形繞過與損毀禁用詞設定） |
| [**`pure-pre-tool-guard`**](coo/rust/pure-guards/) | 零相依 Rust `PreToolUse` hook（`agy` + Claude Code + Codex，~1.6ms）：寫入／編輯／`apply_patch` 擋金鑰、`pure-discord send`（含管線、herestring、stdin 檔）跑內嵌 `pure-reply-lint`，以線性時間 Thompson NFA regex 強制 `protected-paths.json`（含 `read_file`/`Read`、`cd`/`cwd` 追蹤、wrapper 剝除、`nft -f/-i`、`find` 異動與引號拆分），僅在被動唯讀／傳訊指令跳過 `blocked_bash_regexes`，並提供 Claude Code 專用選配 `--adr-context` | `pure-pre-tool-guard --selftest` + `ops-eval.py`（`agy-pre-tool-guard`、`pre-tool-guard-hardening`） |
| [**`ops-eval.py`**](coo/scripts/ops-eval.py) | 40 項內建回歸檢查（**~2–3 s**），另可載入 git 外選配的 `~/.config/pure/eval-targets.json`（預設 `required: true`；`json_equals`、`file_regex`、`file_not_regex`、`command_regex`、`symptom_map_valid`、`systemd_enabled`、`file_mode_max`） | Blocking `pre-push` + CI（`--ci`） |
| [**`pure-fsm`**](coo/rust/pure-fsm/) | 零相依原生 Rust FSM 規格驗證與模型檢查器（[`coo/specs/chat-fsm.v2.json`](coo/specs/chat-fsm.v2.json) 與 [`coo/specs/task-fsm.v1.json`](coo/specs/task-fsm.v1.json) <-> 編譯模組 `spec_gen.rs` / `task_spec_gen.rs`） | `ops-eval.py`、`pre-push` 與 Linux／macOS CI 的 fail-closed `verify-specs` / `verify` / `conformance` / `task-conformance` |
| [**`pure-tasks`**](coo/rust/pure-tasks/) | 零相依 Rust 任務承諾帳本（`pure-tasks` / `pure tasks`）與排程喚醒器（`pure-task-dispatcher`），支援 OpenSpec 欄位、依賴樹、WIP=1 鎖與 dirfd-pinned `O_NOFOLLOW` 儲存 | `pure-tasks --selftest`、`pure-task-dispatcher --selftest`、`ops-eval.py`（`pure-tasks-evidence-gate`）與 Linux／macOS CI |
| [**`check-test-ratchet.py`**](coo/scripts/check-test-ratchet.py) | 測試先行提交棘輪：要求測試先於實作（或 Rust 內嵌 `#[cfg(test)]`），禁止刪弱鎖定斷言 | Blocking `pre-push`（無 `--warn`） |
| [**`check-wave-guard.py`**](coo/scripts/check-wave-guard.py) | 風險加權分波與 ADR 守關：單一高內聚表面放行、跨部署表面高風險混包與結構變更缺 ADR 時 fail-closed，並自動輸出依賴順序拆波建議與 `pure-tasks plan-waves` 指令 | Blocking `pre-push` + `ops-eval.py`（`wave-delivery-guard`）+ CI |
| [**`pure-adr`**](coo/rust/pure-adr/) | 零相依 Rust Schema-First ADR 子系統（[`coo/specs/adr-schema.v1.json`](coo/specs/adr-schema.v1.json)）：雙向串接症狀地圖與 `alert-map.json`、確定性 Markdown／反向索引、`lookup` 與 `<5ms` hook 用 `context --path/--alert-key` | Blocking `pre-push` + `ops-eval.py`（`adr-schema-system`）+ CI |
| [**`SYMPTOM-MAP.md`**](coo/gemini/plugins/syuan-core/docs/SYMPTOM-MAP.md) | 通用「症狀 → 根因 → 一行檢查 → 修復 → 守關」範本（主機專屬對照表留於私有倉庫） | `ops-eval.py`（`symptom-map-template-clean`） |
| [**`ENFORCEMENT.md`**](coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md) | 誠實狀態表，清楚標示 `HARD-CHECKED`、`HELPER-READY` 與 `POLICY-ONLY` 邊界 | 每次修改守關同步稽核 |

主機專屬綁定（受保護路徑／unit／nft table、`systemd_enabled` 飄移檢查目標、私有症狀地圖）一律放在 git 外的 `~/.config/pure/`（`0600`），確保公開倉庫維持通用、零機密外洩。三分鐘上手教學見 [**docs/GUARD-SETUP.zh-TW.md**](docs/GUARD-SETUP.zh-TW.md)（範本位於 [`examples/`](examples/pure/)），重大決策與取捨見 [**docs/DECISIONS.md**](docs/DECISIONS.md)。

---

## 實測驗證數據

每次 push 與 Pull Request 都會透過 [GitHub Actions](.github/workflows/ci.yml) 自動執行語法檢查、完整 `pure test --ci` 自測套件，以及公開倉庫衛生掃描（零私有 IP、零憑證格式字串）。

| 指標 | 數值 | 重現方式 |
|---|---|---|
| 統一控制平面測試套件（正反向案例，封閉式 CI） | **9 / 9 gates PASS** | `python3 coo/bin/pure test --ci` |
| Discord 橋接層自測套件（離線、正反向案例，含 #39 `reconciler_control_loop_drift_healing` 與 #40 `macos_launchd_label_mapping_and_log_tail_fallback`） | **40 / 40 PASS** | `python3 coo/debian/chief-discord.py --selftest` |
| Rust FSM v2 核心（`pure-fsm`，edition 2024，零外部相依） | **20 / 20 單元測試 + 1 / 1 `compile_fail` 文件測試 PASS · 797 KB release 執行檔** | `cargo test --manifest-path coo/rust/pure-fsm/Cargo.toml` |
| Rust Discord 守護行程（`pure-discord`，edition 2024，零外部 crate） | **73 / 73 PASS（67 lib + 6 bin）· 0 clippy warnings · 內嵌 `pure-reply-lint`** | `cargo test --manifest-path coo/rust/Cargo.toml -p pure-discord` |
| 跨 CLI 規則 SSOT（Antigravity · Claude Code ×2 · Codex） | **4 / 4 已連結，0 飄移** | `coo/debian/sync-agent-rules.sh --check` |
| 即時進度監看器 | **1.5 s 輪詢 / 最短 2.0 s PATCH 間隔**，零 LLM 呼叫 | `PROGRESS_WATCH_POLL_S`、`PROGRESS_WATCH_MIN_PATCH_S` |
| 事件匯流排喚醒輪詢 | **預設 0.05 s**（`wait-event --interval 0.05 --coalesce 0.35 --coalesce-max 1.0`） | `pure-watch` |
| Gateway 存活偵測 | 連續漏接 **2 次 heartbeat ACK** 即判定為殭屍連線 | `HeartbeatTracker` |
| 併發安全 | 透過 **`fcntl.flock`** 實作跨行程登錄表鎖定 | `chief-discord.py` registry lock |
| 第三方執行期相依套件 | **0**（僅使用標準庫，手刻 RFC 6455 WebSocket） | `grep -hE '^(import\|from) ' coo/debian/*.py` |

---

## Pure v2 控制平面（`pure` CLI）

Pure v2 將健康監控、線上上下文備份、離峰自動壓縮、模型版本追蹤與完整驗證整合在單一零相依 CLI（`coo/bin/pure`）背後。完整拓撲圖、狀態與安全契約及故障復原矩陣請參閱 [**docs/ARCHITECTURE.md**](docs/ARCHITECTURE.md)。

| 指令 | 說明 |
|---|---|
| `pure status [--json] [--quota]` | 單畫面總覽 Chief PID/OOM、Discord Gateway、備份時效與完整性、模型基準與主機健康狀態。 |
| `pure doctor [--fix]` | 一致性檢查關卡：`tmux-hub --doctor`、`sync-agent-rules.sh --check`、`chief-discord health` 與 `patrol-check`。 |
| `pure test [--fast] [--ci]` | 依序執行 `py_compile`、`bash -n`、`agy-safe`、`agy-model-watch`、`chief-context-backup`、`chief-auto-compact`、`chief-discord.py`、`pure --selftest` 與 `pure hygiene`。 |
| `pure chief <attach\|status\|logs\|backup\|restore\|compact\|restart>` | 管理隔離的 PID 1 `chief-core.service`（`tmux -L chief`）、線上 SQLite 快照、安全離峰 `/compact` 與需 `--yes` 保護的重啟。 |
| `pure models <status\|check\|list>` | 追蹤 Antigravity 模型清單與官方發布差異，零雜訊回報。 |
| `pure logs [--tail N] [--rotate] [--clear-stale]` | 檢視並限制 `~/.local/state/tmux-ai/errors.log` 大小與輪替。 |
| `pure adr <init\|new\|render\|check\|lookup\|context>` | 透傳至零相依 Rust [`pure-adr`](coo/rust/pure-adr/) Schema-First ADR 子系統。 |
| `pure tasks <add\|list\|tree\|show\|set\|check\|plan-waves\|...>` | 透傳至零相依 Rust [`pure-tasks`](coo/rust/pure-tasks/) 任務承諾帳本與 OpenSpec 檢視器。 |

---

## 系統架構

```mermaid
flowchart TD
    owner(["Owner on Discord (mobile / desktop)"])

    subgraph bridge["chief-discord.py — pure-stdlib Discord bridge"]
        direction LR
        gw["Gateway WebSocket (RFC 6455, heartbeat, zombie detection)"]
        watch["Sticky progress cards (1.5 s poll / 2.0 s PATCH, 429-aware)"]
        ui["Buttons, selects, modals, zero-LLM commands"]
        gw ~~~ watch ~~~ ui
    end

    subgraph bus["pure-engine — zero-daemon Rust event bus"]
        direction LR
        inbox["JSONL inbox + (inode, offset) cursors"]
        state["Agent state detection + toasts"]
        patrol["Fleet patrol (systemd timers)"]
        inbox ~~~ state ~~~ patrol
    end

    subgraph runtime["Tiered hybrid multi-agent runtime"]
        direction LR
        chief["Chief agent (auto-resume via chief-guard)"]
        subs["Native subagents (fast, parallel)"]
        workers["Persistent tmux workers (agy / claude / codex)"]
        chief ~~~ subs ~~~ workers
    end

    subgraph rules["Rules SSOT — sync-agent-rules.sh --check"]
        direction LR
        master["AGENTS.md (this repo)"]
        harness["Antigravity · Claude Code · Codex"]
        master -->|"symlink"| harness
    end

    owner <==>|"text, voice, reactions, live cards"| bridge
    bridge <==>|"inbox enqueue / chief events"| bus
    bus <==>|"dispatch / report / verify"| runtime
    rules ==>|"one rulebook for every harness"| runtime
```

| 元件 | 職責 |
|---|---|
| [`chief-discord.py`](coo/debian/chief-discord.py) | 以 `ssl`/`socket`/`urllib` 實作的 Discord Gateway + REST v10 客戶端。支援雙向文字、圖片、文件與語音訊息（Gemini / Edge TTS）、原生按鈕、下拉選單與動態 Modal、原地更新的置底即時進度卡、零 LLM 診斷，以及日誌／錯誤／除錯 Embed 的 Token 與 API Key 自動遮蔽。 |
| [`pure-engine`](coo/rust/pure-engine/) | 零背景常駐 Rust Agent 引擎：逐 pane 偵測 `waiting / working / done / idle` 狀態，提供 Chief、worker 與 Discord 之間基於游標的 JSONL 事件匯流排，內建 `dispatch` / `verify` / `report` / `fleet` / `usage` 子指令（巡檢與喚醒拆分為 `pure-patrol` 與 `pure-watch`）。 |
| [`pure-tmux-mcp`](coo/rust/pure-tmux-mcp/) | 零相依 Rust MCP stdio 伺服器，對外提供 tmux 控制能力（capture、send、dispatch、verify、fleet），並具備受保護 pane 防呆機制。 |
| [`tmux-hub`](coo/debian/tmux-hub) | 即時 `fzf --listen` 專案／視窗導覽器，以及 `--doctor --check` 健康稽核（同步飄移、規則 SSOT、外掛、備份）。 |
| [`chief-guard`](coo/debian/chief-guard) | 單實例守護行程，在異常退出後自動接續 Chief 對話。 |
| [`sync-agent-rules.sh`](coo/debian/sync-agent-rules.sh) | 將單一權威 `AGENTS.md` symlink 至各家 CLI harness，並以 `--check` 證明零飄移。 |
| [`AGENTS.md`](coo/gemini/plugins/syuan-core/rules/AGENTS.md) | 所有 Agent 共用的全域工程規範：分層派工、正反向驗證、git-first 部署與雙層語言分離。 |

---

## 工程設計深潛與權衡

### 為什麼選擇純標準庫 Python + Unix 原生元件，而非 Agent 框架
各家 Agent harness 本身已具備規劃、工具呼叫與模型路由能力，真正欠缺的是**外圍耐久管線**：人類可直達的控制通道、當機安全的事件日誌，以及跨廠商共用的單一規則書。既然是管線問題，就用管線解法處理 — `tmux` pane 作為行程隔離、append-only JSONL 作為匯流排、`fcntl.flock` 作為鎖管理器、systemd user timer 作為排程器。結果是零相依飄移、單檔部署，任何故障都能直接用 `tail`、`jq` 與 `tmux capture-pane` 排查。

### HTTP 429 節流與退避重試
Discord 限流採逐路由（per-route）且易有突發限制（尤其 reaction 最嚴格）。REST 層會解析 `Retry-After`、`X-RateLimit-Reset-After` 與 JSON 本體的 `retry_after` 欄位，拋出攜帶等待秒數的型別化例外，由呼叫端退避而非硬打。多重 reaction 傳送會主動 pacing，進度監看器本身也以 ≥ 2.0 s 的 PATCH 間隔確保不超過編輯配額。

### TOCTOU 安全的置底進度卡滑動（No-Clobber 不變式）
進度卡會原地編輯並在必要時重發，以維持在頻道最底部（"sticky glide"）。監看執行緒與 Agent 的 `done`/`failed` 狀態轉換可能發生競態。所有對卡片登錄表的讀改寫皆在獨佔 `flock` 下執行，且監看器在**每次 POST/PATCH 前都會重新讀取磁碟狀態** — 若卡片在中途已進入終態，直接中止 PATCH，絕不把已完成的卡片「復活」成舊的 `working` 狀態。套件中設有專門的負向自測，強制重現此競態並斷言發出零次 PATCH。

### 零 LLM 遙測
健康狀態、分頁狀態、配額用量與即時進度全部在本地回答 — `!usage`、`!health`、`!tabs`、`!ping` 從不呼叫模型。進度監看器直接尾隨 tmux pane 與 Agent transcript JSONL（UTF-8 安全的 seek），擷取最新步驟並以 1.5 s / 2.0 s 節奏更新至卡片。可觀測性零 Token 成本，即使模型配額耗盡仍可正常運作。

### 當機安全的事件匯流排
讀取端會持久化 `(inode, offset)` 游標，重啟後可精準從中斷處接續，透過 inode 變化偵測 log rotation，確保訊息不遺漏、不重複處理。

### 一份規則書，多套 Harness 共用
`AGENTS.md` 是唯一正本。Antigravity、Claude Code（`~/.claude/CLAUDE.md`、`~/CLAUDE.md`）與 Codex（`~/.codex/AGENTS.md`）皆透過 symlink 指向它；只要有任何飄移或存在重複的 `~/.gemini/GEMINI.md`，`--check` 就會失敗。機器本機的 `*.local.md` 疊加層（已由 git 忽略）用來承載個人或業務專屬脈絡，不會進入公開倉庫；懸空的疊加層連結也會被視為飄移回報。

### 可攜式工程 Playbook（零相依性關卡）
六份與工具無關、零相依性的 Markdown Playbook，靈感來自 [`mattpocock/skills`](https://github.com/mattpocock/skills)，位於 `coo/gemini/plugins/syuan-core/skills/`，可接入任何能讀取純文字的 Agent Harness：

| Playbook | 關卡 |
|---|---|
| [`grill.md`](coo/gemini/plugins/syuan-core/skills/grill.md) | 前緣優先的設計詰問 — 先核對工作區事實，逐分支附建議走過決策樹，追問不變式與失敗模式，並輸出決策台帳。 |
| [`diagnose.md`](coo/gemini/plugins/syuan-core/skills/diagnose.md) | 硬性關卡的除錯流程 — 動手修改前必須先有失敗的重現指令，探針加上 `[DEBUG-<tag>]` 標記，以正向＋負向測試與突變健全性檢查證明修復，並確認除錯標記 grep 歸零。 |
| [`review.md`](coo/gemini/plugins/syuan-core/skills/review.md) | 雙軸不混分的程式碼審查 — 將 **Standards**（衛生、範圍、安全性、測試）與 **Spec**（需求、不變式、移除項目、真實資料）分開評分並標示嚴重度；絕不平均混為一談。 |
| [`handoff.md`](coo/gemini/plugins/syuan-core/skills/handoff.md) | 防過期的任務交接 — 使用 ISO-8601 時間點快照時間戳記、以指標取代大段貼上內容、明確標示 `[UNKNOWN]`，並在動手前執行即時狀態重新對齊檢查清單。 |
| [`alert-triage.md`](coo/gemini/plugins/syuan-core/skills/alert-triage.md) | 靜音警報分流關卡 — 升級前先驗證即時狀態，真實故障直接靜默修復，短暫閃斷不打擾負責人。 |
| [`deploy-gate.md`](coo/gemini/plugins/syuan-core/skills/deploy-gate.md) | 部署前驗證關卡 — 切換前檢查 HEAD／工作樹乾淨度、線上流量、正反變異證明與回滾指令。 |

---

## Discord 橋接層 FSM v2、快照與模型檢查器

`pure-fsm`（以及內聯凍結常數的舊版 `chief-discord.py`）以嚴格的有限狀態機（`CHAT_STATE_VERSION = 2`）建立對話與任務生命週期模型，背後搭配原子持久化、冪等重放、窮舉式模型檢查器與自我修復 Reconciler。狀態集合、上限常數、任務優先序、24 條轉移邊、16 組事件別名與一致性測試向量均定義於單一規格 [`coo/specs/chat-fsm.v2.json`](coo/specs/chat-fsm.v2.json)，並由 Rust `pure-fsm verify-specs --repo .` 直接比對編譯模組（`pure-fsm/src/spec_gen.rs`）。這組機制確保**中斷的任務、突發重啟與重複重試，最終都會收斂回完全一致的狀態**，不會卡死、不會寫壞檔案，也不會遺失進行中的任務追蹤。

| 機制 | 作用 | 為什麼重要 |
|---|---|---|
| **有限狀態機（FSM v2）** | 以 6 個合法狀態（`IDLE`、`RECEIVED`、`WORKING`、`NEED_INPUT`、`WARN`、`DONE`）與 24 條明確轉移邊取代容易出錯的布林組合。 | 非法轉移會立即拋出 `ValueError`，從根本消除不可能的執行期狀態。 |
| **原子快照**（`state-snapshot.json`，`0600`） | 以 write + rename 原子寫入當機安全的存檔點，並同步追蹤 `active_tasks`（上限 32）。 | 突發 kill 或斷電絕不會留下寫到一半的毀損檔案；重啟後直接載入最後有效快照並乾淨接續。 |
| **冪等性**（`f(f(x)) = f(x)`） | 每個事件皆可攜帶唯一 `event_id`，記錄於 `seen_event_ids`（上限 128）。 | 同一事件無論重放幾次，對重複項目皆為嚴格 no-op — 狀態與 `seq` 完全一致。 |
| **Append-Only 事件日誌與重放**（`state-events.jsonl`，`0600`） | 具容量上限的輪替事件日誌，搭配純函式 `replay_state_events()`。 | 可從頭確定性重建狀態，方便稽核、除錯與災難復原。 |
| **窮舉模型檢查器**（`verify_chat_state_model()`） | 針對真實轉移表執行的輕量 TLA+ 風格 BFS 檢查器。 | *證明* 所有 6 個狀態都可從 `IDLE` 到達、全數可回到 `IDLE`（無死鎖）、所有 24 條邊皆具確定性與冪等性，且全部 39 種雙任務併發交錯絕不會在尚有任務執行時提前落入 `IDLE`。 |
| **自我修復 Reconciler**（`reconcile_chief_state()`） | 受 Kubernetes 啟發的 `Observe -> Diff -> Act` 控制迴圈，每 30 秒執行一次。 | 偵測 `presence.json` 的飄移或損毀，並原子修復至與 `state-snapshot.json`（SSOT）一致，由自測 #39（`reconciler_control_loop_drift_healing`）驗證。 |

其他維運防護：
- **防卡死與併發衛生**：`settle_state_on_send` 避免覆蓋仍在執行中的併發任務；30 分鐘過期 `WORKING` watchdog 會將 `working_timeout` 轉為 `WARN`；`on_transition` 監聽器嚴格在狀態鎖外執行，避免慢速副作用阻塞狀態轉換。
- **Discord Presence 與 Topic 同步**：驅動 Bot Presence（`OP 2 Identify` + `OP 3` `Watching`）與具冷卻節流的 `#chief` 頻道主題同步（`seq#`、CST `HH:MM`、`PREV->STATE`、機密自動遮蔽）。

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> RECEIVED
    IDLE --> WARN
    IDLE --> WORKING
    RECEIVED --> IDLE
    RECEIVED --> NEED_INPUT
    RECEIVED --> WARN
    RECEIVED --> WORKING
    WORKING --> DONE
    WORKING --> IDLE
    WORKING --> NEED_INPUT
    WORKING --> WARN
    WORKING --> WORKING
    NEED_INPUT --> DONE
    NEED_INPUT --> IDLE
    NEED_INPUT --> NEED_INPUT
    NEED_INPUT --> WARN
    NEED_INPUT --> WORKING
    WARN --> DONE
    WARN --> IDLE
    WARN --> NEED_INPUT
    WARN --> WARN
    WARN --> WORKING
    DONE --> IDLE
    DONE --> RECEIVED
```

```bash
python3 ~/.config/debian/chief-discord.py state [--json|--mermaid]
python3 ~/.config/debian/chief-discord.py status <working|warn|done> [--reason TEXT]
```

### Rust FSM v2 核心（`coo/rust/pure-fsm/`）

獨立的 Rust 實作（`edition = "2024"`、零外部相依套件；`Cargo.lock` 僅含 `pure-fsm 0.1.0`），將 FSM v2 不變式從執行期檢查提升為編譯期保證。

- **零成本 Typestate 模式**：`Machine<S>` 以 `PhantomData<S>` 與零大小標記型別（`Idle`、`Received`、`Working`、`NeedInput`、`Warn`、`Done`）編碼狀態，`size_of::<Machine<Idle>>() == size_of::<ChatSnapshot>()`（零額外記憶體開銷）；像 `Machine::<Idle>::new().finish(...)` 這類非法跳轉會在編譯期直接被 `E0599` 擋下。
- **RAII `TaskGuard`**：提早返回或 panic 展開時，`Drop` 會自動呼叫 `finish_task(..., ChatState::Warn, "task_dropped")`，確保零洩漏的 `active_tasks`。
- **對齊與實測**：`20 / 20` 單元測試 + `1 / 1` `compile_fail,E0599` 文件測試全過；release 執行檔僅 **797 KB**（`815,848 bytes`，0 error、0 warning）；`pure-fsm mermaid` 輸出與 `chief-discord.py state --mermaid` 位元組級完全一致。

```bash
cd coo/rust/pure-fsm
cargo test                      # 20/20 unit + 1/1 compile_fail,E0599 doctest
cargo build --release           # 797 KB (815,848 bytes) zero-dep binary
./target/release/pure-fsm verify   # ok=true states=6 edges=24 interleavings=39
./target/release/pure-fsm demo     # replay_match=true events=5
./target/release/pure-fsm mermaid  # byte-for-byte match with chief-discord.py
```

### Rust Discord 守護行程（`coo/rust/pure-discord/`）

零外部 crate 的 Rust 守護行程（`edition = "2024"`、僅依賴本地路徑 `pure-common`、`pure-fsm` 與內嵌 `pure-reply-lint`），以零第三方相依實作 Discord Gateway、REST 傳輸、原子狀態持久化與自我修復控制迴圈。目前已作為正式線上 `chief-discord.service` 運行；舊版 Python `chief-discord.py` 留於 `coo/debian/` 作為參考與離線自測。

- `src/crypto.rs`：RFC 6455 握手所需的 SHA-1、Base64 與 `/dev/urandom` 亂數。
- `src/lock.rs`：RAII `flock` 跨行程鎖定。
- `src/json.rs`：零相依 RFC 8259 JSON 解析器。
- `src/config.rs`：設定載入與自動遮蔽機密的 `Debug`/`Display` 實作。
- `src/store.rs`：原子 `0600` snapshot/events/presence/topic 持久化、`reconcile_presence` 與 `check_stale_working_state`。
- `src/discord.rs`：`CurlTransport` stdin 驗證傳輸、`send`/`react`/`topic` REST 操作。
- `src/ws.rs`：RFC 6455 編解碼器與 Gateway OP 1/2/3/6 封包建構器。
- `src/gateway.rs`：`openssl s_client` TLS 傳輸、`HeartbeatTracker` 與 `GatewaySession`。
- `src/daemon.rs`：`SIGTERM`/`SIGINT` 訊號處理、ACL 過濾 → `inbox.jsonl`、30 秒自我修復迴圈與 `health.json` 輸出。

```bash
cd coo/rust/pure-discord
cargo clippy --all-targets -- -D warnings       # 0 warnings
cargo test --manifest-path coo/rust/Cargo.toml -p pure-discord  # 73/73 PASS (67 lib + 6 bin)
cargo build --release --manifest-path coo/rust/Cargo.toml -p pure-discord
./coo/rust/target/release/pure-discord daemon --dry-run
```

---

## 可觀測性（Observability / `o11y`）

每次狀態轉換、Gateway 心跳與維運操作皆可在本地直接觀測，無須外掛監控平台（零 Prometheus／Grafana／Loki）且零 LLM Token 成本：

| 支柱 | 機制 | 提供什麼 |
|---|---|---|
| **日誌（Logs）** | Append-only 且自動遮蔽機密的 `state-events.jsonl`（`0600`，達 **2000** 行或 **512 KiB** 時自動輪替保留最新 **1000** 行）、`journalctl --user -u chief-discord.service`、純函式 `replay_state_events()` | 具容量上限與機密遮蔽的 FSM 轉移稽核紀錄；可從頭確定性重放重建狀態，用於事故回溯與災難復原。 |
| **指標與健康（Metrics & Health）** | 原子寫入且自動遮蔽機密的 `health.json`（`0600`）、`HeartbeatTracker`（追蹤漏接 `OP 11` ACK 次數，連續 **2** 次即判定殭屍連線）、`state-snapshot.json`（`seq#`、`active_tasks`、`seen_event_ids`）、`pure-discord state [--json\|--mermaid]` / `verify` / `reconcile`、`tmux-hub --doctor --check` | 零 LLM 的存活度、Gateway 健康、飄移偵測與環境對齊稽核；所有持久化檔案皆強制 `0600` 權限並在寫入前遮蔽 Token／金鑰。 |
| **追蹤關聯與即時狀態（Traces / Correlation & Live Status）** | 跨轉移的 `event_id` + `message_id` + 單調遞增 `seq#` 關聯、`#chief` 頻道主題（`seq#`、CST `HH:MM`、`PREV->STATE`，具冷卻節流）、Bot Presence（`OP 2 Identify` + `OP 3` `Watching`），以及三階段訊息反應（`💭` → `⚙️`/`⚠️` → `👌`） | 從進線 Discord 訊息、FSM 狀態轉換到對外狀態呈現的端到端關聯追蹤，在桌面或手機上皆可即時掌握。 |

```bash
# 檢視即時狀態、FSM 不變式與飄移修復
./target/release/pure-discord state --json      # 快照 + seq# + active_tasks
./target/release/pure-discord state --mermaid   # 狀態機圖表
./target/release/pure-discord verify            # 窮舉 FSM 模型檢查
./target/release/pure-discord reconcile         # Observe -> Diff -> Act 修復 presence

# 日誌與主機級健康稽核
journalctl --user -u chief-discord.service -n 50 --no-pager
~/.config/debian/tmux-hub --doctor --check      # SUMMARY ... fail=0
```

---

## 倉庫目錄結構

```text
pure/
├── launch.sh                      # 一鍵建置腳本（工具鏈、系統調校、dotfiles、Agent 套件）
├── docs/ARCHITECTURE.md           # Pure v2 拓撲、控制平面、安全與故障復原規格
├── pkg.txt                        # CLI / 開發工具鏈套件清單
└── coo/
    ├── rust/                      # 零相依 Rust 工作區（pure-discord、pure-engine、pure-tmux-mcp、pure-hub、pure-reply-lint、pure-alert-poller 等）
    ├── debian/                    # Agent harness + tmux 工作台（部署至 ~/.config/debian）
    │   ├── chief-discord.py       # 舊版 Python Discord 參考實作（含 --selftest）
    │   ├── tmux-hub               # 導覽器 + --doctor 健康稽核
    │   ├── chief-core             # 隔離的 -L chief PID 1 守護行程 + 自動武裝 hook
    │   ├── chief-guard            # Chief 自動接續守護行程
    │   ├── chief-auto-compact     # 安全離峰閒置壓縮（含 --selftest）
    │   ├── agy-model-watch        # 每日模型／發布基準雷達（含 --selftest）
    │   ├── agy-safe               # 配額與備用金鑰封裝器（含 --selftest）
    │   ├── sync-agent-rules.sh    # 規則 SSOT 同步／--check
    │   └── *.service, *.timer     # systemd user/system units（bridge、patrol、backup、compact）
    ├── macos/                     # launchd plist 範本（chief-discord、patrol、proactive）
    ├── gemini/plugins/syuan-core/ # 以 Antigravity 外掛形式封裝的全域 Agent 規則（AGENTS.md）
    ├── bin/
    │   ├── pure                   # 統一 Pure v2 控制平面 CLI
    │   ├── chief                  # 工作區入口啟動器（assistant:1）
    │   ├── chief-context-backup   # 線上 SQLite + brain + assistant 備份／還原
    │   └── chief-watch            # 阻塞式 wait-for-event 輔助腳本
    ├── windows/                   # Windows 11 終端機建置腳本（Alacritty + AltSnap）
    └── custom/, alacritty.toml …  # 編輯器、終端機與字型設定
```

## 快速開始

```bash
git clone https://github.com/ssyuand/pure.git ~/pure && cd ~/pure

./launch.sh --dotfiles   # 僅安裝 Agent 套件 + tmux 工作台 + 規則 SSOT（免 sudo）
./launch.sh              # 完整 Ubuntu 24.04/26.04 建置：工具鏈 + SSD/IO/CPU 調校 + dotfiles
./launch.sh --desktop    # 額外安裝：alacritty、fcitx5、字型、NvChad

# 驗證
~/.config/debian/sync-agent-rules.sh --check       # RULES_CHECK_OK linked=4/4
python3 ~/.config/debian/chief-discord.py --selftest
~/.config/debian/tmux-hub --doctor --check         # SUMMARY ... fail=0
```

機密（Discord bot token、TTS 金鑰）透過 `chief-discord.py install-token --stdin` / `install-gemini-key --stdin` 寫入倉庫外的 `0600` 檔案。`fleet --remote` 使用的機器專屬主機清單放在 `~/.config/pure/fleet-hosts.tsv`（永不進 git）。執行 `./launch.sh --pack-memory` 可建立本機 Agent 記憶與主機設定的 `0600` 備份，方便換機遷移。

**自訂回覆語氣與結構**：複製 [`coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example`](coo/gemini/plugins/syuan-core/rules/VOICE.local.md.example) 到 `~/.gemini/config/plugins/syuan-core/rules/VOICE.local.md`（git 已忽略），即可調整語言、回覆結構、領域脈絡與禁忌清單。

工作台快捷鍵：`Alt+s` 即時專案／視窗總覽 · `Alt+a` 浮動 Chief 視窗 · `Alt+1..9` 切換至指定視窗。

### macOS

macOS 目前僅支援 `./launch.sh --dotfiles`；完整建置、`--desktop` 與 `--recorder` 依賴 apt/systemd，執行時會顯示提示並退出。`--pack-memory` 可正常使用。

```bash
brew install tmux fzf fd bat ripgrep flock python ffmpeg   # Homebrew Python 為 3.12+（系統內建 3.9 版本過舊）；ffmpeg 供語音與 --selftest 使用
git clone https://github.com/ssyuand/pure.git ~/pure && cd ~/pure
./launch.sh --dotfiles

# 將 ~/.local/bin 加入 PATH（macOS 預設為 zsh；--dotfiles 不會自動修改 ~/.zshrc）
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc

# 驗證
~/.config/debian/sync-agent-rules.sh --check       # RULES_CHECK_OK linked=4/4
python3 ~/.config/debian/chief-discord.py --selftest
~/.config/debian/tmux-hub --doctor --check         # SUMMARY ... fail=0
pure test --fast
```

- `--dotfiles` 會優先選用 `PATH`、`/opt/homebrew/bin/python3` 或 `/usr/local/bin/python3` 中的 Python 3.12+，將 `coo/macos/*.plist` 產生至 `~/Library/LaunchAgents/com.pure.{chief-discord,tmux-fleet-patrol,chief-proactive}.plist`（只寫入、不自動載入）。
- 選用 Discord 橋接：載入 `com.pure.chief-discord` 前先執行 `python3 ~/.config/debian/chief-discord.py install-token --stdin`（寫入倉庫外的 `0600` 檔案）。
- 載入：`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pure.chief-discord.plist`（其餘兩個同理）；卸載：`launchctl bootout gui/$(id -u)/com.pure.chief-discord`；檢視：`launchctl print gui/$(id -u)/com.pure.chief-discord`。
- 日誌路徑：`~/.local/state/tmux-ai/launchd/<job>.log`。
- 選用自動同步：`coo/macos/com.pure.auto-sync.plist`（不會自動安裝）每 15 分鐘執行 `coo/bin/pure-sync`，在工作樹乾淨時將 `~/pure` fast-forward 同步至 `origin/main`。
- `sync-agent-rules.sh` 在 Linux 與 macOS 皆會先將既有的普通檔案（例如自己的 `~/.claude/CLAUDE.md`）備份為 `<file>.bak.<timestamp>` 再建立 symlink。
- 若使用 bash 並載入 `~/.config/debian/bashrc`，可加 `export DISABLE_AUTO_TMUX=1` 避免開新終端機自動 attach 至 `assistant`。

### Windows 11 終端機建置

冪等、免 UAC：無邊框 Catppuccin Alacritty 直連 SSH、Cascadia Mono 字型，並將 AltSnap 改綁至 `Win` 鍵，避免與 tmux 的 `Alt` 快捷鍵衝突。

```powershell
# 遠端單行安裝（請先設定 SSH 目標，否則會互動詢問）
$env:PURE_SSH_HOST = "<host-or-ssh-alias>"; irm https://raw.githubusercontent.com/ssyuand/pure/main/coo/windows/setup.ps1 | iex

# 從本地 clone 執行
powershell -NoProfile -ExecutionPolicy Bypass -File .\coo\windows\setup.ps1 -SshHost <host> -SshUser <user> [-FullDecorations]
```

SSH 目標會在開始任何安裝前通過驗證（拒絕 option-injection 與會破壞 TOML 的字元）並完成解析。

## 授權條款

[MIT](LICENSE) © 2026 syuan
