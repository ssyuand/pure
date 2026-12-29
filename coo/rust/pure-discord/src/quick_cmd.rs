//! Native deterministic handlers for exact `task` / `!task` and `status` / `!status` commands.

use crate::config::Config;
use crate::daemon::{HealthTelemetry, reply_lag_percentiles};
use crate::discord::{KeepAliveTransport, SecretToken, send_message_chunks_opts};
use pure_common::fs::{expand_tilde, home_dir};
use pure_common::json::{self, JsonValue};
use pure_common::time::now_ts;
use pure_fsm::redact_secrets;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DEFAULT_LEDGER_REL: &str = ".local/share/chief/tasks.jsonl";
const MAX_REPLY_CHARS: usize = 1800;
const MAX_BULLET_TITLE_CHARS: usize = 160;
const MAX_ERR_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickCmd {
    Task,
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub repo: String,
    pub created_ts: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerRead {
    Missing,
    Ok(Vec<TaskItem>),
    Error(String),
}

pub fn parse_quick_cmd(text: &str) -> Option<QuickCmd> {
    let trimmed = text.trim();
    if trimmed.eq_ignore_ascii_case("task") || trimmed.eq_ignore_ascii_case("!task") {
        Some(QuickCmd::Task)
    } else if trimmed.eq_ignore_ascii_case("status") || trimmed.eq_ignore_ascii_case("!status") {
        Some(QuickCmd::Status)
    } else {
        None
    }
}

pub fn resolve_tasks_ledger() -> PathBuf {
    if let Ok(val) = std::env::var("PURE_TASKS_LEDGER")
        && !val.trim().is_empty()
    {
        return expand_tilde(&val);
    }
    home_dir().join(DEFAULT_LEDGER_REL)
}

pub fn load_tasks_ledger(path: &Path) -> LedgerRead {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return if fs::symlink_metadata(path).is_ok() {
                LedgerRead::Error("無法讀取帳本：符號連結無效".to_string())
            } else {
                LedgerRead::Missing
            };
        }
        Err(err) => return LedgerRead::Error(redact_secrets(&err.to_string())),
    };

    let mut tasks: Vec<TaskItem> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();

    for (line_idx, line) in raw.lines().enumerate() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let val = match json::parse(s) {
            Ok(v) => v,
            Err(err) => {
                return LedgerRead::Error(format!(
                    "第 {} 行 JSON 格式錯誤：{}",
                    line_idx + 1,
                    redact_secrets(&err.to_string())
                ));
            }
        };
        let Some(obj) = val.as_object() else {
            return LedgerRead::Error(format!("第 {} 行不是 JSON 物件", line_idx + 1));
        };
        let tid = str_field(obj, "id").trim();
        if tid.is_empty() {
            continue;
        }
        match str_field(obj, "op") {
            "add" => {
                let st = str_field(obj, "status");
                let item = TaskItem {
                    id: tid.to_string(),
                    title: str_field(obj, "title").to_string(),
                    status: if st.is_empty() { "open" } else { st }.to_string(),
                    repo: str_field(obj, "repo").to_string(),
                    created_ts: str_field(obj, "ts").to_string(),
                };
                if let Some(&pos) = index.get(tid) {
                    tasks[pos] = item;
                } else {
                    index.insert(tid.to_string(), tasks.len());
                    tasks.push(item);
                }
            }
            "set" => {
                let st = str_field(obj, "status");
                if let Some(&pos) = index.get(tid)
                    && !st.is_empty()
                {
                    tasks[pos].status = st.to_string();
                }
            }
            _ => {}
        }
    }

    tasks.sort_by(|a, b| {
        status_rank(&a.status)
            .cmp(&status_rank(&b.status))
            .then_with(|| a.created_ts.cmp(&b.created_ts))
            .then_with(|| a.id.cmp(&b.id))
    });
    LedgerRead::Ok(tasks)
}

pub fn render_tasks(ledger_path: &Path) -> String {
    let tasks = match load_tasks_ledger(ledger_path) {
        LedgerRead::Missing => return "帳本尚未建立（無任務）。".to_string(),
        LedgerRead::Error(msg) => {
            let safe = truncate_chars(&redact_secrets(&msg).replace(['\n', '\r'], " "), MAX_ERR_CHARS);
            return format!("讀取 tasks.jsonl 失敗：{safe}");
        }
        LedgerRead::Ok(items) => items,
    };

    let open: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "open").collect();
    let backlog: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "backlog").collect();
    let blocked: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "blocked_owner").collect();
    let groups = [("正在做", open), ("排隊中", backlog), ("等你決定", blocked)];

    let total_items: usize = groups.iter().map(|(_, v)| v.len()).sum();
    let footer_reserve = format!("\n…其餘 {total_items} 件").chars().count();
    let mut out = if groups[0].1.is_empty() {
        "目前無執行中任務。".to_string()
    } else {
        String::new()
    };
    let mut shown = 0usize;
    let mut truncated = false;

    for (label, items) in &groups {
        if items.is_empty() {
            continue;
        }
        let header = if out.is_empty() {
            format!("{label}（{} 件）", items.len())
        } else {
            format!("\n\n{label}（{} 件）", items.len())
        };
        let mut emitted_header = false;
        for item in items {
            let bullet = format_bullet(item);
            let extra = if emitted_header {
                format!("\n{bullet}")
            } else {
                format!("{header}\n{bullet}")
            };
            let reserve = if shown + 1 < total_items {
                footer_reserve
            } else {
                0
            };
            if out.chars().count() + extra.chars().count() + reserve > MAX_REPLY_CHARS {
                truncated = true;
                break;
            }
            out.push_str(&extra);
            emitted_header = true;
            shown += 1;
        }
        if truncated {
            break;
        }
    }

    if truncated {
        let omitted = total_items.saturating_sub(shown);
        out.push_str(&format!("\n…其餘 {omitted} 件"));
    }
    out
}

pub fn render_status(health: &HealthTelemetry, ledger_path: &Path) -> String {
    let health_note = match (health.listener_alive, health.deaf) {
        (true, false) => "監聽正常",
        (false, false) => "監聽異常",
        (true, true) => "失聰",
        (false, true) => "監聽異常、失聰",
    };
    let hb = health
        .heartbeat_ms
        .map_or_else(|| "無".to_string(), |ms| format!("{ms}ms"));
    let (lag_n, p50, p95) = reply_lag_percentiles(&health.reply_lag_samples);
    let lag_line = match (lag_n, p50, p95) {
        (n, Some(v50), Some(v95)) if n > 0 => {
            format!("回覆延遲：p50 {v50:.1}s / p95 {v95:.1}s（{n} 筆）")
        }
        _ => "回覆延遲：尚無樣本".to_string(),
    };
    let task_line = match load_tasks_ledger(ledger_path) {
        LedgerRead::Missing => "任務：帳本尚未建立".to_string(),
        LedgerRead::Error(msg) => {
            let safe = truncate_chars(&redact_secrets(&msg).replace(['\n', '\r'], " "), 80);
            format!("任務：讀取失敗（{safe}）")
        }
        LedgerRead::Ok(items) => {
            let open = items.iter().filter(|t| t.status == "open").count();
            let backlog = items.iter().filter(|t| t.status == "backlog").count();
            let blocked = items.iter().filter(|t| t.status == "blocked_owner").count();
            format!("任務：進行中 {open}｜排隊 {backlog}｜等你決定 {blocked}")
        }
    };
    format!(
        "狀態：{}｜{health_note}\n心跳：{hb}｜重連：{}｜漏 ACK：{}\n{lag_line}\n{task_line}",
        health.state, health.reconnects, health.missed_acks
    )
}

pub fn render_quick_cmd(cmd: QuickCmd, health: &HealthTelemetry, ledger_path: &Path) -> String {
    match cmd {
        QuickCmd::Task => render_tasks(ledger_path),
        QuickCmd::Status => render_status(health, ledger_path),
    }
}

pub fn spawn_reply(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    cmd: QuickCmd,
    health: &HealthTelemetry,
    reply_to: &str,
) {
    let reply = render_quick_cmd(cmd, health, &resolve_tasks_ledger());
    let (cfg_c, tok_c, tr_c, msg_id) = (
        cfg.clone(),
        token.clone(),
        Arc::clone(transport),
        reply_to.to_string(),
    );
    let _ = std::thread::Builder::new()
        .name("pure-quick-cmd".to_string())
        .spawn(move || {
            let rt = (!msg_id.is_empty()).then_some(msg_id.as_str());
            if let Err(err) =
                send_message_chunks_opts(&cfg_c, &tok_c, &tr_c, &reply, rt, now_ts(), false)
            {
                eprintln!("pure-discord quick_cmd reply failed: {err}");
            }
        });
}

fn str_field<'a>(obj: &'a std::collections::BTreeMap<String, JsonValue>, key: &str) -> &'a str {
    obj.get(key).and_then(JsonValue::as_str).unwrap_or("")
}

fn status_rank(status: &str) -> u8 {
    match status {
        "open" => 0,
        "backlog" => 1,
        "blocked_owner" => 2,
        "done" => 3,
        "dropped" => 4,
        _ => 9,
    }
}

fn format_bullet(item: &TaskItem) -> String {
    let clean_title = truncate_chars(
        &redact_secrets(item.title.trim()).replace(['\n', '\r'], " "),
        MAX_BULLET_TITLE_CHARS,
    );
    let clean_repo = redact_secrets(item.repo.trim()).replace(['\n', '\r'], " ");
    if clean_repo.is_empty() {
        format!("• {clean_title}")
    } else {
        format!("• {clean_title}（{clean_repo}）")
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut it = s.chars();
    let head: String = it.by_ref().take(max_chars).collect();
    if it.next().is_some() {
        let trimmed: String = head.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{trimmed}…")
    } else {
        head
    }
}
