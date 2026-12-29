//! Native deterministic handlers for exact `task` / `!task` and `status` / `!status` commands.

use crate::config::Config;
use crate::daemon::{HealthTelemetry, reply_lag_percentiles};
use crate::discord::{KeepAliveTransport, SecretToken, send_message_chunks_opts};
use pure_common::fs::{expand_tilde, home_dir};
use pure_common::json::{self, JsonValue};
use pure_common::time::now_ts;
use pure_fsm::redact_secrets;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const DEFAULT_LEDGER_REL: &str = ".local/share/chief/tasks.jsonl";
const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;
const MAX_REPLY_CHARS: usize = 1800;
const MAX_BULLET_TITLE_CHARS: usize = 160;
const MAX_REPO_CHARS: usize = 48;
const MAX_ERR_CHARS: usize = 200;
const MAX_ECHO_IDS: usize = 32;

static QUICK_CMD_ECHO_IDS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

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

pub fn record_quick_cmd_echo(msg_id: &str) {
    let id = msg_id.trim();
    if id.is_empty() {
        return;
    }
    let mut guard = QUICK_CMD_ECHO_IDS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.iter().any(|existing| existing == id) {
        return;
    }
    while guard.len() >= MAX_ECHO_IDS {
        guard.pop_front();
    }
    guard.push_back(id.to_string());
}

pub fn take_quick_cmd_echo(msg_id: &str) -> bool {
    let id = msg_id.trim();
    if id.is_empty() {
        return false;
    }
    let mut guard = QUICK_CMD_ECHO_IDS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = guard.iter().position(|existing| existing == id) {
        guard.remove(pos);
        true
    } else {
        false
    }
}

pub fn load_tasks_ledger(path: &Path) -> LedgerRead {
    let raw = match read_ledger_bounded(path) {
        Ok(Some(s)) => s,
        Ok(None) => return LedgerRead::Missing,
        Err(msg) => return LedgerRead::Error(msg),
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
                    sanitize_text(&err.to_string())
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
            let safe = truncate_chars(&sanitize_text(&msg), MAX_ERR_CHARS);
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
            let safe = truncate_chars(&sanitize_text(&msg), 80);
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
        sanitize_text(&health.state),
        health.reconnects,
        health.missed_acks
    )
}

pub fn render_quick_cmd(cmd: QuickCmd, health: &HealthTelemetry, ledger_path: &Path) -> String {
    match cmd {
        QuickCmd::Task => render_tasks(ledger_path),
        QuickCmd::Status => render_status(health, ledger_path),
    }
}

pub fn send_reply_with<F>(reply_to: &str, send_fn: F) -> Result<(), String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    let id = reply_to.trim();
    if id.is_empty() {
        return Err("empty reply_to message id".to_string());
    }
    record_quick_cmd_echo(id);
    match send_fn(id) {
        Ok(()) => Ok(()),
        Err(err) => {
            take_quick_cmd_echo(id);
            Err(err)
        }
    }
}

pub fn spawn_reply(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    cmd: QuickCmd,
    health: &HealthTelemetry,
    reply_to: &str,
    is_test_gw: bool,
) -> bool {
    if is_test_gw {
        return false;
    }
    let msg_id = reply_to.trim().to_string();
    if msg_id.is_empty() {
        eprintln!("pure-discord quick_cmd skipped: empty reply_to message id");
        return false;
    }
    let Some(permit) = crate::daemon::try_acquire_side_worker() else {
        eprintln!(
            "pure-discord side-worker pool saturated ({}); skipping pure-quick-cmd",
            crate::daemon::MAX_SIDE_WORKERS
        );
        return false;
    };
    let (cfg_c, tok_c, tr_c, health_c) = (
        cfg.clone(),
        token.clone(),
        Arc::clone(transport),
        health.clone(),
    );
    match std::thread::Builder::new()
        .name("pure-quick-cmd".to_string())
        .spawn(move || {
            let _permit = permit;
            let reply = render_quick_cmd(cmd, &health_c, &resolve_tasks_ledger());
            if let Err(err) = send_reply_with(&msg_id, |rt| {
                send_message_chunks_opts(&cfg_c, &tok_c, &tr_c, &reply, Some(rt), now_ts(), false)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }) {
                eprintln!("pure-discord quick_cmd reply failed: {}", sanitize_text(&err));
            }
        }) {
        Ok(_) => true,
        Err(err) => {
            eprintln!(
                "pure-discord quick_cmd spawn failed: {}",
                sanitize_text(&err.to_string())
            );
            false
        }
    }
}

fn read_ledger_bounded(path: &Path) -> Result<Option<String>, String> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return if fs::symlink_metadata(path).is_ok() {
                Err("無法讀取帳本：符號連結無效".to_string())
            } else {
                Ok(None)
            };
        }
        Err(err) => return Err(sanitize_text(&err.to_string())),
    };
    let mut buf = Vec::new();
    file.take((MAX_LEDGER_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| sanitize_text(&e.to_string()))?;
    if buf.len() > MAX_LEDGER_BYTES {
        return Err(format!(
            "帳本檔案超過上限（{} MiB）",
            MAX_LEDGER_BYTES / (1024 * 1024)
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| sanitize_text(&e.to_string()))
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

fn sanitize_text(raw: &str) -> String {
    let no_ctrl: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    redact_secrets(&no_ctrl)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_bullet(item: &TaskItem) -> String {
    let clean_title = truncate_chars(&sanitize_text(&item.title), MAX_BULLET_TITLE_CHARS);
    let clean_repo = truncate_chars(&sanitize_text(&item.repo), MAX_REPO_CHARS);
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
