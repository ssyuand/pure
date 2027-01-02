//! Native deterministic handlers for read-only Discord quick commands (`task`, `task tree`, `task show`, `status`, `quota`, `alerts`).

use crate::config::Config;
use crate::daemon::{HealthTelemetry, reply_lag_percentiles};
use crate::discord::{KeepAliveTransport, SecretToken, send_message_chunks_opts};
use pure_common::fs::{
    O_NOFOLLOW, O_NONBLOCK, create_unique_temp_0600, ensure_private_dir_owned, expand_tilde,
    home_dir, sync_parent_dir,
};
use pure_common::json::{self, JsonValue};
use pure_common::time::{now_ts, parse_iso_epoch};
use pure_fsm::redact_secrets;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

const DEFAULT_LEDGER_REL: &str = ".local/share/chief/tasks.jsonl";
const DEFAULT_QUOTA_CACHE_REL: &str = ".local/state/tmux-ai/agy-usage-cache.txt";
const DEFAULT_PATROL_STATE_REL: &str = ".local/state/tmux-ai/patrol-state.json";
const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;
const MAX_QUOTA_BYTES: usize = 16 * 1024;
const MAX_AGY_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_PATROL_BYTES: usize = 64 * 1024;
pub const QUOTA_STALE_SECS: f64 = 3600.0;
pub const QUOTA_REFRESH_TTL_SECS: f64 = 300.0;
pub const QUOTA_REFRESH_TIMEOUT_SECS: u64 = 8;
const MAX_REPLY_CHARS: usize = 1800;
const MAX_BULLET_TITLE_CHARS: usize = 160;
const MAX_TREE_TITLE_CHARS: usize = 72;
const MAX_SHOW_TITLE_CHARS: usize = 180;
const MAX_REPO_CHARS: usize = 48;
const MAX_GOAL_CHARS: usize = 140;
const MAX_SCOPE_CHARS: usize = 110;
const MAX_DEPS_LINE_CHARS: usize = 110;
const MAX_DEP_TITLE_CHARS: usize = 48;
const MAX_NOTE_LINE_CHARS: usize = 110;
const MAX_ACCEPT_ITEM_CHARS: usize = 90;
const MAX_WIP_ACCEPT_SHOWN: usize = 5;
const MAX_SHOW_FIELD_CHARS: usize = 220;
const MAX_SHOW_ACCEPT_ITEM_CHARS: usize = 160;
const MAX_QUERY_LEN: usize = 128;
const MAX_TREE_DEPTH: usize = 32;
const MAX_REST_RESERVE_CHARS: usize = 500;
const MAX_ERR_CHARS: usize = 200;
const MAX_ECHO_IDS: usize = 32;
const TASKS_FOOTER_HINT: &str = "\n詳情輸入 task 1｜依賴圖輸入 task tree";

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(unix)]
const F_GETFL: c_int = 3;
#[cfg(unix)]
const F_SETFL: c_int = 4;
#[cfg(unix)]
const SIGKILL: c_int = 9;

#[cfg(unix)]
unsafe extern "C" {
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

static QUICK_CMD_ECHO_IDS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickCmd {
    Task,
    TaskTree,
    TaskShow(String),
    Status,
    Quota,
    Alerts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceItem {
    pub text: String,
    pub done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub repo: String,
    pub priority: String,
    pub created_ts: String,
    pub goal: String,
    pub scope: String,
    pub why: String,
    pub note: String,
    pub adr: String,
    pub updated_ts: String,
    pub depends_on: Vec<String>,
    pub acceptance: Vec<AcceptanceItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerRead {
    Missing,
    Ok(Vec<TaskItem>),
    Error(String),
}

fn is_shorthand_task_query(q: &str) -> bool {
    if q.is_empty() || q.len() > MAX_QUERY_LEN || !q.is_ascii() {
        return false;
    }
    if q.bytes().all(|b| b.is_ascii_digit()) {
        return !q.starts_with('0') && q.parse::<u16>().is_ok_and(|n| (1..=999).contains(&n));
    }
    q.contains('-')
        && q.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && q.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && q.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
}

fn is_explicit_show_query(q: &str) -> bool {
    if q.is_empty() || q.len() > MAX_QUERY_LEN || !q.is_ascii() {
        return false;
    }
    if q.bytes().all(|b| b.is_ascii_digit()) {
        return !q.starts_with('0') && q.parse::<u16>().is_ok_and(|n| (1..=999).contains(&n));
    }
    q.as_bytes()[0].is_ascii_alphanumeric()
        && q.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !q.contains("..")
        && !q.ends_with('.')
}

pub fn parse_quick_cmd(text: &str) -> Option<QuickCmd> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("task")
        || trimmed.eq_ignore_ascii_case("!task")
        || matches!(trimmed, "任務" | "待辦" | "進度" | "清單")
    {
        return Some(QuickCmd::Task);
    }
    if matches!(trimmed, "任務樹" | "依賴樹") {
        return Some(QuickCmd::TaskTree);
    }
    if trimmed.eq_ignore_ascii_case("status")
        || trimmed.eq_ignore_ascii_case("!status")
        || trimmed.eq_ignore_ascii_case("ping")
        || trimmed.eq_ignore_ascii_case("!ping")
        || matches!(trimmed, "狀態" | "健康" | "在嗎")
    {
        return Some(QuickCmd::Status);
    }
    if trimmed.eq_ignore_ascii_case("quota")
        || trimmed.eq_ignore_ascii_case("!quota")
        || trimmed.eq_ignore_ascii_case("usage")
        || trimmed.eq_ignore_ascii_case("!usage")
        || matches!(trimmed, "額度" | "用量")
    {
        return Some(QuickCmd::Quota);
    }
    if trimmed.eq_ignore_ascii_case("fleet")
        || trimmed.eq_ignore_ascii_case("!fleet")
        || trimmed.eq_ignore_ascii_case("alerts")
        || trimmed.eq_ignore_ascii_case("!alerts")
        || trimmed == "異常"
    {
        return Some(QuickCmd::Alerts);
    }

    let parts: Vec<&str> = trimmed.split(' ').filter(|s| !s.is_empty()).collect();
    if parts.iter().any(|p| p.chars().any(char::is_whitespace)) {
        return None;
    }
    match parts.as_slice() {
        [head, arg] if head.eq_ignore_ascii_case("task") || head.eq_ignore_ascii_case("!task") => {
            if arg.eq_ignore_ascii_case("tree") {
                Some(QuickCmd::TaskTree)
            } else if is_shorthand_task_query(arg) {
                Some(QuickCmd::TaskShow((*arg).to_string()))
            } else {
                None
            }
        }
        ["任務", arg] if is_shorthand_task_query(arg) => {
            Some(QuickCmd::TaskShow((*arg).to_string()))
        }
        [head, sub, query]
            if (head.eq_ignore_ascii_case("task") || head.eq_ignore_ascii_case("!task"))
                && sub.eq_ignore_ascii_case("show")
                && is_explicit_show_query(query) =>
        {
            Some(QuickCmd::TaskShow((*query).to_string()))
        }
        _ => None,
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

pub fn resolve_quota_cache_path() -> PathBuf {
    if let Ok(val) = std::env::var("PURE_AGY_USAGE_CACHE")
        && !val.trim().is_empty()
    {
        return expand_tilde(&val);
    }
    home_dir().join(DEFAULT_QUOTA_CACHE_REL)
}

/// Resolves the `agy` binary path: `AGY_BIN` override, then `PATH`,
/// then `~/.local/bin/agy`, then `/usr/local/bin/agy`.
pub fn resolve_agy_bin() -> Option<PathBuf> {
    if let Ok(val) = std::env::var("AGY_BIN")
        && !val.trim().is_empty()
    {
        return Some(expand_tilde(&val));
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join("agy");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    [
        home_dir().join(".local/bin/agy"),
        PathBuf::from("/usr/local/bin/agy"),
    ]
    .into_iter()
    .find(|cand| is_executable_file(cand))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn resolve_patrol_state_path() -> PathBuf {
    if let Ok(val) = std::env::var("CHIEF_PATROL_STATE")
        && !val.trim().is_empty()
    {
        return expand_tilde(&val);
    }
    home_dir().join(DEFAULT_PATROL_STATE_REL)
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
                let prio = str_field(obj, "priority");
                let created_ts = str_field(obj, "ts").to_string();
                let updated_ts = opt_nonempty_str_field(obj, "updated_ts")
                    .unwrap_or_else(|| created_ts.clone());
                let item = TaskItem {
                    id: tid.to_string(),
                    title: str_field(obj, "title").to_string(),
                    status: if st.is_empty() { "open" } else { st }.to_string(),
                    repo: opt_text_field(obj, "repo").unwrap_or_default(),
                    priority: if prio.is_empty() { "p2" } else { prio }.to_string(),
                    created_ts,
                    goal: opt_text_field(obj, "goal").unwrap_or_default(),
                    scope: opt_text_field(obj, "scope").unwrap_or_default(),
                    why: opt_text_field(obj, "why").unwrap_or_default(),
                    note: opt_text_field(obj, "note").unwrap_or_default(),
                    adr: parse_adr_field(obj).unwrap_or_default(),
                    updated_ts,
                    depends_on: parse_depends_on_field(obj).unwrap_or_default(),
                    acceptance: parse_acceptance_field(obj).unwrap_or_default(),
                };
                if let Some(&pos) = index.get(tid) {
                    tasks[pos] = item;
                } else {
                    index.insert(tid.to_string(), tasks.len());
                    tasks.push(item);
                }
            }
            "set" => {
                if let Some(&pos) = index.get(tid) {
                    let task = &mut tasks[pos];
                    if let Some(title) = opt_nonempty_str_field(obj, "title") {
                        task.title = title;
                    }
                    let st = str_field(obj, "status");
                    if !st.is_empty() {
                        task.status = st.to_string();
                    }
                    let prio = str_field(obj, "priority");
                    if !prio.is_empty() {
                        task.priority = prio.to_string();
                    }
                    if let Some(repo) = opt_text_field(obj, "repo") {
                        task.repo = repo;
                    }
                    if let Some(goal) = opt_text_field(obj, "goal") {
                        task.goal = goal;
                    }
                    if let Some(scope) = opt_text_field(obj, "scope") {
                        task.scope = scope;
                    }
                    if let Some(why) = opt_text_field(obj, "why") {
                        task.why = why;
                    }
                    if let Some(note) = opt_text_field(obj, "note") {
                        task.note = note;
                    }
                    if let Some(adr) = parse_adr_field(obj) {
                        task.adr = adr;
                    }
                    if let Some(deps) = parse_depends_on_field(obj) {
                        task.depends_on = deps;
                    }
                    if let Some(acc) = parse_acceptance_field(obj) {
                        task.acceptance = acc;
                    }
                    let ts = str_field(obj, "ts").trim();
                    if !ts.is_empty() {
                        task.updated_ts = ts.to_string();
                    }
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

fn is_active_status(status: &str) -> bool {
    matches!(status, "open" | "review" | "backlog" | "blocked_owner")
}

fn has_openspec_fields(item: &TaskItem) -> bool {
    !sanitize_text(&item.goal).is_empty()
        || !sanitize_text(&item.scope).is_empty()
        || !sanitize_text(&item.why).is_empty()
        || !sanitize_text(&item.note).is_empty()
        || !sanitize_text(&item.adr).is_empty()
        || !item.depends_on.is_empty()
        || !item.acceptance.is_empty()
}

fn unmet_deps<'a>(item: &'a TaskItem, by_id: &HashMap<&str, &'a TaskItem>) -> Vec<&'a str> {
    item.depends_on
        .iter()
        .map(String::as_str)
        .filter(|dep_id| by_id.get(dep_id).is_none_or(|dt| dt.status != "done"))
        .collect()
}

fn format_task_bullet(item: &TaskItem, by_id: &HashMap<&str, &TaskItem>) -> String {
    let mut out = format_bullet(item);
    if !item.acceptance.is_empty() {
        let done = item.acceptance.iter().filter(|a| a.done).count();
        let total = item.acceptance.len();
        out.push_str(&format!("〔{done}/{total}〕"));
    }
    if !unmet_deps(item, by_id).is_empty() {
        out.push_str("〔卡前置〕");
    }
    out
}

fn build_wip_detail_lines(item: &TaskItem, by_id: &HashMap<&str, &TaskItem>) -> Vec<String> {
    let mut lines = Vec::new();
    let goal = sanitize_text(&item.goal);
    if !goal.is_empty() {
        lines.push(format!("  目標：{}", truncate_chars(&goal, MAX_GOAL_CHARS)));
    }
    let scope = sanitize_text(&item.scope);
    if !scope.is_empty() {
        lines.push(format!(
            "  範圍：{}",
            truncate_chars(&scope, MAX_SCOPE_CHARS)
        ));
    }
    if !item.depends_on.is_empty() {
        let unmet = unmet_deps(item, by_id);
        if unmet.is_empty() {
            lines.push("  前置：前置就緒".to_string());
        } else {
            // Why: render_tasks() must NEVER emit raw task IDs; use sanitized dep titles only.
            let mut dep_titles = Vec::new();
            for dep_id in unmet.iter().take(3) {
                let title = by_id
                    .get(dep_id)
                    .map(|dt| sanitize_text(&dt.title))
                    .filter(|s| !s.is_empty())
                    .map(|s| truncate_chars(&s, MAX_DEP_TITLE_CHARS))
                    .unwrap_or_else(|| "未知前置".to_string());
                dep_titles.push(title);
            }
            let mut joined = dep_titles.join("、");
            if unmet.len() > 3 {
                joined.push_str(&format!(" 等 {} 項", unmet.len()));
            }
            lines.push(format!(
                "  前置：等：{}",
                truncate_chars(&joined, MAX_DEPS_LINE_CHARS)
            ));
        }
    }
    let adr = sanitize_text(&item.adr);
    if !adr.is_empty() {
        lines.push(format!("  決策：{}", truncate_chars(&adr, MAX_REPO_CHARS)));
    }
    if !item.acceptance.is_empty() {
        for acc in item.acceptance.iter().take(MAX_WIP_ACCEPT_SHOWN) {
            let mark = if acc.done { '✓' } else { '○' };
            let txt = truncate_chars(&sanitize_text(&acc.text), MAX_ACCEPT_ITEM_CHARS);
            lines.push(format!("  {mark} {txt}"));
        }
        if item.acceptance.len() > MAX_WIP_ACCEPT_SHOWN {
            lines.push(format!(
                "  …其餘 {} 項驗收",
                item.acceptance.len() - MAX_WIP_ACCEPT_SHOWN
            ));
        }
    }
    lines
}

fn build_blocked_note_line(item: &TaskItem) -> Option<String> {
    let why = sanitize_text(&item.why);
    let text = if !why.is_empty() {
        why
    } else {
        sanitize_text(&item.note)
    };
    if text.is_empty() {
        None
    } else {
        Some(format!(
            "  說明：{}",
            truncate_chars(&text, MAX_NOTE_LINE_CHARS)
        ))
    }
}

struct TaskCardPlan {
    group_label: &'static str,
    group_len: usize,
    is_first_in_group: bool,
    has_openspec: bool,
    bullet: String,
    compact_sublines: Vec<String>,
    full_sublines: Vec<String>,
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

    let by_id: HashMap<&str, &TaskItem> = tasks.iter().map(|t| (t.id.as_str(), t)).collect();
    let open: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "open").collect();
    let review: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "review").collect();
    let backlog: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "backlog").collect();
    let blocked: Vec<&TaskItem> = tasks.iter().filter(|t| t.status == "blocked_owner").collect();
    let no_active_wip = open.is_empty() && review.is_empty();
    let groups: [(&'static str, Vec<&TaskItem>); 4] = [
        ("正在做", open),
        ("待審查", review),
        ("排隊中", backlog),
        ("等你決定", blocked),
    ];

    let mut plans: Vec<TaskCardPlan> = Vec::new();
    for (label, items) in &groups {
        let group_len = items.len();
        for (idx, item) in items.iter().enumerate() {
            let bullet = format_task_bullet(item, &by_id);
            let is_wip = matches!(item.status.as_str(), "open" | "review");
            let full_sublines = if is_wip {
                build_wip_detail_lines(item, &by_id)
            } else if item.status == "blocked_owner" {
                build_blocked_note_line(item).into_iter().collect()
            } else {
                Vec::new()
            };
            let compact_sublines = if is_wip {
                let goal = sanitize_text(&item.goal);
                if goal.is_empty() {
                    Vec::new()
                } else {
                    vec![format!("  目標：{}", truncate_chars(&goal, MAX_GOAL_CHARS))]
                }
            } else {
                Vec::new()
            };
            plans.push(TaskCardPlan {
                group_label: label,
                group_len,
                is_first_in_group: idx == 0,
                has_openspec: has_openspec_fields(item),
                bullet,
                compact_sublines,
                full_sublines,
            });
        }
    }

    let total_items = plans.len();
    let footer_reserve = format!("\n…其餘 {total_items} 件").chars().count();
    let mut out = if no_active_wip {
        "目前無執行中任務。".to_string()
    } else {
        String::new()
    };

    // Precompute bullet-only character cost for each item and remaining-item suffix costs
    // so verbose WIP cards degrade cleanly before crowding out subsequent tasks.
    let mut bullet_step_chars = vec![0usize; total_items];
    for (i, plan) in plans.iter().enumerate() {
        let prefix_len = if plan.is_first_in_group {
            let leading_nl = if i == 0 && !no_active_wip { 0 } else { 2 };
            leading_nl
                + format!("{}（{} 件）\n", plan.group_label, plan.group_len)
                    .chars()
                    .count()
        } else {
            1
        };
        bullet_step_chars[i] = prefix_len + plan.bullet.chars().count();
    }
    let mut suffix_bullet_chars = vec![0usize; total_items];
    for i in (0..total_items.saturating_sub(1)).rev() {
        suffix_bullet_chars[i] = suffix_bullet_chars[i + 1] + bullet_step_chars[i + 1];
    }

    let mut shown = 0usize;
    let mut truncated = false;
    let mut any_displayed_openspec = false;

    for (i, plan) in plans.iter().enumerate() {
        let prefix = if plan.is_first_in_group {
            if out.is_empty() {
                format!("{}（{} 件）\n", plan.group_label, plan.group_len)
            } else {
                format!("\n\n{}（{} 件）\n", plan.group_label, plan.group_len)
            }
        } else {
            "\n".to_string()
        };

        let bullet_block = format!("{prefix}{}", plan.bullet);
        let remaining_after = total_items - 1 - i;
        let footer_if_more = if remaining_after > 0 {
            footer_reserve
        } else {
            0
        };
        let rest_reserve = if remaining_after == 0 {
            0
        } else {
            suffix_bullet_chars[i]
                .min(MAX_REST_RESERVE_CHARS)
                .max(footer_reserve)
        };
        let cur_chars = out.chars().count();

        let chosen = if !plan.full_sublines.is_empty() {
            let full_block = format!("{bullet_block}\n{}", plan.full_sublines.join("\n"));
            if cur_chars + full_block.chars().count() + rest_reserve <= MAX_REPLY_CHARS {
                Some(full_block)
            } else if !plan.compact_sublines.is_empty() {
                let compact_block =
                    format!("{bullet_block}\n{}", plan.compact_sublines.join("\n"));
                if cur_chars + compact_block.chars().count() + rest_reserve <= MAX_REPLY_CHARS {
                    Some(compact_block)
                } else if cur_chars + bullet_block.chars().count() + footer_if_more
                    <= MAX_REPLY_CHARS
                {
                    Some(bullet_block)
                } else {
                    None
                }
            } else if cur_chars + bullet_block.chars().count() + footer_if_more <= MAX_REPLY_CHARS {
                Some(bullet_block)
            } else {
                None
            }
        } else if cur_chars + bullet_block.chars().count() + footer_if_more <= MAX_REPLY_CHARS {
            Some(bullet_block)
        } else {
            None
        };

        match chosen {
            Some(block) => {
                out.push_str(&block);
                shown += 1;
                if plan.has_openspec {
                    any_displayed_openspec = true;
                }
            }
            None => {
                truncated = true;
                break;
            }
        }
    }

    if truncated {
        let omitted = total_items.saturating_sub(shown);
        out.push_str(&format!("\n…其餘 {omitted} 件"));
    } else if any_displayed_openspec
        && out.chars().count() + TASKS_FOOTER_HINT.chars().count() <= MAX_REPLY_CHARS
    {
        out.push_str(TASKS_FOOTER_HINT);
    }
    out
}

fn tree_status_tag(status: &str) -> &'static str {
    match status {
        "open" => "進行中",
        "review" => "審查中",
        "backlog" => "排隊",
        "blocked_owner" => "等你決定",
        _ => "其他",
    }
}

fn show_status_tag(status: &str) -> String {
    match status {
        "open" => "進行中".to_string(),
        "review" => "審查中".to_string(),
        "backlog" => "排隊中".to_string(),
        "blocked_owner" => "等你決定".to_string(),
        "done" => "已完成".to_string(),
        "dropped" => "已放棄".to_string(),
        other => truncate_chars(&sanitize_text(other), 32),
    }
}

fn format_tree_node(active_idx: usize, item: &TaskItem, marker: &str) -> String {
    let tag = tree_status_tag(&item.status);
    let prio = match item.priority.as_str() {
        "p0" | "p1" | "p3" => format!("[{}] ", item.priority),
        _ => String::new(),
    };
    let clean_title = truncate_chars(&sanitize_text(&item.title), MAX_TREE_TITLE_CHARS);
    let clean_repo = truncate_chars(&sanitize_text(&item.repo), MAX_REPO_CHARS);
    let mut out = format!("[{active_idx}] {tag} {prio}{clean_title}");
    if !clean_repo.is_empty() {
        out.push_str(&format!("（{clean_repo}）"));
    }
    if !item.acceptance.is_empty() {
        let done = item.acceptance.iter().filter(|a| a.done).count();
        out.push_str(&format!("〔{done}/{}〕", item.acceptance.len()));
    }
    if !marker.is_empty() {
        out.push_str(marker);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn collect_tree_lines<'a>(
    node_id: &'a str,
    prefix: &str,
    connector: &str,
    is_root: bool,
    depth: usize,
    children_map: &HashMap<&'a str, Vec<&'a str>>,
    active_by_id: &HashMap<&'a str, (usize, &'a TaskItem)>,
    expanded: &mut HashSet<&'a str>,
    ancestors: &mut HashSet<&'a str>,
    lines: &mut Vec<String>,
) {
    let Some(&(idx, item)) = active_by_id.get(node_id) else {
        return;
    };
    if ancestors.contains(node_id) {
        lines.push(format!(
            "{prefix}{connector}{}",
            format_tree_node(idx, item, "（循環依賴）")
        ));
        return;
    }
    if expanded.contains(node_id) {
        lines.push(format!(
            "{prefix}{connector}{}",
            format_tree_node(idx, item, "（同上）")
        ));
        return;
    }
    if depth >= MAX_TREE_DEPTH {
        lines.push(format!(
            "{prefix}{connector}{}",
            format_tree_node(idx, item, "（層級過深）")
        ));
        expanded.insert(node_id);
        return;
    }

    lines.push(format!(
        "{prefix}{connector}{}",
        format_tree_node(idx, item, "")
    ));
    expanded.insert(node_id);
    ancestors.insert(node_id);

    if let Some(children) = children_map.get(node_id) {
        let child_prefix = if is_root {
            String::new()
        } else if connector == "├─ " {
            format!("{prefix}│  ")
        } else {
            format!("{prefix}   ")
        };
        let total_kids = children.len();
        for (ci, child_id) in children.iter().enumerate() {
            let child_conn = if ci + 1 == total_kids {
                "└─ "
            } else {
                "├─ "
            };
            collect_tree_lines(
                child_id,
                &child_prefix,
                child_conn,
                false,
                depth + 1,
                children_map,
                active_by_id,
                expanded,
                ancestors,
                lines,
            );
        }
    }

    ancestors.remove(node_id);
}

pub fn render_task_tree(ledger_path: &Path) -> String {
    let tasks = match load_tasks_ledger(ledger_path) {
        LedgerRead::Missing => return "帳本尚未建立（無任務）。".to_string(),
        LedgerRead::Error(msg) => {
            let safe = truncate_chars(&sanitize_text(&msg), MAX_ERR_CHARS);
            return format!("讀取 tasks.jsonl 失敗：{safe}");
        }
        LedgerRead::Ok(items) => items,
    };

    let active: Vec<&TaskItem> = tasks
        .iter()
        .filter(|t| is_active_status(&t.status))
        .collect();
    if active.is_empty() {
        return "目前沒有進行中或排隊中的任務。".to_string();
    }

    let active_by_id: HashMap<&str, (usize, &TaskItem)> = active
        .iter()
        .enumerate()
        .map(|(i, &t)| (t.id.as_str(), (i + 1, t)))
        .collect();

    let mut children_map: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut roots: Vec<&str> = Vec::new();
    for &item in &active {
        let active_deps: Vec<&str> = item
            .depends_on
            .iter()
            .map(String::as_str)
            .filter(|d| active_by_id.contains_key(d))
            .collect();
        if active_deps.is_empty() {
            roots.push(item.id.as_str());
        } else {
            for dep in active_deps {
                let kids = children_map.entry(dep).or_default();
                if !kids.contains(&item.id.as_str()) {
                    kids.push(item.id.as_str());
                }
            }
        }
    }

    let mut tree_lines: Vec<String> = Vec::new();
    let mut expanded: HashSet<&str> = HashSet::new();
    let mut ancestors: HashSet<&str> = HashSet::new();

    for root_id in &roots {
        collect_tree_lines(
            root_id,
            "",
            "",
            true,
            0,
            &children_map,
            &active_by_id,
            &mut expanded,
            &mut ancestors,
            &mut tree_lines,
        );
    }
    // Defensive sweep: render pure-cycle components that have no zero-indegree root.
    for &item in &active {
        if !expanded.contains(item.id.as_str()) {
            collect_tree_lines(
                item.id.as_str(),
                "",
                "",
                true,
                0,
                &children_map,
                &active_by_id,
                &mut expanded,
                &mut ancestors,
                &mut tree_lines,
            );
        }
    }

    let mut out = format!("任務依賴樹（共 {} 件）", active.len());
    let total_lines = tree_lines.len();
    let footer_reserve = format!("\n…其餘 {total_lines} 行").chars().count();
    let mut shown = 0usize;
    let mut truncated = false;

    for (i, line) in tree_lines.iter().enumerate() {
        let reserve = if i + 1 < total_lines {
            footer_reserve
        } else {
            0
        };
        if out.chars().count() + 1 + line.chars().count() + reserve > MAX_REPLY_CHARS {
            truncated = true;
            break;
        }
        out.push('\n');
        out.push_str(line);
        shown += 1;
    }

    if truncated {
        let omitted = total_lines.saturating_sub(shown);
        out.push_str(&format!("\n…其餘 {omitted} 行"));
    }
    out
}

pub fn render_task_show(ledger_path: &Path, query: &str) -> String {
    render_task_show_at(ledger_path, query, now_ts())
}

enum TaskLookup<'a> {
    Found {
        item: &'a TaskItem,
        active_idx: Option<usize>,
    },
    OutOfRange {
        query: String,
        active_count: usize,
    },
    Ambiguous {
        query: String,
        candidates: Vec<&'a TaskItem>,
    },
    NotFound {
        query: String,
    },
}

fn resolve_task_query<'a>(
    tasks: &'a [TaskItem],
    active: &[&'a TaskItem],
    raw_query: &str,
) -> TaskLookup<'a> {
    let q = raw_query.trim();
    if q.is_empty() {
        return TaskLookup::NotFound {
            query: String::new(),
        };
    }
    if q.bytes().all(|b| b.is_ascii_digit()) {
        if q.starts_with('0') {
            return TaskLookup::OutOfRange {
                query: q.to_string(),
                active_count: active.len(),
            };
        }
        return match q.parse::<usize>() {
            Ok(idx) if idx >= 1 && idx <= active.len() => TaskLookup::Found {
                item: active[idx - 1],
                active_idx: Some(idx),
            },
            _ => TaskLookup::OutOfRange {
                query: q.to_string(),
                active_count: active.len(),
            },
        };
    }

    let active_idx_map: HashMap<&str, usize> = active
        .iter()
        .enumerate()
        .map(|(i, &t)| (t.id.as_str(), i + 1))
        .collect();

    if let Some(item) = tasks.iter().find(|t| t.id.eq_ignore_ascii_case(q)) {
        return TaskLookup::Found {
            item,
            active_idx: active_idx_map.get(item.id.as_str()).copied(),
        };
    }

    let q_lower = q.to_ascii_lowercase();
    let active_matches: Vec<&TaskItem> = active
        .iter()
        .copied()
        .filter(|t| t.id.to_ascii_lowercase().starts_with(&q_lower))
        .collect();
    if active_matches.len() == 1 {
        let item = active_matches[0];
        return TaskLookup::Found {
            item,
            active_idx: active_idx_map.get(item.id.as_str()).copied(),
        };
    }
    if active_matches.len() > 1 {
        return TaskLookup::Ambiguous {
            query: q.to_string(),
            candidates: active_matches,
        };
    }

    let all_matches: Vec<&TaskItem> = tasks
        .iter()
        .filter(|t| t.id.to_ascii_lowercase().starts_with(&q_lower))
        .collect();
    if all_matches.len() == 1 {
        let item = all_matches[0];
        return TaskLookup::Found {
            item,
            active_idx: active_idx_map.get(item.id.as_str()).copied(),
        };
    }
    if all_matches.len() > 1 {
        return TaskLookup::Ambiguous {
            query: q.to_string(),
            candidates: all_matches,
        };
    }

    TaskLookup::NotFound {
        query: q.to_string(),
    }
}

fn format_task_age_meta(item: &TaskItem, now_s: f64) -> Option<String> {
    if !now_s.is_finite() || now_s <= 0.0 {
        return None;
    }
    let has_distinct_update = !item.updated_ts.trim().is_empty()
        && item.updated_ts.trim() != item.created_ts.trim();
    if has_distinct_update
        && let Some(ep) = parse_iso_epoch(&item.updated_ts)
        && ep.is_finite()
        && now_s >= ep
    {
        return Some(format!("更新：{}", format_age_zh(now_s - ep)));
    }
    let primary = if !item.created_ts.trim().is_empty() {
        item.created_ts.as_str()
    } else {
        item.updated_ts.as_str()
    };
    let ep = parse_iso_epoch(primary)?;
    if ep.is_finite() && now_s >= ep {
        Some(format!("建立：{}", format_age_zh(now_s - ep)))
    } else {
        None
    }
}

pub fn render_task_show_at(ledger_path: &Path, query: &str, now_s: f64) -> String {
    let tasks = match load_tasks_ledger(ledger_path) {
        LedgerRead::Missing => return "帳本尚未建立（無任務）。".to_string(),
        LedgerRead::Error(msg) => {
            let safe = truncate_chars(&sanitize_text(&msg), MAX_ERR_CHARS);
            return format!("讀取 tasks.jsonl 失敗：{safe}");
        }
        LedgerRead::Ok(items) => items,
    };

    let active: Vec<&TaskItem> = tasks
        .iter()
        .filter(|t| is_active_status(&t.status))
        .collect();
    let by_id: HashMap<&str, &TaskItem> = tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let (item, active_idx) = match resolve_task_query(&tasks, &active, query) {
        TaskLookup::Found { item, active_idx } => (item, active_idx),
        TaskLookup::OutOfRange {
            query,
            active_count,
        } => {
            let safe_q = truncate_chars(&sanitize_text(&query), 32);
            if active_count == 0 {
                return format!("目前沒有進行中或排隊中的任務，找不到編號 {safe_q}。");
            }
            return format!(
                "編號 {safe_q} 超出範圍（目前清單共 {active_count} 件任務，請輸入 1 到 {active_count}）。"
            );
        }
        TaskLookup::Ambiguous { query, candidates } => {
            let safe_q = truncate_chars(&sanitize_text(&query), 64);
            let mut out = format!("找到多筆符合「{safe_q}」的任務，請輸入更精確的編號：");
            for cand in candidates.iter().take(5) {
                let cid = truncate_chars(&sanitize_text(&cand.id), MAX_QUERY_LEN);
                let ctitle = truncate_chars(&sanitize_text(&cand.title), 80);
                let line = format!("\n• {cid} — {ctitle}");
                if out.chars().count() + line.chars().count() > MAX_REPLY_CHARS {
                    break;
                }
                out.push_str(&line);
            }
            if candidates.len() > 5 {
                let tail = format!("\n…其餘 {} 筆", candidates.len() - 5);
                if out.chars().count() + tail.chars().count() <= MAX_REPLY_CHARS {
                    out.push_str(&tail);
                }
            }
            return out;
        }
        TaskLookup::NotFound { query } => {
            let safe_q = truncate_chars(&sanitize_text(&query), 64);
            if safe_q.is_empty() {
                return "請提供任務編號或 ID（例如 task 1）。".to_string();
            }
            return format!("找不到符合「{safe_q}」的任務。");
        }
    };

    let clean_title = truncate_chars(&sanitize_text(&item.title), MAX_SHOW_TITLE_CHARS);
    let status_zh = show_status_tag(&item.status);
    let clean_repo = truncate_chars(&sanitize_text(&item.repo), MAX_REPO_CHARS);
    let idx_prefix = active_idx.map_or_else(String::new, |i| format!("[{i}] "));
    let header_line = if clean_repo.is_empty() {
        format!("{idx_prefix}{clean_title}（{status_zh}）")
    } else {
        format!("{idx_prefix}{clean_title}（{status_zh}｜{clean_repo}）")
    };

    let clean_prio = truncate_chars(&sanitize_text(&item.priority), 16);
    let clean_id = truncate_chars(&sanitize_text(&item.id), MAX_QUERY_LEN);
    let mut meta_parts = vec![format!("優先：{clean_prio}"), format!("編號：{clean_id}")];
    if let Some(age_part) = format_task_age_meta(item, now_s) {
        meta_parts.push(age_part);
    }
    let meta_line = meta_parts.join("｜");

    let mut detail_lines: Vec<String> = vec![meta_line];
    let goal = sanitize_text(&item.goal);
    if !goal.is_empty() {
        detail_lines.push(format!("目標：{}", truncate_chars(&goal, MAX_SHOW_FIELD_CHARS)));
    }
    let scope = sanitize_text(&item.scope);
    if !scope.is_empty() {
        detail_lines.push(format!(
            "範圍：{}",
            truncate_chars(&scope, MAX_SHOW_FIELD_CHARS)
        ));
    }
    let adr = sanitize_text(&item.adr);
    if !adr.is_empty() {
        detail_lines.push(format!("決策：{}", truncate_chars(&adr, MAX_REPO_CHARS)));
    }
    let why = sanitize_text(&item.why);
    if !why.is_empty() {
        detail_lines.push(format!("原因：{}", truncate_chars(&why, MAX_SHOW_FIELD_CHARS)));
    }
    let note = sanitize_text(&item.note);
    if !note.is_empty() {
        detail_lines.push(format!("備註：{}", truncate_chars(&note, MAX_SHOW_FIELD_CHARS)));
    }

    if !item.depends_on.is_empty() {
        detail_lines.push("前置依賴：".to_string());
        for dep_id in &item.depends_on {
            let safe_dep_id = truncate_chars(&sanitize_text(dep_id), 80);
            if let Some(dep_task) = by_id.get(dep_id.as_str()) {
                let dep_title = truncate_chars(&sanitize_text(&dep_task.title), 72);
                let dep_st = show_status_tag(&dep_task.status);
                detail_lines.push(format!("  • {dep_title}（{dep_st}｜{safe_dep_id}）"));
            } else {
                detail_lines.push(format!("  • {safe_dep_id}（未知）"));
            }
        }
    }

    let reverse_deps: Vec<&TaskItem> = tasks
        .iter()
        .filter(|t| t.depends_on.iter().any(|d| d == &item.id))
        .collect();
    if !reverse_deps.is_empty() {
        detail_lines.push("解鎖任務：".to_string());
        for rev in reverse_deps {
            let rev_title = truncate_chars(&sanitize_text(&rev.title), 72);
            let rev_st = show_status_tag(&rev.status);
            let rev_id = truncate_chars(&sanitize_text(&rev.id), 80);
            detail_lines.push(format!("  • {rev_title}（{rev_st}｜{rev_id}）"));
        }
    }

    if !item.acceptance.is_empty() {
        let done = item.acceptance.iter().filter(|a| a.done).count();
        detail_lines.push(format!("驗收項目（{done}/{}）：", item.acceptance.len()));
        for acc in &item.acceptance {
            let mark = if acc.done { '✓' } else { '○' };
            let txt = truncate_chars(&sanitize_text(&acc.text), MAX_SHOW_ACCEPT_ITEM_CHARS);
            detail_lines.push(format!("  {mark} {txt}"));
        }
    }

    const TRUNC_SUFFIX: &str = "\n…（內容過長已截斷）";
    let trunc_reserve = TRUNC_SUFFIX.chars().count();
    let mut out = truncate_chars(&header_line, MAX_REPLY_CHARS);
    let total_detail = detail_lines.len();
    let mut truncated = false;

    for (i, line) in detail_lines.iter().enumerate() {
        let reserve = if i + 1 < total_detail {
            trunc_reserve
        } else {
            0
        };
        if out.chars().count() + 1 + line.chars().count() + reserve > MAX_REPLY_CHARS {
            truncated = true;
            break;
        }
        out.push('\n');
        out.push_str(line);
    }
    if truncated && out.chars().count() + trunc_reserve <= MAX_REPLY_CHARS {
        out.push_str(TRUNC_SUFFIX);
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
    let task_line = format_task_summary_line(ledger_path);
    format!(
        "狀態：{}｜{health_note}\n心跳：{hb}｜重連：{}｜漏 ACK：{}\n{lag_line}\n{task_line}",
        sanitize_text(&health.state),
        health.reconnects,
        health.missed_acks
    )
}

pub fn render_quota(cache_path: &Path) -> String {
    render_quota_at(cache_path, now_ts())
}

pub fn render_quota_at(cache_path: &Path, now_s: f64) -> String {
    let (raw, mtime_s) = match read_quota_cache_regular(cache_path) {
        Ok(Some(res)) => res,
        Ok(None) => return "額度快取尚未建立，目前無法顯示用量。".to_string(),
        Err(QuotaReadErr::Refused(msg)) | Err(QuotaReadErr::Invalid(msg)) => {
            let safe = truncate_chars(&sanitize_text(&msg), MAX_ERR_CHARS);
            return format!("讀取額度快取失敗：{safe}");
        }
    };
    let clean = truncate_chars(&sanitize_text(&raw), MAX_REPLY_CHARS.saturating_sub(64));
    if clean.is_empty() {
        return "額度快取為空，目前無法顯示用量。".to_string();
    }
    if let Some(mt) = mtime_s
        && now_s.is_finite()
        && now_s > 0.0
        && (now_s - mt) >= QUOTA_STALE_SECS
    {
        return format!(
            "額度：{clean}（快取過期，約 {} 更新）",
            format_age_zh(now_s - mt)
        );
    }
    format!("額度：{clean}")
}

/// Parses `agy usage` output (ANSI-stripped) into the single-line summary format
/// stored in `agy-usage-cache.txt`, returning `None` if no valid `0..=100%` metric is found.
pub fn parse_quota_summary(raw: &str) -> Option<String> {
    pure_common::quota::parse_quota_summary(raw)
}

fn is_quota_cache_fresh(mtime_s: Option<f64>, now_s: f64, ttl_s: f64) -> bool {
    mtime_s.is_some_and(|mt| {
        now_s.is_finite()
            && mt.is_finite()
            && ttl_s.is_finite()
            && now_s >= mt
            && (now_s - mt) <= ttl_s
    })
}

fn refresh_quota_as_leader(
    cache_path: &Path,
    agy_bin: &Path,
    now_s: f64,
    ttl_s: f64,
    timeout: Duration,
) -> Result<String, RefreshErr> {
    // Re-check cache freshness inside the leader slot so a caller preempted right after another
    // leader wrote a fresh cache reuses it instead of spawning a redundant subprocess.
    match read_quota_cache_regular(cache_path) {
        Err(QuotaReadErr::Refused(_)) => return Err(RefreshErr::Failed),
        Ok(Some((raw, mtime_s))) => {
            let clean = truncate_chars(&sanitize_text(&raw), MAX_REPLY_CHARS.saturating_sub(64));
            if !clean.is_empty() && is_quota_cache_fresh(mtime_s, now_s, ttl_s) {
                return Ok(clean);
            }
        }
        Ok(None) | Err(QuotaReadErr::Invalid(_)) => {}
    }

    let res = fetch_agy_quota_bounded(agy_bin, timeout);
    if let Ok(ref summary) = res
        && let Err(err) = write_quota_cache_atomic_0600(cache_path, summary)
    {
        eprintln!(
            "pure-discord quota cache write failed: {}",
            sanitize_text(&err)
        );
    }
    res
}

/// Reads `cache_path` (refusing symlinks/FIFOs/non-regular files), returning cached
/// quota immediately when fresh (`0.0 <= now_s - mtime_s <= ttl_s`), or running a
/// bounded `agy usage` refresh on missing, empty, stale, or future-mtime cache.
pub fn render_quota_with_refresh_at(
    cache_path: &Path,
    agy_bin: Option<&Path>,
    now_s: f64,
    ttl_s: f64,
    timeout: Duration,
) -> String {
    enum CacheState {
        Missing,
        Empty,
        Invalid(String),
        Valid {
            clean: String,
            mtime_s: Option<f64>,
            fresh: bool,
        },
    }

    let state = match read_quota_cache_regular(cache_path) {
        Err(QuotaReadErr::Refused(msg)) => {
            let safe = truncate_chars(&sanitize_text(&msg), MAX_ERR_CHARS);
            return format!("讀取額度快取失敗：{safe}");
        }
        Err(QuotaReadErr::Invalid(msg)) => CacheState::Invalid(msg),
        Ok(None) => CacheState::Missing,
        Ok(Some((raw, mtime_s))) => {
            let clean = truncate_chars(&sanitize_text(&raw), MAX_REPLY_CHARS.saturating_sub(64));
            if clean.is_empty() {
                CacheState::Empty
            } else {
                let fresh = is_quota_cache_fresh(mtime_s, now_s, ttl_s);
                CacheState::Valid {
                    clean,
                    mtime_s,
                    fresh,
                }
            }
        }
    };

    if let CacheState::Valid {
        ref clean,
        fresh: true,
        ..
    } = state
    {
        return format!("額度：{clean}");
    }

    let refresh_res = match agy_bin {
        Some(bin) => {
            let key = normalize_singleflight_key(cache_path);
            let wait_timeout = timeout.saturating_add(Duration::from_secs(1));
            quota_singleflight().run(&key, wait_timeout, || {
                refresh_quota_as_leader(cache_path, bin, now_s, ttl_s, timeout)
            })
        }
        None => Err(RefreshErr::Failed),
    };

    match refresh_res {
        Ok(summary) => {
            let safe = truncate_chars(&summary, MAX_REPLY_CHARS.saturating_sub(64));
            format!("額度：{safe}")
        }
        Err(err) => {
            let reason_zh = match err {
                RefreshErr::Timeout => "重新整理逾時",
                RefreshErr::Failed => "重新整理失敗",
            };
            match state {
                CacheState::Valid { clean, mtime_s, .. } => {
                    if let Some(mt) = mtime_s
                        && now_s.is_finite()
                        && mt.is_finite()
                    {
                        if now_s >= mt {
                            format!(
                                "額度：{clean}（快取過期，約 {} 更新，{reason_zh}）",
                                format_age_zh(now_s - mt)
                            )
                        } else {
                            format!("額度：{clean}（快取時間異常，{reason_zh}）")
                        }
                    } else {
                        format!("額度：{clean}（快取時間未知，{reason_zh}）")
                    }
                }
                CacheState::Missing => {
                    format!("額度快取尚未建立，且{reason_zh}。")
                }
                CacheState::Empty => {
                    format!("額度快取為空，且{reason_zh}。")
                }
                CacheState::Invalid(msg) => {
                    let safe = truncate_chars(&sanitize_text(&msg), MAX_ERR_CHARS);
                    format!("讀取額度快取失敗：{safe}（{reason_zh}）")
                }
            }
        }
    }
}

pub fn render_alerts(patrol_state_path: &Path, ledger_path: &Path) -> String {
    render_alerts_at(patrol_state_path, ledger_path, now_ts())
}

pub fn render_alerts_at(patrol_state_path: &Path, ledger_path: &Path, now_s: f64) -> String {
    let patrol_line = match read_text_bounded_with_mtime(patrol_state_path, MAX_PATROL_BYTES, "巡檢狀態") {
        Ok(None) => "巡檢：目前無異常紀錄".to_string(),
        Err(msg) => {
            let safe = truncate_chars(&sanitize_text(&msg), 80);
            format!("巡檢：讀取狀態失敗（{safe}）")
        }
        Ok(Some((raw, _))) => match json::parse(&raw) {
            Err(_) => "巡檢：狀態格式錯誤，請檢查 patrol-state.json".to_string(),
            Ok(val) => match val.as_object() {
                None => "巡檢：狀態格式錯誤，請檢查 patrol-state.json".to_string(),
                Some(obj) => {
                    let sig_raw = obj.get("sig").and_then(JsonValue::as_str).unwrap_or("").trim();
                    if sig_raw.is_empty() {
                        "巡檢：目前無未解除異常".to_string()
                    } else {
                        let sig_clean = sanitize_text(sig_raw);
                        let sig_short: String = if sig_clean.contains("[REDACTED") {
                            "[REDACTED]".to_string()
                        } else {
                            sig_clean.chars().take(8).collect()
                        };
                        let ts = obj.get("ts").and_then(JsonValue::as_f64).unwrap_or(0.0);
                        if ts.is_finite() && ts > 0.0 && now_s.is_finite() && now_s >= ts {
                            format!(
                                "巡檢：有未解除異常（代號 {sig_short}，約 {} 更新）",
                                format_age_zh(now_s - ts)
                            )
                        } else {
                            format!("巡檢：有未解除異常（代號 {sig_short}）")
                        }
                    }
                }
            },
        },
    };
    let task_line = format_task_summary_line(ledger_path);
    format!("{patrol_line}\n{task_line}")
}

pub fn render_quick_cmd(cmd: QuickCmd, health: &HealthTelemetry, ledger_path: &Path) -> String {
    render_quick_cmd_with_paths(
        cmd,
        health,
        ledger_path,
        &resolve_quota_cache_path(),
        &resolve_patrol_state_path(),
        now_ts(),
    )
}

pub fn render_quick_cmd_with_paths(
    cmd: QuickCmd,
    health: &HealthTelemetry,
    ledger_path: &Path,
    quota_path: &Path,
    patrol_state_path: &Path,
    now_s: f64,
) -> String {
    match cmd {
        QuickCmd::Task => render_tasks(ledger_path),
        QuickCmd::TaskTree => render_task_tree(ledger_path),
        QuickCmd::TaskShow(query) => render_task_show_at(ledger_path, &query, now_s),
        QuickCmd::Status => render_status(health, ledger_path),
        QuickCmd::Quota => render_quota_at(quota_path, now_s),
        QuickCmd::Alerts => render_alerts_at(patrol_state_path, ledger_path, now_s),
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
            let reply = match cmd {
                QuickCmd::Quota => render_quota_with_refresh_at(
                    &resolve_quota_cache_path(),
                    resolve_agy_bin().as_deref(),
                    now_ts(),
                    QUOTA_REFRESH_TTL_SECS,
                    Duration::from_secs(QUOTA_REFRESH_TIMEOUT_SECS),
                ),
                other => render_quick_cmd_with_paths(
                    other,
                    &health_c,
                    &resolve_tasks_ledger(),
                    &resolve_quota_cache_path(),
                    &resolve_patrol_state_path(),
                    now_ts(),
                ),
            };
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

fn format_task_summary_line(ledger_path: &Path) -> String {
    match load_tasks_ledger(ledger_path) {
        LedgerRead::Missing => "任務：帳本尚未建立".to_string(),
        LedgerRead::Error(msg) => {
            let safe = truncate_chars(&sanitize_text(&msg), 80);
            format!("任務：讀取失敗（{safe}）")
        }
        LedgerRead::Ok(items) => {
            let open = items.iter().filter(|t| t.status == "open").count();
            let review = items.iter().filter(|t| t.status == "review").count();
            let backlog = items.iter().filter(|t| t.status == "backlog").count();
            let blocked = items.iter().filter(|t| t.status == "blocked_owner").count();
            if review > 0 {
                format!("任務：進行中 {open}｜待審查 {review}｜排隊 {backlog}｜等你決定 {blocked}")
            } else {
                format!("任務：進行中 {open}｜排隊 {backlog}｜等你決定 {blocked}")
            }
        }
    }
}

fn format_age_zh(age_s: f64) -> String {
    let s = age_s.max(0.0);
    if s < 60.0 {
        format!("{} 秒前", s.round() as u64)
    } else if s < 3600.0 {
        format!("{} 分鐘前", (s / 60.0).floor() as u64)
    } else if s < 86_400.0 {
        format!("{} 小時前", (s / 3600.0).floor() as u64)
    } else {
        format!("{} 天前", (s / 86_400.0).floor() as u64)
    }
}

enum QuotaReadErr {
    Refused(String),
    Invalid(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshErr {
    Timeout,
    Failed,
}

struct QuotaFlight {
    outcome: Mutex<Option<Result<String, RefreshErr>>>,
    done: Condvar,
}

#[derive(Default)]
struct QuotaSingleflight {
    in_flight: Mutex<HashMap<PathBuf, Arc<QuotaFlight>>>,
}

struct FlightGuard<'a> {
    sf: &'a QuotaSingleflight,
    key: PathBuf,
    flight: Arc<QuotaFlight>,
    result: Option<Result<String, RefreshErr>>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let outcome = self.result.take().unwrap_or(Err(RefreshErr::Failed));
        {
            let mut map = self
                .sf
                .in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.get(&self.key).is_some_and(|cur| Arc::ptr_eq(cur, &self.flight)) {
                map.remove(&self.key);
            }
        }
        let mut slot = self
            .flight
            .outcome
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(outcome);
        self.flight.done.notify_all();
    }
}

impl QuotaSingleflight {
    fn run<F>(&self, key: &Path, wait_timeout: Duration, runner: F) -> Result<String, RefreshErr>
    where
        F: FnOnce() -> Result<String, RefreshErr>,
    {
        let existing = {
            let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(flight) = map.get(key) {
                Err(Arc::clone(flight))
            } else {
                let flight = Arc::new(QuotaFlight {
                    outcome: Mutex::new(None),
                    done: Condvar::new(),
                });
                map.insert(key.to_path_buf(), Arc::clone(&flight));
                Ok(flight)
            }
        };

        match existing {
            Ok(flight) => {
                let mut guard = FlightGuard {
                    sf: self,
                    key: key.to_path_buf(),
                    flight,
                    result: None,
                };
                let res = runner();
                guard.result = Some(res.clone());
                drop(guard);
                res
            }
            Err(flight) => {
                let guard = flight.outcome.lock().unwrap_or_else(|e| e.into_inner());
                let (guard, _) = flight
                    .done
                    .wait_timeout_while(guard, wait_timeout, |st| st.is_none())
                    .unwrap_or_else(|e| e.into_inner());
                guard.clone().unwrap_or(Err(RefreshErr::Timeout))
            }
        }
    }
}

fn quota_singleflight() -> &'static QuotaSingleflight {
    static SF: OnceLock<QuotaSingleflight> = OnceLock::new();
    SF.get_or_init(QuotaSingleflight::default)
}

fn normalize_singleflight_key(cache_path: &Path) -> PathBuf {
    use std::path::Component;

    let abs = if cache_path.is_absolute() {
        cache_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(cache_path))
            .unwrap_or_else(|_| cache_path.to_path_buf())
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn check_quota_parent_not_symlink(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("拒絕存取符號連結目錄".to_string());
                }
                if !meta.is_dir() {
                    return Err("額度快取父路徑非目錄".to_string());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(sanitize_text(&err.to_string())),
        }
    }
    Ok(())
}

fn open_regular_nofollow_nonblock(path: &Path, label: &str) -> Result<Option<(fs::File, fs::Metadata)>, QuotaReadErr> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(QuotaReadErr::Invalid(sanitize_text(&err.to_string()))),
    };
    if meta.file_type().is_symlink() {
        return Err(QuotaReadErr::Refused(format!("拒絕存取{label}符號連結")));
    }
    if !meta.file_type().is_file() {
        return Err(QuotaReadErr::Refused(format!("{label}非一般檔案")));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(QuotaReadErr::Refused(sanitize_text(&err.to_string()))),
    };
    let fmeta = file
        .metadata()
        .map_err(|e| QuotaReadErr::Invalid(sanitize_text(&e.to_string())))?;
    if !fmeta.file_type().is_file() {
        return Err(QuotaReadErr::Refused(format!("{label}非一般檔案")));
    }
    Ok(Some((file, fmeta)))
}

fn read_quota_cache_regular(path: &Path) -> Result<Option<(String, Option<f64>)>, QuotaReadErr> {
    check_quota_parent_not_symlink(path).map_err(QuotaReadErr::Refused)?;
    let Some((file, fmeta)) = open_regular_nofollow_nonblock(path, "額度快取")? else {
        return Ok(None);
    };
    let mtime_s = fmeta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64());

    let mut buf = Vec::new();
    file.take((MAX_QUOTA_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| QuotaReadErr::Invalid(sanitize_text(&e.to_string())))?;
    if buf.len() > MAX_QUOTA_BYTES {
        return Err(QuotaReadErr::Invalid(format!(
            "額度快取檔案超過上限（{} KiB）",
            MAX_QUOTA_BYTES / 1024
        )));
    }
    String::from_utf8(buf)
        .map(|s| Some((s, mtime_s)))
        .map_err(|e| QuotaReadErr::Invalid(sanitize_text(&e.to_string())))
}

fn write_quota_cache_atomic_0600(cache_path: &Path, summary: &str) -> Result<(), String> {
    check_quota_parent_not_symlink(cache_path)?;
    if let Some(parent) = cache_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir_owned(parent, None)?;
    }
    if let Ok(meta) = fs::symlink_metadata(cache_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("refusing symlink or non-regular quota cache target".to_string());
    }
    let prefix = cache_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("agy-usage-cache.txt");
    let (tmp_path, mut file) = create_unique_temp_0600(cache_path, false, prefix)?;
    let res: Result<(), String> = (|| {
        file.write_all(format!("{summary}\n").as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        file.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
        drop(file);
        if let Ok(meta) = fs::symlink_metadata(cache_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err("refusing symlink or non-regular quota cache target".to_string());
        }
        fs::rename(&tmp_path, cache_path).map_err(|e| format!("rename failed: {e}"))?;
        sync_parent_dir(cache_path);
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(unix)]
fn set_nonblocking(fd: c_int) {
    // SAFETY: `fcntl(F_GETFL/F_SETFL)` on a valid owned pipe fd.
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags >= 0 {
            let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    let Some(pgid) = c_int::try_from(pid).ok().filter(|&p| p > 0) else {
        return;
    };
    // SAFETY: `child` was spawned with `process_group(0)`, so `-pgid` targets only its group.
    unsafe {
        let _ = kill(-pgid, SIGKILL);
    }
}

/// Drains available non-blocking bytes from `stdout` up to `MAX_AGY_OUTPUT_BYTES`.
/// Returns `true` if output exceeded `MAX_AGY_OUTPUT_BYTES` (caller must drop pipe and terminate child).
fn drain_stdout_bounded(stdout: &mut impl Read, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    let limit = MAX_AGY_OUTPUT_BYTES + 1;
    loop {
        let remain = limit.saturating_sub(buf.len());
        if remain == 0 {
            return true;
        }
        let cap = chunk.len().min(remain);
        match stdout.read(&mut chunk[..cap]) {
            Ok(0) => return false,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_AGY_OUTPUT_BYTES {
                    return true;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return false,
            Err(_) => return false,
        }
    }
}

fn terminate_child(child: &mut std::process::Child, pid: u32) {
    #[cfg(unix)]
    kill_process_group(pid);
    #[cfg(not(unix))]
    let _ = pid;
    let _ = child.kill();
    let _ = child.wait();
}

fn fetch_agy_quota_bounded(agy_bin: &Path, timeout: Duration) -> Result<String, RefreshErr> {
    let mut cmd = Command::new(agy_bin);
    cmd.env_remove("GEMINI_API_KEY")
        .env_remove("GEMINI_BACKUP_API_KEY")
        .args(["--settings", "{\"modelProvider\":\"\"}", "usage"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    cmd.process_group(0);

    let deadline = Instant::now() + timeout;
    // Why: on Linux, concurrent threads writing executable shims/updates while a sibling thread
    // forks (`process_group(0)`) can transiently return `ETXTBSY` (`ExecutableFileBusy`) until
    // the sibling child finishes `execve` and closes inherited `O_CLOEXEC` descriptors.
    let mut child = loop {
        match cmd.spawn() {
            Ok(c) => break c,
            Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy => {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    return Err(RefreshErr::Timeout);
                }
                std::thread::sleep(Duration::from_millis(10).min(remain));
                if Instant::now() >= deadline {
                    return Err(RefreshErr::Timeout);
                }
            }
            Err(_) => return Err(RefreshErr::Failed),
        }
    };
    let pid = child.id();
    let mut stdout = child.stdout.take();
    #[cfg(unix)]
    if let Some(ref p) = stdout {
        set_nonblocking(p.as_raw_fd());
    }

    let mut buf = Vec::new();
    let status = loop {
        if let Some(ref mut p) = stdout
            && drain_stdout_bounded(p, &mut buf)
        {
            drop(stdout.take());
            terminate_child(&mut child, pid);
            return Err(RefreshErr::Failed);
        }
        match child.try_wait() {
            Ok(Some(st)) => {
                if let Some(ref mut p) = stdout
                    && drain_stdout_bounded(p, &mut buf)
                {
                    drop(stdout.take());
                    #[cfg(unix)]
                    kill_process_group(pid);
                    return Err(RefreshErr::Failed);
                }
                break Some(st);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(stdout.take());
                    terminate_child(&mut child, pid);
                    return Err(RefreshErr::Timeout);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                drop(stdout.take());
                terminate_child(&mut child, pid);
                return Err(RefreshErr::Failed);
            }
        }
    };
    drop(stdout);

    if !status.is_some_and(|s| s.success()) {
        return Err(RefreshErr::Failed);
    }
    let raw = String::from_utf8_lossy(&buf);
    parse_quota_summary(&raw).ok_or(RefreshErr::Failed)
}

fn read_text_bounded_with_mtime(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<(String, Option<f64>)>, String> {
    let Some((file, meta)) = open_regular_nofollow_nonblock(path, label).map_err(|e| match e {
        QuotaReadErr::Refused(m) | QuotaReadErr::Invalid(m) => m,
    })?
    else {
        return Ok(None);
    };
    let mtime_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64());
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| sanitize_text(&e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(format!("{label}檔案超過上限（{} KiB）", max_bytes / 1024));
    }
    String::from_utf8(buf)
        .map(|s| Some((s, mtime_s)))
        .map_err(|e| sanitize_text(&e.to_string()))
}

fn read_ledger_bounded(path: &Path) -> Result<Option<String>, String> {
    let Some((file, _meta)) = open_regular_nofollow_nonblock(path, "帳本").map_err(|e| match e {
        QuotaReadErr::Refused(m) | QuotaReadErr::Invalid(m) => m,
    })?
    else {
        return Ok(None);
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

fn str_field<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> &'a str {
    obj.get(key).and_then(JsonValue::as_str).unwrap_or("")
}

fn opt_text_field(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    match obj.get(key)? {
        JsonValue::Null => Some(String::new()),
        JsonValue::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn opt_nonempty_str_field(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    match obj.get(key)? {
        JsonValue::String(s) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn parse_adr_field(obj: &BTreeMap<String, JsonValue>) -> Option<String> {
    let mut saw_clear = false;
    for key in ["adr_ref", "adr"] {
        if let Some(val) = obj.get(key) {
            match val {
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && !sanitize_text(trimmed).is_empty() {
                        return Some(trimmed.to_string());
                    }
                    saw_clear = true;
                }
                JsonValue::Null => {
                    saw_clear = true;
                }
                _ => {}
            }
        }
    }
    if saw_clear {
        Some(String::new())
    } else {
        None
    }
}

fn parse_depends_on_field(obj: &BTreeMap<String, JsonValue>) -> Option<Vec<String>> {
    match obj.get("depends_on")? {
        JsonValue::Null => Some(Vec::new()),
        JsonValue::Array(arr) => {
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty()
                        && !sanitize_text(trimmed).is_empty()
                        && seen.insert(trimmed.to_string())
                    {
                        out.push(trimmed.to_string());
                    }
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn parse_acceptance_field(obj: &BTreeMap<String, JsonValue>) -> Option<Vec<AcceptanceItem>> {
    match obj.get("acceptance")? {
        JsonValue::Null => Some(Vec::new()),
        JsonValue::Array(arr) => {
            let mut out = Vec::new();
            for item in arr {
                match item {
                    JsonValue::String(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && !sanitize_text(trimmed).is_empty() {
                            out.push(AcceptanceItem {
                                text: trimmed.to_string(),
                                done: false,
                            });
                        }
                    }
                    JsonValue::Object(map) => {
                        if let Some(raw_text) = map.get("text").and_then(JsonValue::as_str) {
                            let trimmed = raw_text.trim();
                            if !trimmed.is_empty() && !sanitize_text(trimmed).is_empty() {
                                let done = map
                                    .get("done")
                                    .and_then(JsonValue::as_bool)
                                    .unwrap_or(false);
                                out.push(AcceptanceItem {
                                    text: trimmed.to_string(),
                                    done,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn status_rank(status: &str) -> u8 {
    match status {
        "open" => 0,
        "review" => 1,
        "backlog" => 2,
        "blocked_owner" => 3,
        "done" => 4,
        "dropped" => 5,
        _ => 9,
    }
}

fn is_private_or_cgnat_ipv4(octets: [u8; 4]) -> bool {
    let [a, b, _, _] = octets;
    a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 100 && (64..=127).contains(&b))
}

fn parse_ipv4_prefix(bytes: &[u8]) -> Option<(usize, [u8; 4])> {
    let mut pos = 0usize;
    let mut octets = [0u8; 4];
    for (idx, slot) in octets.iter_mut().enumerate() {
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - start < 3 {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        let s = std::str::from_utf8(&bytes[start..pos]).ok()?;
        *slot = s.parse::<u8>().ok()?;
        if idx < 3 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    if bytes
        .get(pos)
        .is_some_and(|b| b.is_ascii_digit() || *b == b'.')
    {
        return None;
    }
    Some((pos, octets))
}

fn redact_private_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_boundary = i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.');
        if prev_boundary
            && bytes[i].is_ascii_digit()
            && let Some((len, octets)) = parse_ipv4_prefix(&bytes[i..])
            && is_private_or_cgnat_ipv4(octets)
        {
            out.push_str("[REDACTED_IP]");
            i += len;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn neutralize_discord_mentions(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            if bytes[i..].len() >= 9 && bytes[i..i + 9].eq_ignore_ascii_case(b"@everyone") {
                out.push_str("＠everyone");
                i += 9;
                continue;
            }
            if bytes[i..].len() >= 5 && bytes[i..i + 5].eq_ignore_ascii_case(b"@here") {
                out.push_str("＠here");
                i += 5;
                continue;
            }
        } else if bytes[i] == b'<' && bytes.get(i + 1) == Some(&b'@') {
            // Why: advance by 1 byte only so overlapping forms like `<@everyone` still pass
            // through the `@everyone`/`@here` neutralization on the next iteration.
            out.push('＜');
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn sanitize_text(raw: &str) -> String {
    let no_ctrl: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = neutralize_discord_mentions(&redact_private_ipv4(&redact_secrets(&no_ctrl)))
        .replace('|', "｜");
    redacted.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_bullet(item: &TaskItem) -> String {
    let clean_title = truncate_chars(&sanitize_text(&item.title), MAX_BULLET_TITLE_CHARS);
    let clean_repo = truncate_chars(&sanitize_text(&item.repo), MAX_REPO_CHARS);
    let prio_prefix = match item.priority.as_str() {
        "p0" | "p1" | "p3" => format!("[{}] ", item.priority),
        _ => String::new(),
    };
    if clean_repo.is_empty() {
        format!("• {prio_prefix}{clean_title}")
    } else {
        format!("• {prio_prefix}{clean_title}（{clean_repo}）")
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

#[cfg(test)]
mod singleflight_tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn singleflight_coalesces_concurrent_callers_to_one_run() {
        let sf = Arc::new(QuotaSingleflight::default());
        let runs = Arc::new(AtomicUsize::new(0));
        const N: usize = 6;
        let barrier = Arc::new(Barrier::new(N));
        let key = PathBuf::from("/tmp/pure-discord-sf-coalesce");

        let mut handles = Vec::with_capacity(N);
        for _ in 0..N {
            let sf = Arc::clone(&sf);
            let runs = Arc::clone(&runs);
            let barrier = Arc::clone(&barrier);
            let key = key.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                sf.run(&key, Duration::from_secs(2), || {
                    runs.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(80));
                    Ok("91%".to_string())
                })
            }));
        }

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(results.iter().all(|r| r.as_deref() == Ok("91%")));
        assert!(sf.in_flight.lock().unwrap().is_empty());
    }

    #[test]
    fn singleflight_resets_guard_after_leader_panic_and_error() {
        let sf = Arc::new(QuotaSingleflight::default());
        let key = PathBuf::from("/tmp/pure-discord-sf-panic");
        let leader_started = Arc::new((Mutex::new(false), Condvar::new()));
        let release_panic = Arc::new((Mutex::new(false), Condvar::new()));

        let sf_leader = Arc::clone(&sf);
        let key_leader = key.clone();
        let leader_started_tx = Arc::clone(&leader_started);
        let release_panic_rx = Arc::clone(&release_panic);
        let leader = std::thread::spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sf_leader.run(&key_leader, Duration::from_secs(2), || {
                    {
                        let mut flag = leader_started_tx.0.lock().unwrap();
                        *flag = true;
                        leader_started_tx.1.notify_all();
                    }
                    let gate = release_panic_rx.0.lock().unwrap();
                    drop(release_panic_rx.1.wait_while(gate, |go| !*go).unwrap());
                    panic!("simulated leader panic");
                })
            }))
        });

        {
            let guard = leader_started.0.lock().unwrap();
            drop(leader_started.1.wait_while(guard, |flag| !*flag).unwrap());
        }
        let flight = Arc::clone(
            sf.in_flight
                .lock()
                .unwrap()
                .get(&key)
                .expect("leader flight must be registered"),
        );

        let sf_follower = Arc::clone(&sf);
        let key_follower = key.clone();
        let follower = std::thread::spawn(move || {
            sf_follower.run(&key_follower, Duration::from_secs(2), || {
                Ok("follower-must-not-run".to_string())
            })
        });

        // Deterministically wait until the follower has cloned the leader's exact flight Arc
        // (1=map, 1=leader FlightGuard, 1=local check handle, 1=follower => strong_count >= 4).
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&flight) < 4 {
            assert!(
                Instant::now() < deadline,
                "follower never attached to leader flight"
            );
            std::thread::yield_now();
        }
        drop(flight);

        {
            let mut go = release_panic.0.lock().unwrap();
            *go = true;
            release_panic.1.notify_all();
        }

        assert!(leader.join().unwrap().is_err());
        assert_eq!(follower.join().unwrap(), Err(RefreshErr::Failed));
        assert!(sf.in_flight.lock().unwrap().is_empty());

        let err_res = sf.run(&key, Duration::from_secs(2), || Err(RefreshErr::Failed));
        assert_eq!(err_res, Err(RefreshErr::Failed));
        assert!(sf.in_flight.lock().unwrap().is_empty());

        let ok_res = sf.run(&key, Duration::from_secs(2), || Ok("recovered".to_string()));
        assert_eq!(ok_res.as_deref(), Ok("recovered"));
        assert!(sf.in_flight.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn leader_recheck_reuses_fresh_cache_without_spawning_subprocess() {
        let dir = std::env::temp_dir().join(format!(
            "pure-discord-sf-recheck-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("agy-usage-cache.txt");
        let marker = dir.join("spawned.flag");
        let shim = dir.join("counting-agy");
        write_quota_cache_atomic_0600(&cache, "Gemini 5h 88%").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&shim, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
            fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let res = refresh_quota_as_leader(
            &cache,
            &shim,
            now_ts() + 1.0,
            QUOTA_REFRESH_TTL_SECS,
            Duration::from_secs(2),
        );
        assert_eq!(res.as_deref(), Ok("Gemini 5h 88%"));
        assert!(!marker.exists(), "leader must not spawn when cache is already fresh");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_singleflight_key_collapses_cur_and_parent_dirs() {
        let a = normalize_singleflight_key(Path::new("/tmp/foo/./bar/../cache.txt"));
        let b = normalize_singleflight_key(Path::new("/tmp/foo/cache.txt"));
        assert_eq!(a, b);
    }

    #[test]
    fn singleflight_follower_returns_timeout_when_leader_exceeds_wait() {
        let sf = Arc::new(QuotaSingleflight::default());
        let key = PathBuf::from("/tmp/pure-discord-sf-timeout");
        let leader_started = Arc::new((Mutex::new(false), Condvar::new()));
        let release_leader = Arc::new((Mutex::new(false), Condvar::new()));

        let sf_leader = Arc::clone(&sf);
        let key_leader = key.clone();
        let started_tx = Arc::clone(&leader_started);
        let release_rx = Arc::clone(&release_leader);
        let leader = std::thread::spawn(move || {
            sf_leader.run(&key_leader, Duration::from_secs(2), || {
                {
                    let mut flag = started_tx.0.lock().unwrap();
                    *flag = true;
                    started_tx.1.notify_all();
                }
                let gate = release_rx.0.lock().unwrap();
                drop(release_rx.1.wait_while(gate, |go| !*go).unwrap());
                Ok("late-result".to_string())
            })
        });

        {
            let guard = leader_started.0.lock().unwrap();
            drop(leader_started.1.wait_while(guard, |flag| !*flag).unwrap());
        }

        let follower_res = sf.run(&key, Duration::from_millis(40), || {
            Ok("follower-must-not-run".to_string())
        });
        assert_eq!(follower_res, Err(RefreshErr::Timeout));

        {
            let mut go = release_leader.0.lock().unwrap();
            *go = true;
            release_leader.1.notify_all();
        }
        assert_eq!(leader.join().unwrap().as_deref(), Ok("late-result"));
        assert!(sf.in_flight.lock().unwrap().is_empty());
    }

    #[test]
    fn singleflight_isolates_distinct_cache_paths_without_cross_contamination() {
        let sf = Arc::new(QuotaSingleflight::default());
        let key_slow = PathBuf::from("/tmp/pure-discord-sf-iso-slow");
        let key_fast = PathBuf::from("/tmp/pure-discord-sf-iso-fast");
        let slow_started = Arc::new((Mutex::new(false), Condvar::new()));
        let release_slow = Arc::new((Mutex::new(false), Condvar::new()));

        let sf_slow = Arc::clone(&sf);
        let key_slow_c = key_slow.clone();
        let started_tx = Arc::clone(&slow_started);
        let release_rx = Arc::clone(&release_slow);
        let slow_handle = std::thread::spawn(move || {
            sf_slow.run(&key_slow_c, Duration::from_secs(2), || {
                {
                    let mut flag = started_tx.0.lock().unwrap();
                    *flag = true;
                    started_tx.1.notify_all();
                }
                let gate = release_rx.0.lock().unwrap();
                drop(release_rx.1.wait_while(gate, |go| !*go).unwrap());
                Err(RefreshErr::Timeout)
            })
        });

        {
            let guard = slow_started.0.lock().unwrap();
            drop(slow_started.1.wait_while(guard, |flag| !*flag).unwrap());
        }

        let fast_res = sf.run(&key_fast, Duration::from_secs(2), || Err(RefreshErr::Failed));
        assert_eq!(fast_res, Err(RefreshErr::Failed));

        {
            let mut go = release_slow.0.lock().unwrap();
            *go = true;
            release_slow.1.notify_all();
        }
        assert_eq!(slow_handle.join().unwrap(), Err(RefreshErr::Timeout));
        assert!(sf.in_flight.lock().unwrap().is_empty());
    }
}
