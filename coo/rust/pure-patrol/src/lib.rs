//! Zero-dependency fleet patrol & proactive pulse runner (`tmux-ai-engine.py` parity).

pub use pure_common::json;
pub use pure_common::sha1;

use json::{JsonValue, to_json_compact, to_json_pretty};
use pure_common::events::{CHIEF_EVENTS_CURSOR_REL, CHIEF_EVENTS_DEFAULT_REL, append_chief_event};
use pure_fsm::{redact_secrets, write_atomic_private};
use sha1::sha1_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PATROL_ERROR_MAX_AGE_SEC: f64 = 1800.0;
pub const UNRESOLVED_REPORT_MAX_AGE_SEC: f64 = 3600.0;
pub const PULSE_MAX_SOURCE_AGE_SEC: f64 = 86400.0;
pub const PULSE_HISTORY_STALE_GAP_SEC: f64 = 3600.0;
pub const UNLOGGED_MIN_AGE_MIN_DEFAULT: f64 = 15.0;
pub const UNLOGGED_MAX_AGE_HOURS_DEFAULT: f64 = 24.0;
pub const MAX_SRC_MSGS: usize = 64;
pub const MAX_PATROL_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const PROACTIVE_PULSE_HINT: &str = "Autonomous Dot-style check-in pulse: review recent #chief history, docs/STATE.md, content/published.md, and current Taipei time; if genuinely helpful or following up on an open commitment/KPI/pre-stream check, send 1 natural human message in #chief Discord; otherwise stay silent.";

const AI_CMDS: &[&str] = &["agy", "agy-safe", "claude", "codex", "gemini", "opencode", "aider"];
const SPINNERS: &[char] = &[
    '⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏', '⣷', '⣯', '⣟', '⡿', '⢿', '⣻', '⣽', '⣾',
];
const WORKING_MARKERS: &[&str] = &[
    "esc to cancel",
    "ctrl+c to interrupt",
    "running command...",
    "thinking...",
    "working...",
    "generating...",
    "searching...",
    "reading...",
    "editing...",
    "planning...",
];
const WAITING_MARKERS: &[&str] = &[
    "allow once",
    "allow always",
    "do you want to proceed",
    "approve this",
    "enter to select",
    "↑/↓ to navigate",
    "select an option",
    "choose an option",
    "press enter to confirm",
    "[y/n]",
    "(y/n)",
];
const AI_CHROME_MARKERS: &[&str] = &[
    "? for shortcuts",
    "esc to cancel",
    "claude code",
    "openai codex",
    "press shift+tab to switch agent",
];

pub fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    if s == "~" {
        return home_dir();
    }
    PathBuf::from(s)
}

pub fn default_log_dir() -> PathBuf {
    home_dir().join(".local/state/tmux-ai")
}
pub fn default_events_file() -> PathBuf {
    env::var("CHIEF_EVENTS_FILE")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(CHIEF_EVENTS_DEFAULT_REL))
}
pub fn default_events_cursor() -> PathBuf {
    env::var("CHIEF_EVENTS_CURSOR")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(CHIEF_EVENTS_CURSOR_REL))
}
pub fn default_patrol_state() -> PathBuf {
    env::var("CHIEF_PATROL_STATE")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| default_log_dir().join("patrol-state.json"))
}
pub fn default_proactive_state() -> PathBuf {
    env::var("CHIEF_PROACTIVE_STATE")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| default_log_dir().join("proactive-state.json"))
}
pub fn default_discord_inbox() -> PathBuf {
    env::var("CHIEF_DISCORD_INBOX")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".local/share/chief-discord/inbox.jsonl"))
}
pub fn default_discord_typing_stop() -> PathBuf {
    env::var("CHIEF_DISCORD_TYPING_STOP")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".local/share/chief-discord/typing-stop.ts"))
}
pub fn default_tasks_ledger() -> PathBuf {
    env::var("PURE_TASKS_LEDGER")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".local/share/chief/tasks.jsonl"))
}
pub fn default_error_log() -> PathBuf {
    env::var("CHIEF_ERROR_LOG")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| default_log_dir().join("errors.log"))
}
pub fn default_inbox_log() -> PathBuf {
    default_log_dir().join("inbox.jsonl")
}
pub fn default_discord_history() -> PathBuf {
    env::var("CHIEF_DISCORD_HISTORY")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".local/share/chief-discord/history.jsonl"))
}

// ---------------------------------------------------------------------------
// Time helpers (Asia/Taipei UTC+8)
// ---------------------------------------------------------------------------

pub fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_i = m as u64;
    let doy = (153 * (if m_i > 2 { m_i - 3 } else { m_i + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

pub fn format_taipei_iso(epoch_s: f64) -> (String, u32) {
    let tpe_secs = epoch_s.floor() as i64 + 8 * 3600;
    let days = tpe_secs.div_euclid(86_400);
    let sod = tpe_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = (sod / 3600) as u32;
    let mm = ((sod % 3600) / 60) as u32;
    let ss = (sod % 60) as u32;
    (format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+08:00"), hh)
}

fn parse_ascii_digits(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return None;
    }
    let mut val = 0i64;
    for &byte in b {
        if !byte.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((byte - b'0') as i64)?;
    }
    Some(val)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_iso_epoch_bytes(b: &[u8], default_tz_off: i64) -> Option<f64> {
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let y = parse_ascii_digits(&b[0..4])?;
    let mo = parse_ascii_digits(&b[5..7])? as u32;
    let d = parse_ascii_digits(&b[8..10])? as u32;
    let hh = parse_ascii_digits(&b[11..13])?;
    let mm = parse_ascii_digits(&b[14..16])?;
    let ss = parse_ascii_digits(&b[17..19])?;
    if !(1..=12).contains(&mo)
        || d < 1
        || d > days_in_month(y, mo)
        || !(0..=23).contains(&hh)
        || !(0..=59).contains(&mm)
        || !(0..=59).contains(&ss)
    {
        return None;
    }
    let mut idx = 19usize;
    let mut frac = 0.0f64;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let fs = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx > fs
            && let Ok(digits) = std::str::from_utf8(&b[fs..idx])
        {
            frac = format!("0.{digits}").parse::<f64>().unwrap_or(0.0);
        }
    }
    let mut tz_off = default_tz_off;
    if idx < b.len() {
        let rest = &b[idx..];
        if rest == b"Z" || rest == b"z" {
            tz_off = 0;
        } else if matches!(rest[0], b'+' | b'-') {
            let sign = if rest[0] == b'-' { -1 } else { 1 };
            let (th, tm) = if rest.len() == 6 && rest[3] == b':' {
                (parse_ascii_digits(&rest[1..3])?, parse_ascii_digits(&rest[4..6])?)
            } else if rest.len() == 5 {
                (parse_ascii_digits(&rest[1..3])?, parse_ascii_digits(&rest[3..5])?)
            } else {
                return None;
            };
            if !(0..=23).contains(&th) || !(0..=59).contains(&tm) {
                return None;
            }
            tz_off = sign * (th * 3600 + tm * 60);
        } else {
            return None;
        }
    }
    Some((days_from_civil(y, mo, d) * 86_400 + hh * 3600 + mm * 60 + ss - tz_off) as f64 + frac)
}

pub fn parse_iso_epoch(ts: &str) -> Option<f64> {
    parse_iso_epoch_bytes(ts.trim().as_bytes(), 0)
}

fn parse_error_log_ts(line: &str) -> Option<f64> {
    let b = line.trim().as_bytes();
    if b.len() < 21 || b[0] != b'[' || b[20] != b']' {
        return None;
    }
    // Interpret naive local timestamp in Asia/Taipei (UTC+8) when running on UTC+8 host.
    parse_iso_epoch_bytes(&b[1..20], 8 * 3600)
}

fn is_taipei_waking_hour(hour_tpe: u32) -> bool {
    let h = hour_tpe % 24;
    (10..24).contains(&h) || h < 2
}

fn round1(v: f64) -> f64 {
    let r = (v * 10.0).round() / 10.0;
    if r == 0.0 { 0.0 } else { r }
}

// ---------------------------------------------------------------------------
// File & subprocess helpers
// ---------------------------------------------------------------------------

fn run_cmd_timeout(prog: &str, args: &[&str], timeout_s: f64) -> (i32, String) {
    let mut child = match Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return (127, String::new()),
    };
    let out_h = child.stdout.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = std::io::Read::read_to_end(&mut p, &mut b);
            b
        })
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(timeout_s.max(0.2));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return (124, String::new());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(_) => break None,
        }
    };
    let out = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    (
        status.and_then(|s| s.code()).unwrap_or(1),
        String::from_utf8_lossy(&out).into_owned(),
    )
}

fn run_cmd(prog: &str, args: &[&str]) -> (i32, String) {
    run_cmd_timeout(prog, args, 10.0)
}

fn strip_ansi(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'[' {
            i += 2;
            while i < b.len() && !(b[i].is_ascii_alphabetic()) {
                i += 1;
            }
            if i < b.len() { i += 1; }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_chief_pane(sess: &str, win_idx: &str) -> bool {
    sess == "assistant" && win_idx == "1"
}

fn load_ignored_sessions(cfg_path: Option<&Path>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert("chief-popup".to_string());
    let path = cfg_path
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config/pure/patrol.json"));
    if let Ok(raw) = fs::read_to_string(&path)
        && let Ok(JsonValue::Object(obj)) = json::parse(&raw)
        && let Some(arr) = obj.get("ignored_sessions").and_then(JsonValue::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                set.insert(s.to_string());
            }
        }
    }
    set
}

fn is_ignored_session(sess: &str, win_idx: &str, ignored: &BTreeSet<String>) -> bool {
    ignored.contains(sess) || is_chief_pane(sess, win_idx)
}

fn has_spinner(s: &str) -> bool {
    s.chars().any(|c| SPINNERS.contains(&c))
}

fn classify_pane_output(text: &str) -> &'static str {
    let lines: Vec<&str> = text.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect();
    let tail = lines.iter().rev().take(8).rev().copied().collect::<Vec<_>>().join("\n");
    let work_tail = lines.iter().rev().take(16).rev().copied().collect::<Vec<_>>().join("\n");
    let last_few = lines.iter().rev().take(6).rev().copied().collect::<Vec<_>>().join("\n");
    let last_low = last_few.to_ascii_lowercase();
    let work_low = work_tail.to_ascii_lowercase();
    let tail_low = tail.to_ascii_lowercase();

    if has_spinner(&work_tail) || WORKING_MARKERS.iter().any(|m| last_low.contains(m)) {
        return "working";
    }
    if tail_low.contains("press up to edit queued message")
        && (has_spinner(text) || WORKING_MARKERS.iter().any(|m| work_low.contains(m)))
    {
        return "working";
    }
    if WAITING_MARKERS.iter().any(|m| tail_low.contains(m)) {
        return "waiting";
    }
    "idle"
}

fn extract_agy_input_box(cap: &str) -> Option<String> {
    if cap.is_empty() { return None; }
    let plain = strip_ansi(cap);
    let lines: Vec<&str> = plain.lines().map(str::trim_end).collect();
    let rule_idxs: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, ln)| {
            let t = ln.trim();
            t.chars().count() >= 20 && t.chars().all(|c| c == '─')
        })
        .map(|(i, _)| i)
        .collect();
    if rule_idxs.len() < 2 { return None; }
    let (top_i, bot_i) = (rule_idxs[rule_idxs.len() - 2], rule_idxs[rule_idxs.len() - 1]);
    if bot_i - top_i < 2 || bot_i - top_i > 25 { return None; }
    let box_lines = &lines[top_i + 1..bot_i];
    let first = box_lines.iter().map(|l| l.trim_start()).find(|l| !l.is_empty()).unwrap_or("");
    if !first.starts_with('>') { return None; }
    let mut cleaned = Vec::new();
    let mut stripped = false;
    for ln in box_lines {
        let mut s = ln.trim_start();
        if !stripped && let Some(after) = s.strip_prefix('>') {
            s = after.trim_start();
            stripped = true;
        }
        if !s.is_empty() { cleaned.push(s); }
    }
    Some(cleaned.join("\n").trim().to_string())
}

fn extract_snippet(text: &str) -> String {
    let mut cleaned = Vec::new();
    for raw in text.lines() {
        let ln = raw.trim();
        if ln.is_empty() { continue; }
        if ln.chars().all(|c| matches!(c, '─' | '━' | '═' | '-' | '=' | ' ')) { continue; }
        if matches!(ln, ">" | "❯" | "$") || ln.starts_with("? for shortcuts") || ln.starts_with("esc to cancel") {
            continue;
        }
        if ln.contains("Gemini ") && ln.contains('·') && ln.chars().count() < 60 { continue; }
        cleaned.push(ln);
    }
    let Some(s) = cleaned.last() else { return String::new(); };
    if s.chars().count() > 64 {
        format!("{}…", s.chars().take(64).collect::<String>())
    } else {
        s.to_string()
    }
}

fn build_descendant_ai_map(pane_pids: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if pane_pids.is_empty() { return map; }
    let (rc, out) = run_cmd("ps", &["-eo", "pid=,ppid=,comm=,args="]);
    if rc != 0 { return map; }
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut info: BTreeMap<String, String> = BTreeMap::new();
    for ln in out.lines() {
        let parts: Vec<&str> = ln.split_whitespace().collect();
        if parts.len() < 3 { continue; }
        let (pid, ppid, comm) = (parts[0], parts[1], parts[2]);
        children.entry(ppid.to_string()).or_default().push(pid.to_string());
        let comm_l = comm.to_ascii_lowercase();
        let mut found = "";
        if AI_CMDS.contains(&comm_l.as_str()) {
            found = comm;
        } else if parts.len() > 3 {
            let joined = parts[3..].join(" ");
            for tok in joined.split_whitespace() {
                let base = Path::new(tok).file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
                if AI_CMDS.contains(&base.as_str()) && base != "agy-safe" {
                    found = AI_CMDS.iter().copied().find(|&c| c == base).unwrap_or("");
                    break;
                }
            }
        }
        if !found.is_empty() {
            info.insert(pid.to_string(), found.to_string());
        }
    }
    for root in pane_pids {
        let mut stack = vec![root.clone()];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur.clone()) { continue; }
            if let Some(cli) = info.get(&cur) {
                map.insert(root.clone(), cli.clone());
                break;
            }
            if let Some(kids) = children.get(&cur) {
                for k in kids { stack.push(k.clone()); }
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Config-driven repos list (zero private repo names in git!)
// ---------------------------------------------------------------------------

pub fn load_patrol_repos(override_path: Option<&Path>) -> Vec<(String, PathBuf)> {
    let default_cfg = home_dir().join(".config/pure/patrol.json");
    let env_cfg = env::var("PATROL_REPOS_FILE").ok().map(|s| expand_tilde(&s));
    let cfg_path = override_path.or(env_cfg.as_deref()).unwrap_or(&default_cfg);
    if let Ok(raw) = fs::read_to_string(cfg_path)
        && let Ok(JsonValue::Object(obj)) = json::parse(&raw)
        && let Some(arr) = obj.get("repos").and_then(JsonValue::as_array)
    {
        let mut repos = Vec::new();
        for item in arr {
            if let Some(ro) = item.as_object()
                && let (Some(name), Some(path)) = (
                    ro.get("name").and_then(JsonValue::as_str),
                    ro.get("path").and_then(JsonValue::as_str),
                )
                && !name.trim().is_empty()
                && !path.trim().is_empty()
            {
                repos.push((name.trim().to_string(), expand_tilde(path)));
            }
        }
        if !repos.is_empty() {
            return repos;
        }
    }
    let pure_repo = env::var("PURE_REPO")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|| home_dir().join("pure"));
    vec![("pure".to_string(), pure_repo)]
}

#[derive(Debug, Clone)]
pub struct RepoStatus {
    pub name: String,
    pub path: PathBuf,
    pub dirty: usize,
    pub unpushed: usize,
}

fn check_repo_status(name: &str, path: &Path) -> Option<RepoStatus> {
    if !path.is_dir() { return None; }
    let ps = path.to_string_lossy().into_owned();
    let (_, out_st) = run_cmd("git", &["-C", &ps, "status", "--porcelain"]);
    let dirty = out_st
        .lines()
        .map(str::trim)
        .filter(|ln| {
            if ln.is_empty() {
                return false;
            }
            if let Some(rest) = ln.strip_prefix("?? ") {
                let tail = rest.trim_end_matches('/');
                if tail == "__pycache__" || tail.ends_with("/__pycache__") {
                    return false;
                }
            }
            true
        })
        .count();
    let (rc_u, out_u) = run_cmd("git", &["-C", &ps, "rev-list", "--count", "@{u}..HEAD"]);
    let unpushed = if rc_u == 0 { out_u.trim().parse::<usize>().unwrap_or(0) } else { 0 };
    let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Some(RepoStatus { name: name.to_string(), path: real, dirty, unpushed })
}

fn filter_recent_error_lines(lines: &[String], now: f64, max_age_s: f64) -> Vec<String> {
    let mut out = Vec::new();
    for raw in lines {
        let s = raw.trim();
        if s.is_empty() || s.contains("[tmux-hook] command-error in ") {
            continue;
        }
        if let Some(ts) = parse_error_log_ts(s)
            && (max_age_s <= 0.0 || (now - ts) <= max_age_s)
        {
            out.push(s.to_string());
        }
    }
    out
}

fn latest_unresolved_worker_reports(inbox_path: &Path, now: f64) -> BTreeMap<String, BTreeMap<String, JsonValue>> {
    let Ok(raw) = fs::read_to_string(inbox_path) else { return BTreeMap::new(); };
    let mut latest: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
    for ln in raw.lines() {
        let s = ln.trim();
        if s.is_empty() { continue; }
        if let Ok(JsonValue::Object(rec)) = json::parse(s)
            && let Some(pid) = rec.get("pane_id").and_then(JsonValue::as_str).map(str::trim).filter(|p| !p.is_empty())
        {
            latest.insert(pid.to_string(), rec);
        }
    }
    let mut out = BTreeMap::new();
    for (pid, rec) in latest {
        let st = rec.get("status").and_then(JsonValue::as_str).unwrap_or("").trim().to_ascii_lowercase();
        let ts = rec.get("ts").and_then(JsonValue::as_f64).unwrap_or(0.0);
        if matches!(st.as_str(), "blocked" | "need_input") && (now - ts) <= UNRESOLVED_REPORT_MAX_AGE_SEC {
            out.insert(pid, rec);
        }
    }
    out
}

pub fn compute_patrol_fingerprint(issues: &[JsonValue]) -> String {
    if issues.is_empty() { return String::new(); }
    let mut norm: Vec<String> = Vec::with_capacity(issues.len());
    for it in issues {
        let Some(o) = it.as_object() else {
            let mut m = BTreeMap::new();
            m.insert("raw".to_string(), JsonValue::String(to_json_compact(it)));
            norm.push(to_json_compact(&JsonValue::Object(m)));
            continue;
        };
        let kind = o.get("kind").and_then(JsonValue::as_str).unwrap_or("");
        let mut m = BTreeMap::new();
        match kind {
            "errors_log" => {
                let last_s = o.get("last").and_then(JsonValue::as_str).unwrap_or("").trim();
                let count = o.get("count").and_then(JsonValue::as_f64).unwrap_or(0.0);
                m.insert("count".to_string(), JsonValue::Number(count));
                m.insert("kind".to_string(), JsonValue::String("errors_log".to_string()));
                m.insert("last_sha1".to_string(), JsonValue::String(sha1_hex(last_s.as_bytes())));
            }
            "worker_waiting" | "worker_report" | "stuck_paste" => {
                m.insert("detail".to_string(), JsonValue::String(o.get("detail").and_then(JsonValue::as_str).unwrap_or("").trim().to_string()));
                m.insert("kind".to_string(), JsonValue::String(kind.to_string()));
                m.insert("status".to_string(), JsonValue::String(o.get("status").and_then(JsonValue::as_str).unwrap_or("").to_string()));
                m.insert("target".to_string(), JsonValue::String(o.get("target").and_then(JsonValue::as_str).unwrap_or("").to_string()));
            }
            "repo_unclean" => {
                m.insert("dirty".to_string(), JsonValue::Number(o.get("dirty").and_then(JsonValue::as_f64).unwrap_or(0.0)));
                m.insert("kind".to_string(), JsonValue::String("repo_unclean".to_string()));
                m.insert("repo".to_string(), JsonValue::String(o.get("repo").and_then(JsonValue::as_str).unwrap_or("").to_string()));
                m.insert("unpushed".to_string(), JsonValue::Number(o.get("unpushed").and_then(JsonValue::as_f64).unwrap_or(0.0)));
            }
            "discord_unhealthy" | "service_down" => {
                let mut reasons: Vec<String> = o.get("reasons").and_then(JsonValue::as_array)
                    .map(|a| a.iter().filter_map(JsonValue::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                reasons.sort();
                m.insert("kind".to_string(), JsonValue::String(kind.to_string()));
                m.insert("reasons".to_string(), JsonValue::Array(reasons.into_iter().map(JsonValue::String).collect()));
                m.insert("service".to_string(), JsonValue::String(o.get("service").and_then(JsonValue::as_str).unwrap_or("").to_string()));
                m.insert("state".to_string(), JsonValue::String(o.get("state").and_then(JsonValue::as_str).unwrap_or("").to_string()));
            }
            "unlogged_owner_task" => {
                let mut ids: Vec<String> = o.get("msg_ids").and_then(JsonValue::as_array)
                    .map(|a| a.iter().filter_map(JsonValue::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                ids.sort();
                m.insert("kind".to_string(), JsonValue::String("unlogged_owner_task".to_string()));
                m.insert("msg_ids".to_string(), JsonValue::Array(ids.into_iter().map(JsonValue::String).collect()));
            }
            _ => {
                for (k, v) in o { m.insert(k.clone(), v.clone()); }
            }
        }
        norm.push(to_json_compact(&JsonValue::Object(m)));
    }
    norm.sort();
    sha1_hex(format!("[{}]", norm.join(",")).as_bytes())
}

// ---------------------------------------------------------------------------
// unlogged owner task detection (heuristic filter)
// ---------------------------------------------------------------------------

const TRIVIAL_ACKS: &[&str] = &[
    "好", "好的", "好喔", "好哦", "好啊", "ok", "okay", "k", "kk",
    "對", "對啊", "對呀", "嗯", "嗯嗯", "是", "是的", "收到", "了解",
    "知道了", "謝謝", "感謝", "補", "做", "yes", "no", "y", "n",
    "lol", "haha", "哈", "哈哈", "哈哈哈", "早", "早安", "午安",
    "晚安", "掰掰", "拜拜", "讚", "讚啦", "棒", "不錯", "可以",
    "行", "沒事", "算了",
    // Short object-less follow-up approvals (actual task lives in prior msg)
    "好你去做", "你去做", "去做吧", "去做", "你去做好所有事情", "好去",
    "行你去做", "好啊你去做", "好啊去做", "對你去做",
];

const ZH_ACTION_KEYWORDS: &[&str] = &[
    "去做", "去修", "去查", "去改", "去刪", "去清", "去建", "幫我",
    "記得", "做完", "進度", "檢查", "確認", "處理", "修復", "修好",
    "重寫", "重做", "整理", "清理", "清掉", "刪掉", "移除", "關掉",
    "關閉", "開啟", "打開", "啟用", "停用", "升級", "更新", "同步",
    "部署", "發布", "發佈", "補上", "補齊", "加上", "加進", "改成",
    "改掉", "調整", "優化", "重啟", "備份", "恢復", "還原", "測試",
    "驗證", "追蹤", "評估", "盤點", "查一下", "看一下", "改一下",
    "修一下", "做一下", "弄一下", "搞一下", "怎麼辦", "要怎麼",
    "有沒有", "要不要", "為什麼", "哪邊", "哪裡", "幾點", "多少",
];

const ZH_BA_VERBS: &[&str] = &[
    "關", "開", "刪", "清", "改", "修", "移", "拿掉", "加", "放",
    "停", "起", "推", "拉", "換", "切", "接", "寫", "補",
];

const EN_ACTION_WORDS: &[&str] = &[
    "fix", "build", "check", "clean", "cleanup", "remove", "delete",
    "disable", "enable", "add", "update", "sync", "deploy", "restart",
    "backup", "restore", "audit", "verify", "test", "refactor", "migrate",
    "investigate", "debug", "track", "remember", "todo", "please",
];

fn has_ascii_word(lower: &str, word: &str) -> bool {
    let bytes = lower.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > bytes.len() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = lower[start..].find(word) {
        let pos = start + rel;
        let end = pos + wb.len();
        let left_ok = pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let right_ok = end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            return true;
        }
        start = pos + lower[pos..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn strip_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("http://").into_iter().chain(rest.find("https://")).min() {
        out.push_str(&rest[..pos]);
        out.push(' ');
        let after = &rest[pos..];
        let mut end = after.len();
        for (idx, ch) in after.char_indices() {
            if ch.is_whitespace() || !ch.is_ascii() || matches!(ch, ')' | ']' | '>' | '"' | '\'') {
                end = idx;
                break;
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Heuristic filter classifying whether an owner Discord message looks like an
/// actionable request/task rather than a short ack, bare URL, or casual chatter.
/// Explicitly heuristic: may miss terse imperatives or flag non-task questions.
pub fn is_likely_actionable_owner_msg(content: &str) -> bool {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Skip UI button/select/modal interaction echoes.
    if trimmed.starts_with("[Button:") || trimmed.starts_with("[Select:") || trimmed.starts_with("[Modal:") {
        return false;
    }
    // Strip URL tokens first so bare URLs (without surrounding action text) do NOT trigger.
    let without_urls = strip_urls(trimmed);
    let stripped = without_urls.split_whitespace().collect::<Vec<_>>().join(" ");
    let core = stripped
        .trim_matches(|c: char| matches!(c, '!' | '！' | '?' | '？' | '。' | '.' | ',' | '，' | '~' | '～' | ' ' | '\t'))
        .trim();
    if core.is_empty() {
        return false;
    }
    let low = core.to_ascii_lowercase();
    if TRIVIAL_ACKS.contains(&low.as_str()) {
        return false;
    }
    if ZH_ACTION_KEYWORDS.iter().any(|kw| core.contains(kw)) {
        return true;
    }
    if let Some(pos) = core.find('把') {
        let after = &core[pos + '把'.len_utf8()..];
        if ZH_BA_VERBS.iter().any(|v| after.contains(v)) {
            return true;
        }
    }
    if EN_ACTION_WORDS.iter().any(|w| has_ascii_word(&low, w)) {
        return true;
    }
    // Longer question sentences (>= 6 chars ending with ? / ？).
    (stripped.ends_with('?') || stripped.ends_with('？')) && core.chars().count() >= 6
}

#[derive(Debug, Clone, Default)]
pub struct UnloggedFilterConfig {
    pub ignore_before: Option<f64>,
    pub ignored_msg_ids: BTreeSet<String>,
}

/// Loads optional `unlogged_ignore_before` (ISO-8601 or epoch) and `ignored_msg_ids`
/// from `patrol.json` so resolved history does not loop indefinitely.
pub fn load_unlogged_filter_config(cfg_path: Option<&Path>) -> UnloggedFilterConfig {
    let mut cfg = UnloggedFilterConfig::default();
    let path = cfg_path
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config/pure/patrol.json"));
    let Ok(raw) = fs::read_to_string(&path) else {
        return cfg;
    };
    let Ok(JsonValue::Object(obj)) = json::parse(&raw) else {
        return cfg;
    };
    if let Some(v) = obj.get("unlogged_ignore_before") {
        cfg.ignore_before = match v {
            JsonValue::String(st) => parse_iso_epoch(st).or_else(|| st.trim().parse::<f64>().ok()),
            JsonValue::Number(n) => Some(*n),
            _ => None,
        }
        .filter(|t| t.is_finite() && *t > 0.0);
    }
    if let Some(arr) = obj.get("ignored_msg_ids").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(s) = item.as_str().and_then(normalize_src_msg_id) {
                cfg.ignored_msg_ids.insert(s);
            }
        }
    }
    cfg
}

/// Normalizes a source/Discord message ID by trimming whitespace, stripping a
/// single optional leading `discord:` prefix (case-insensitive), and enforcing
/// `[A-Za-z0-9._-]{1,80}` with zero secrets or private/CGNAT IPv4s (3-way parity
/// with `pure-tasks.py` and `pure-fsm`).
pub fn normalize_src_msg_id(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"discord:") {
        s = s[8..].trim();
    }
    let valid_chars = (1..=80).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_chars || redact_secrets(s) != s {
        return None;
    }
    Some(s.to_string())
}

/// Bounded regular-file reader refusing symlinks and FIFOs/non-regular files
/// (`O_NOFOLLOW | O_NONBLOCK` on Unix, capped at `max_bytes`).
fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat failed: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("refusing symlink or non-regular file".to_string());
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| format!("open failed: {e}"))?;
    let fmeta = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
    if !fmeta.is_file() {
        return Err("refusing non-regular file".to_string());
    }
    if fmeta.len() > max_bytes {
        return Err(format!("file exceeds max size ({max_bytes} bytes)"));
    }
    let mut buf = Vec::new();
    let mut limited = std::io::Read::take(file, max_bytes.saturating_add(1));
    std::io::Read::read_to_end(&mut limited, &mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("file exceeds max size ({max_bytes} bytes)"));
    }
    String::from_utf8(buf).map_err(|_| "invalid UTF-8".to_string())
}

/// Parses all normalized message IDs referenced via `src_msg` (single or comma-separated)
/// and `src_msgs` (JSON string array) across all `add`/`set`/`link_msg` events in JSONL content,
/// enforcing the `MAX_SRC_MSGS` per-event cap.
pub fn parse_logged_src_msgs_str(raw: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for ln in raw.lines() {
        let s = ln.trim();
        if s.is_empty() {
            continue;
        }
        let Ok(JsonValue::Object(rec)) = json::parse(s) else {
            continue;
        };
        let mut event_ids: BTreeSet<String> = BTreeSet::new();
        if let Some(src) = rec.get("src_msg").and_then(JsonValue::as_str) {
            for part in src.split(',') {
                if event_ids.len() >= MAX_SRC_MSGS {
                    break;
                }
                if let Some(mid) = normalize_src_msg_id(part) {
                    event_ids.insert(mid);
                }
            }
        }
        if let Some(arr) = rec.get("src_msgs").and_then(JsonValue::as_array) {
            for item in arr {
                if event_ids.len() >= MAX_SRC_MSGS {
                    break;
                }
                if let Some(raw_id) = item.as_str()
                    && let Some(mid) = normalize_src_msg_id(raw_id)
                {
                    event_ids.insert(mid);
                }
            }
        }
        set.extend(event_ids);
    }
    set
}

/// Reads all `src_msg` and `src_msgs` IDs referenced in any event of `tasks.jsonl`
/// (`add`, `set`, `link_msg`, across any status including `done`/`dropped`).
/// Refuses symlinks, FIFOs, and files exceeding `MAX_PATROL_FILE_BYTES`.
pub fn load_logged_src_msgs(tasks_path: &Path) -> BTreeSet<String> {
    let Ok(raw) = read_regular_file_bounded(tasks_path, MAX_PATROL_FILE_BYTES) else {
        return BTreeSet::new();
    };
    parse_logged_src_msgs_str(&raw)
}

#[derive(Debug, Clone)]
pub struct UnloggedTaskFinding {
    pub msg_id: String,
    pub ts: String,
    pub age_min: f64,
    pub preview: String,
}

/// Checks recent owner messages in `inbox_path` (`min_age_min <= age <= max_age_hours`)
/// that pass `is_likely_actionable_owner_msg` and have no matching `src_msg` in `tasks_path`.
pub fn check_unlogged_owner_tasks(
    inbox_path: &Path,
    tasks_path: &Path,
    now: f64,
    min_age_min: f64,
    max_age_hours: f64,
) -> Vec<UnloggedTaskFinding> {
    check_unlogged_owner_tasks_with_config(
        inbox_path,
        tasks_path,
        now,
        min_age_min,
        max_age_hours,
        &UnloggedFilterConfig::default(),
    )
}

/// Same as `check_unlogged_owner_tasks` but also honors `unlogged_ignore_before`
/// watermark and explicit `ignored_msg_ids` from `patrol.json`.
pub fn check_unlogged_owner_tasks_with_config(
    inbox_path: &Path,
    tasks_path: &Path,
    now: f64,
    min_age_min: f64,
    max_age_hours: f64,
    filter: &UnloggedFilterConfig,
) -> Vec<UnloggedTaskFinding> {
    let Ok(raw) = read_regular_file_bounded(inbox_path, MAX_PATROL_FILE_BYTES) else {
        return Vec::new();
    };
    let logged = load_logged_src_msgs(tasks_path);
    let min_age_s = min_age_min.max(0.0) * 60.0;
    let max_age_s = max_age_hours.max(0.0) * 3600.0;
    let mut findings: Vec<(f64, UnloggedTaskFinding)> = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for ln in raw.lines() {
        let s = ln.trim();
        if s.is_empty() {
            continue;
        }
        let Ok(JsonValue::Object(rec)) = json::parse(s) else {
            continue;
        };
        let Some(msg_id) = rec
            .get("id")
            .and_then(JsonValue::as_str)
            .and_then(normalize_src_msg_id)
        else {
            continue;
        };
        if !seen_ids.insert(msg_id.clone())
            || logged.contains(&msg_id)
            || filter.ignored_msg_ids.contains(&msg_id)
        {
            continue;
        }
        let ts_str = rec.get("ts").and_then(JsonValue::as_str).unwrap_or("");
        let ep = rec.get("ts").and_then(|v| match v {
            JsonValue::String(st) => parse_iso_epoch(st).or_else(|| st.trim().parse::<f64>().ok()),
            JsonValue::Number(n) => Some(*n),
            _ => None,
        });
        let Some(msg_ep) = ep.filter(|t| t.is_finite() && *t > 0.0) else {
            continue;
        };
        if filter.ignore_before.is_some_and(|wm| msg_ep <= wm) {
            continue;
        }
        let age_s = now - msg_ep;
        if age_s < min_age_s || (max_age_s > 0.0 && age_s > max_age_s) {
            continue;
        }
        let content = rec.get("content").and_then(JsonValue::as_str).unwrap_or("");
        if !is_likely_actionable_owner_msg(content) {
            continue;
        }
        let preview: String = content.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(80).collect();
        findings.push((
            msg_ep,
            UnloggedTaskFinding {
                msg_id,
                ts: ts_str.to_string(),
                age_min: round1((age_s / 60.0).max(0.0)),
                preview,
            },
        ));
    }
    // Sort newest-first so capped alerts always surface the latest unlogged asks.
    findings.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| b.1.msg_id.cmp(&a.1.msg_id)));
    findings.into_iter().map(|(_, f)| f).collect()
}

pub fn format_unlogged_tasks_json(findings: &[UnloggedTaskFinding], min_age_min: f64, max_age_hours: f64) -> JsonValue {
    let items: Vec<JsonValue> = findings
        .iter()
        .map(|f| {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), JsonValue::String(f.msg_id.clone()));
            m.insert("ts".to_string(), JsonValue::String(f.ts.clone()));
            m.insert("age_min".to_string(), JsonValue::Number(f.age_min));
            m.insert("preview".to_string(), JsonValue::String(f.preview.clone()));
            JsonValue::Object(m)
        })
        .collect();
    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(findings.is_empty()));
    out.insert("heuristic".to_string(), JsonValue::Bool(true));
    out.insert("min_age_min".to_string(), JsonValue::Number(min_age_min));
    out.insert("max_age_hours".to_string(), JsonValue::Number(max_age_hours));
    out.insert("count".to_string(), JsonValue::Number(findings.len() as f64));
    out.insert("unlogged".to_string(), JsonValue::Array(items));
    JsonValue::Object(out)
}

// ---------------------------------------------------------------------------
// patrol-check
// ---------------------------------------------------------------------------

pub struct PatrolOptions {
    pub events_file: PathBuf,
    pub events_cursor: PathBuf,
    pub state_file: PathBuf,
    pub error_log: PathBuf,
    pub repos_file: Option<PathBuf>,
    pub inbox_file: Option<PathBuf>,
    pub tasks_file: Option<PathBuf>,
    pub cooldown_s: Option<f64>,
    pub no_write: bool,
}

pub fn run_patrol_check(opts: &PatrolOptions) -> (i32, JsonValue) {
    let now = now_ts();
    let fmt = "#{pane_id}\t#{session_name}\t#{window_index}\t#{window_name}\t#{pane_current_command}\t#{pane_current_path}\t#{pane_title}\t#{pane_pid}";
    let (rc_t, out_t) = run_cmd("tmux", &["list-panes", "-a", "-F", fmt]);
    let mut rows = Vec::new();
    let mut pane_pids = Vec::new();
    if rc_t == 0 {
        for ln in out_t.lines() {
            let parts: Vec<&str> = ln.split('\t').collect();
            if parts.len() < 8 { continue; }
            if parts[1] == "chief-popup" { continue; }
            rows.push((
                parts[0].to_string(),
                parts[1].to_string(),
                parts[2].to_string(),
                parts[3].to_string(),
                parts[4].to_string(),
                parts[5].to_string(),
                parts[6].to_string(),
                parts[7].to_string(),
            ));
            if !parts[7].is_empty() { pane_pids.push(parts[7].to_string()); }
        }
    }
    let desc_map = build_descendant_ai_map(&pane_pids);
    let unresolved = latest_unresolved_worker_reports(&default_inbox_log(), now);
    let ignored_sessions = load_ignored_sessions(opts.repos_file.as_deref());
    let mut working_paths = Vec::new();
    let mut issues: Vec<JsonValue> = Vec::new();

    for (pane_id, sess, widx, wname, cmd, ppath, _title, ppid) in rows {
        let cmd_l = cmd.trim().to_ascii_lowercase();
        let has_desc = desc_map.contains_key(&ppid);
        if !(AI_CMDS.contains(&cmd_l.as_str()) || has_desc) { continue; }
        let (rc_c, cap) = run_cmd("tmux", &["capture-pane", "-p", "-J", "-t", &pane_id, "-S", "-25"]);
        if rc_c != 0 { continue; }
        if !AI_CMDS.contains(&cmd_l.as_str()) && !has_desc
            && !AI_CHROME_MARKERS.iter().any(|m| cap.to_ascii_lowercase().contains(m))
        {
            continue;
        }
        let st = classify_pane_output(&cap);
        if st == "working" && !ppath.is_empty() {
            working_paths.push(fs::canonicalize(&ppath).unwrap_or_else(|_| PathBuf::from(&ppath)));
        }
        if is_ignored_session(&sess, &widx, &ignored_sessions) { continue; }
        let wlabel = if !wname.is_empty() { format!("{sess}:{wname}") } else { format!("{sess}:{widx}") };
        if st == "waiting" {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("worker_waiting".to_string()));
            m.insert("target".to_string(), JsonValue::String(wlabel.clone()));
            m.insert("window".to_string(), JsonValue::String(wlabel.clone()));
            let snip = extract_snippet(&cap);
            m.insert("detail".to_string(), JsonValue::String(if snip.is_empty() { "waiting for approval".to_string() } else { snip }));
            issues.push(JsonValue::Object(m));
        } else if let Some(rep) = unresolved.get(&pane_id) && st != "working" {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("worker_report".to_string()));
            m.insert("target".to_string(), JsonValue::String(wlabel.clone()));
            m.insert("window".to_string(), JsonValue::String(wlabel.clone()));
            m.insert("status".to_string(), JsonValue::String(rep.get("status").and_then(JsonValue::as_str).unwrap_or("blocked").to_string()));
            let sum: String = rep.get("summary").and_then(JsonValue::as_str).unwrap_or("").chars().take(100).collect();
            m.insert("detail".to_string(), JsonValue::String(sum));
            issues.push(JsonValue::Object(m));
        }
        if matches!(st, "idle" | "done")
            && let Some(b) = extract_agy_input_box(&cap)
            && b.contains("[Pasted")
        {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("stuck_paste".to_string()));
            m.insert("target".to_string(), JsonValue::String(wlabel.clone()));
            m.insert("window".to_string(), JsonValue::String(wlabel));
            m.insert("detail".to_string(), JsonValue::String(b.chars().take(100).collect()));
            issues.push(JsonValue::Object(m));
        }
    }

    // errors.log recency check
    if opts.error_log.is_file()
        && let Ok(raw) = fs::read_to_string(&opts.error_log)
    {
        let lines: Vec<String> = raw.lines().map(str::to_string).collect();
        let clean = filter_recent_error_lines(&lines, now, PATROL_ERROR_MAX_AGE_SEC);
        if !clean.is_empty() {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("errors_log".to_string()));
            m.insert("count".to_string(), JsonValue::Number(clean.len() as f64));
            let last: String = clean.last().unwrap().chars().take(140).collect();
            m.insert("last".to_string(), JsonValue::String(last));
            issues.push(JsonValue::Object(m));
        }
    }

    // Discord bridge health
    let pure_discord = home_dir().join(".local/bin/pure-discord");
    let mut discord_ok = None;
    if pure_discord.is_file() {
        let ds = pure_discord.to_string_lossy().into_owned();
        let (_, out_d) = run_cmd(&ds, &["health", "--json"]);
        if let Ok(JsonValue::Object(obj)) = json::parse(out_d.trim()) {
            let ok = obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            let st = obj.get("state").and_then(JsonValue::as_str).unwrap_or("unknown").to_string();
            let reasons: Vec<JsonValue> = obj.get("reasons").and_then(JsonValue::as_array)
                .map(|a| a.iter().take(5).cloned().collect())
                .unwrap_or_default();
            discord_ok = Some((ok, st, reasons));
        }
    }
    match discord_ok {
        Some((true, _, _)) => {}
        Some((false, st, reasons)) => {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("discord_unhealthy".to_string()));
            m.insert("service".to_string(), JsonValue::String("chief-discord.service".to_string()));
            m.insert("state".to_string(), JsonValue::String(st));
            m.insert("reasons".to_string(), JsonValue::Array(reasons));
            issues.push(JsonValue::Object(m));
        }
        None => {
            let (_, out_s) = run_cmd("systemctl", &["--user", "is-active", "chief-discord.service"]);
            let ds = out_s.trim();
            if ds != "active" {
                let mut m = BTreeMap::new();
                m.insert("kind".to_string(), JsonValue::String("service_down".to_string()));
                m.insert("service".to_string(), JsonValue::String("chief-discord.service".to_string()));
                m.insert("state".to_string(), JsonValue::String(if ds.is_empty() { "unknown".to_string() } else { ds.to_string() }));
                issues.push(JsonValue::Object(m));
            }
        }
    }

    // Repo cleanliness
    for (rname, rpath) in load_patrol_repos(opts.repos_file.as_deref()) {
        let Some(rs) = check_repo_status(&rname, &rpath) else { continue };
        if rs.dirty == 0 && rs.unpushed == 0 { continue; }
        let busy = working_paths.iter().any(|wp| wp == &rs.path || wp.starts_with(&rs.path));
        if !busy {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("repo_unclean".to_string()));
            m.insert("repo".to_string(), JsonValue::String(rs.name));
            m.insert("dirty".to_string(), JsonValue::Number(rs.dirty as f64));
            m.insert("unpushed".to_string(), JsonValue::Number(rs.unpushed as f64));
            issues.push(JsonValue::Object(m));
        }
    }

    // Unlogged actionable owner asks (heuristic filter against tasks.jsonl src_msg + patrol.json watermark/ignores)
    let inbox_p = opts.inbox_file.clone().unwrap_or_else(default_discord_inbox);
    let tasks_p = opts.tasks_file.clone().unwrap_or_else(default_tasks_ledger);
    let unlogged_cfg = load_unlogged_filter_config(opts.repos_file.as_deref());
    let unlogged = check_unlogged_owner_tasks_with_config(
        &inbox_p,
        &tasks_p,
        now,
        UNLOGGED_MIN_AGE_MIN_DEFAULT,
        UNLOGGED_MAX_AGE_HOURS_DEFAULT,
        &unlogged_cfg,
    );
    if !unlogged.is_empty() {
        let mut m = BTreeMap::new();
        m.insert("kind".to_string(), JsonValue::String("unlogged_owner_task".to_string()));
        m.insert("heuristic".to_string(), JsonValue::Bool(true));
        m.insert("count".to_string(), JsonValue::Number(unlogged.len() as f64));
        m.insert(
            "msg_ids".to_string(),
            JsonValue::Array(unlogged.iter().take(10).map(|u| JsonValue::String(u.msg_id.clone())).collect()),
        );
        m.insert(
            "samples".to_string(),
            JsonValue::Array(
                unlogged
                    .iter()
                    .take(5)
                    .map(|u| JsonValue::String(format!("{} ({}m): {}", u.msg_id, u.age_min, u.preview)))
                    .collect(),
            ),
        );
        issues.push(JsonValue::Object(m));
    }

    if issues.is_empty() {
        let mut state_write_err: Option<String> = None;
        if !opts.no_write && opts.state_file.is_file()
            && let Err(err) = write_atomic_private(&opts.state_file, br#"{"sig":"","ts":0}"#)
        {
            let redacted = redact_secrets(&err.to_string());
            eprintln!(
                "WARN: pure-patrol failed clearing state {}: {redacted}",
                opts.state_file.display()
            );
            state_write_err = Some(redacted);
        }
        let mut out = BTreeMap::new();
        out.insert("ok".to_string(), JsonValue::Bool(true));
        if let Some(err) = state_write_err {
            out.insert("state_write_error".to_string(), JsonValue::String(err));
        }
        out.insert("issues".to_string(), JsonValue::Array(Vec::new()));
        return (0, JsonValue::Object(out));
    }

    let sig = compute_patrol_fingerprint(&issues);
    let (prev_sig, prev_ts) = fs::read_to_string(&opts.state_file)
        .ok()
        .and_then(|r| json::parse(&r).ok())
        .and_then(|v| {
            let o = v.as_object()?;
            Some((
                o.get("sig").and_then(JsonValue::as_str).unwrap_or("").to_string(),
                o.get("ts").and_then(JsonValue::as_f64).unwrap_or(0.0),
            ))
        })
        .unwrap_or_default();

    if sig == prev_sig && opts.cooldown_s.is_none_or(|cd| (now - prev_ts) < cd) {
        let mut out = BTreeMap::new();
        out.insert("ok".to_string(), JsonValue::Bool(false));
        out.insert("emitted".to_string(), JsonValue::Bool(false));
        out.insert("deduped".to_string(), JsonValue::Bool(true));
        out.insert("fingerprint".to_string(), JsonValue::String(sig));
        out.insert("issues".to_string(), JsonValue::Array(issues));
        return (0, JsonValue::Object(out));
    }

    let (ts_iso, _) = format_taipei_iso(now);
    let epoch_i64 = now as i64;
    let event_id = format_patrol_event_id(&sig, epoch_i64);
    let mut write_err: Option<String> = None;
    let mut state_write_err: Option<String> = None;
    if !opts.no_write {
        let mut ev = BTreeMap::new();
        ev.insert("event".to_string(), JsonValue::String("PATROL_ALERT".to_string()));
        ev.insert("event_id".to_string(), JsonValue::String(event_id.clone()));
        ev.insert("ts".to_string(), JsonValue::String(ts_iso));
        ev.insert("epoch".to_string(), JsonValue::Number(epoch_i64 as f64));
        ev.insert("fingerprint".to_string(), JsonValue::String(sig.clone()));
        ev.insert("issues".to_string(), JsonValue::Array(issues.clone()));
        match append_chief_event(&opts.events_file, &JsonValue::Object(ev)) {
            Ok(()) => {
                let mut st = BTreeMap::new();
                st.insert("sig".to_string(), JsonValue::String(sig));
                st.insert("ts".to_string(), JsonValue::Number(now));
                if let Err(err) =
                    write_atomic_private(&opts.state_file, to_json_compact(&JsonValue::Object(st)).as_bytes())
                {
                    let redacted = redact_secrets(&err.to_string());
                    eprintln!(
                        "WARN: pure-patrol failed writing state {}: {redacted}",
                        opts.state_file.display()
                    );
                    state_write_err = Some(redacted);
                }
            }
            Err(err) => {
                eprintln!(
                    "pure-patrol: failed appending PATROL_ALERT to {}: {err}",
                    opts.events_file.display()
                );
                write_err = Some(err);
            }
        }
    }

    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(false));
    out.insert("emitted".to_string(), JsonValue::Bool(!opts.no_write && write_err.is_none()));
    if let Some(err) = write_err {
        out.insert("error".to_string(), JsonValue::String(err));
    }
    if let Some(err) = state_write_err {
        out.insert("state_write_error".to_string(), JsonValue::String(err));
    }
    out.insert("event_id".to_string(), JsonValue::String(event_id));
    out.insert("issues".to_string(), JsonValue::Array(issues));
    (0, JsonValue::Object(out))
}

// ---------------------------------------------------------------------------
// proactive-pulse
// ---------------------------------------------------------------------------

fn read_discord_last_timestamps(history_path: &Path) -> (Option<f64>, Option<f64>) {
    let Ok(raw) = fs::read_to_string(history_path) else { return (None, None); };
    let mut last_human: Option<f64> = None;
    let mut last_bot: Option<f64> = None;
    for ln in raw.lines() {
        let s = ln.trim();
        if s.is_empty() { continue; }
        let Ok(JsonValue::Object(rec)) = json::parse(s) else { continue };
        let Some(ep) = rec.get("ts").and_then(JsonValue::as_str).and_then(parse_iso_epoch) else { continue };
        let is_bot = rec.get("is_bot").and_then(JsonValue::as_bool).unwrap_or(false)
            || rec.get("is_webhook").and_then(JsonValue::as_bool).unwrap_or(false);
        if is_bot {
            if last_bot.is_none_or(|b| ep > b) { last_bot = Some(ep); }
        } else if last_human.is_none_or(|h| ep > h) {
            last_human = Some(ep);
        }
    }
    (last_human, last_bot)
}

fn read_inbox_last_human_ts(inbox_path: &Path) -> Option<f64> {
    let Ok(raw) = fs::read_to_string(inbox_path) else { return None; };
    let mut latest: Option<f64> = None;
    for ln in raw.lines() {
        let s = ln.trim();
        if s.is_empty() { continue; }
        let Ok(JsonValue::Object(rec)) = json::parse(s) else { continue };
        let ep = rec.get("ts").and_then(|v| match v {
            JsonValue::String(st) => parse_iso_epoch(st).or_else(|| st.trim().parse::<f64>().ok()),
            JsonValue::Number(n) => Some(*n),
            _ => None,
        });
        if let Some(t) = ep
            && t.is_finite()
            && t > 0.0
            && latest.is_none_or(|cur| t > cur)
        {
            latest = Some(t);
        }
    }
    latest
}

fn read_typing_stop_bot_ts(path: &Path) -> Option<f64> {
    let raw = fs::read_to_string(path).ok()?;
    let val = raw.trim().parse::<f64>().ok()?;
    if val.is_finite() && val > 0.0 {
        Some(val)
    } else {
        None
    }
}

/// Checks whether Discord activity timestamps are fresh enough to emit a proactive pulse.
/// Returns `Err("stale_history_source")` when `history.jsonl` is stale (>24h) and no live
/// `inbox.jsonl` / `typing-stop.ts` activity is available, or when `history.jsonl` lags live
/// `inbox.jsonl` by >1h with no live bot-send timestamp (`typing-stop.ts`).
pub fn check_pulse_source_freshness(
    now: f64,
    hist_human: Option<f64>,
    hist_bot: Option<f64>,
    live_inbox_human: Option<f64>,
    live_bot_ts: Option<f64>,
) -> Result<(), &'static str> {
    let latest_hist = match (hist_human, hist_bot) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let latest_live = match (live_inbox_human, live_bot_ts) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    // Case 1: No live source at all and history.jsonl is missing or older than 24h.
    if latest_live.is_none() {
        match latest_hist {
            Some(ht) if (now - ht) <= PULSE_MAX_SOURCE_AGE_SEC => return Ok(()),
            _ => return Err("stale_history_source"),
        }
    }
    // Case 2: Live inbox is >1h newer than history.jsonl and we have no live bot send timestamp.
    if let Some(ih) = live_inbox_human
        && live_bot_ts.is_none()
        && latest_hist.is_none_or(|ht| (ih - ht) > PULSE_HISTORY_STALE_GAP_SEC)
    {
        return Err("stale_history_source");
    }
    Ok(())
}

pub fn evaluate_proactive_pulse(
    now: f64,
    last_human_ts: Option<f64>,
    last_bot_ts: Option<f64>,
    last_pulse_ts: Option<f64>,
    min_idle_min: f64,
    min_gap_min: f64,
    force: bool,
) -> (bool, &'static str, JsonValue) {
    let (ts_iso, hour_tpe) = format_taipei_iso(now);
    let mins_h = last_human_ts.map(|h| round1(((now - h) / 60.0).max(0.0)));
    let mins_b = last_bot_ts.map(|b| round1(((now - b) / 60.0).max(0.0)));
    let eff_bot = match (last_bot_ts, last_pulse_ts) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let mins_eff = eff_bot.map(|e| round1(((now - e) / 60.0).max(0.0)));

    let make_meta = |emitted: bool, reason: &str| {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("emitted".to_string(), JsonValue::Bool(emitted));
        m.insert("reason".to_string(), JsonValue::String(reason.to_string()));
        m.insert("ts".to_string(), JsonValue::String(ts_iso.clone()));
        m.insert("hour_tpe".to_string(), JsonValue::Number(hour_tpe as f64));
        m.insert("mins_since_human".to_string(), mins_h.map(JsonValue::Number).unwrap_or(JsonValue::Null));
        m.insert("mins_since_bot".to_string(), mins_b.map(JsonValue::Number).unwrap_or(JsonValue::Null));
        m
    };

    if !force {
        if !is_taipei_waking_hour(hour_tpe) {
            return (false, "quiet_hours", JsonValue::Object(make_meta(false, "quiet_hours")));
        }
        if mins_h.is_some_and(|m| m < min_idle_min) {
            return (false, "recent_human_activity", JsonValue::Object(make_meta(false, "recent_human_activity")));
        }
        if eff_bot.is_some_and(|eb| last_human_ts.is_none_or(|h| eb >= h))
            && mins_eff.is_some_and(|me| me < min_gap_min)
        {
            return (false, "cooldown_no_spam", JsonValue::Object(make_meta(false, "cooldown_no_spam")));
        }
    }

    let reason = if force { "forced" } else { "eligible" };
    let epoch_i64 = now as i64;
    let mut ev = BTreeMap::new();
    ev.insert("event".to_string(), JsonValue::String("PROACTIVE_PULSE".to_string()));
    ev.insert("event_id".to_string(), JsonValue::String(format!("pulse:{epoch_i64}")));
    ev.insert("epoch".to_string(), JsonValue::Number(epoch_i64 as f64));
    ev.insert("ts".to_string(), JsonValue::String(ts_iso));
    ev.insert("hour_tpe".to_string(), JsonValue::Number(hour_tpe as f64));
    ev.insert("mins_since_human".to_string(), mins_h.map(JsonValue::Number).unwrap_or(JsonValue::Null));
    ev.insert("mins_since_bot".to_string(), mins_b.map(JsonValue::Number).unwrap_or(JsonValue::Null));
    ev.insert("hint".to_string(), JsonValue::String(PROACTIVE_PULSE_HINT.to_string()));
    (true, reason, JsonValue::Object(ev))
}

pub struct PulseOptions {
    pub events_file: PathBuf,
    pub history_file: PathBuf,
    pub inbox_file: Option<PathBuf>,
    pub typing_stop_file: Option<PathBuf>,
    pub state_file: PathBuf,
    pub min_idle_min: f64,
    pub min_gap_min: f64,
    pub force: bool,
    pub no_write: bool,
    pub now_epoch: Option<f64>,
}

pub fn run_proactive_pulse(opts: &PulseOptions) -> JsonValue {
    let now = opts.now_epoch.unwrap_or_else(now_ts);
    let (hist_h, hist_b) = read_discord_last_timestamps(&opts.history_file);
    let live_h = opts.inbox_file.as_deref().and_then(read_inbox_last_human_ts);
    let live_b = opts.typing_stop_file.as_deref().and_then(read_typing_stop_bot_ts);
    let lh = match (hist_h, live_h) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let lb = match (hist_b, live_b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let lp = fs::read_to_string(&opts.state_file)
        .ok()
        .and_then(|r| json::parse(&r).ok())
        .and_then(|v| v.as_object()?.get("last_pulse_ts")?.as_f64());

    if !opts.force
        && let Err(stale_reason) = check_pulse_source_freshness(now, hist_h, hist_b, live_h, live_b)
    {
        let (ts_iso, hour_tpe) = format_taipei_iso(now);
        let mins_h = lh.map(|h| round1(((now - h) / 60.0).max(0.0)));
        let mins_b = lb.map(|b| round1(((now - b) / 60.0).max(0.0)));
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("emitted".to_string(), JsonValue::Bool(false));
        m.insert("reason".to_string(), JsonValue::String(stale_reason.to_string()));
        m.insert("ts".to_string(), JsonValue::String(ts_iso));
        m.insert("hour_tpe".to_string(), JsonValue::Number(hour_tpe as f64));
        m.insert("mins_since_human".to_string(), mins_h.map(JsonValue::Number).unwrap_or(JsonValue::Null));
        m.insert("mins_since_bot".to_string(), mins_b.map(JsonValue::Number).unwrap_or(JsonValue::Null));
        return JsonValue::Object(m);
    }

    let (emitted, reason, ev_or_meta) = evaluate_proactive_pulse(now, lh, lb, lp, opts.min_idle_min, opts.min_gap_min, opts.force);
    if !emitted {
        return ev_or_meta;
    }
    let eo = ev_or_meta.as_object().unwrap();
    let ts_iso = eo.get("ts").and_then(JsonValue::as_str).unwrap_or("").to_string();
    let mut write_err: Option<String> = None;
    let mut state_write_err: Option<String> = None;
    if !opts.no_write {
        match append_chief_event(&opts.events_file, &ev_or_meta) {
            Ok(()) => {
                let mut st = BTreeMap::new();
                st.insert("last_pulse_ts".to_string(), JsonValue::Number(now));
                st.insert("ts".to_string(), JsonValue::String(ts_iso.clone()));
                if let Err(err) =
                    write_atomic_private(&opts.state_file, to_json_compact(&JsonValue::Object(st)).as_bytes())
                {
                    let redacted = redact_secrets(&err.to_string());
                    eprintln!(
                        "WARN: pure-patrol failed writing pulse state {}: {redacted}",
                        opts.state_file.display()
                    );
                    state_write_err = Some(redacted);
                }
            }
            Err(err) => {
                eprintln!(
                    "pure-patrol: failed appending PROACTIVE_PULSE to {}: {err}",
                    opts.events_file.display()
                );
                write_err = Some(err);
            }
        }
    }
    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(write_err.is_none()));
    out.insert("emitted".to_string(), JsonValue::Bool(!opts.no_write && write_err.is_none()));
    out.insert("reason".to_string(), JsonValue::String(reason.to_string()));
    if let Some(err) = write_err {
        out.insert("error".to_string(), JsonValue::String(err));
    }
    if let Some(err) = state_write_err {
        out.insert("state_write_error".to_string(), JsonValue::String(err));
    }
    out.insert("ts".to_string(), JsonValue::String(ts_iso));
    out.insert("hour_tpe".to_string(), eo.get("hour_tpe").cloned().unwrap_or(JsonValue::Null));
    out.insert("mins_since_human".to_string(), eo.get("mins_since_human").cloned().unwrap_or(JsonValue::Null));
    out.insert("mins_since_bot".to_string(), eo.get("mins_since_bot").cloned().unwrap_or(JsonValue::Null));
    JsonValue::Object(out)
}

pub fn format_patrol_event_id(fingerprint: &str, epoch_s: i64) -> String {
    format!("patrol:{fingerprint}:{epoch_s}")
}

pub fn format_out(v: &JsonValue, pretty: bool) -> String {
    if pretty { to_json_pretty(v) } else { to_json_compact(v) }
}

// ---------------------------------------------------------------------------
// Hermetic --selftest
// ---------------------------------------------------------------------------

pub fn run_selftest() -> i32 {
    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        1
    };

    // 1. Waking hours (Taipei 10:00..01:59 waking; 02:00..09:59 quiet)
    if !is_taipei_waking_hour(0) || !is_taipei_waking_hour(1) || !is_taipei_waking_hour(10) || !is_taipei_waking_hour(23) {
        return fail("waking hour positive wrong");
    }
    if is_taipei_waking_hour(2) || is_taipei_waking_hour(6) || is_taipei_waking_hour(9) {
        return fail("quiet hour negative wrong");
    }

    // 2. Proactive pulse gatekeeper
    let now_14 = parse_iso_epoch("2026-12-27T14:00:00+08:00").unwrap();
    let now_04 = parse_iso_epoch("2026-12-27T04:00:00+08:00").unwrap();
    if evaluate_proactive_pulse(now_04, Some(now_04 - 7200.0), None, None, 30.0, 45.0, false).1 != "quiet_hours" {
        return fail("quiet hours not suppressed");
    }
    if evaluate_proactive_pulse(now_14, Some(now_14 - 600.0), None, None, 30.0, 45.0, false).1 != "recent_human_activity" {
        return fail("recent human not suppressed");
    }
    if evaluate_proactive_pulse(now_14, Some(now_14 - 3600.0), Some(now_14 - 1200.0), None, 30.0, 45.0, false).1 != "cooldown_no_spam" {
        return fail("bot cooldown not suppressed");
    }
    let (em, rsn, _) = evaluate_proactive_pulse(now_14, Some(now_14 - 3600.0), Some(now_14 - 3600.0), None, 30.0, 45.0, false);
    if !em || rsn != "eligible" {
        return fail("eligible pulse suppressed");
    }
    if !evaluate_proactive_pulse(now_04, None, None, None, 30.0, 45.0, true).0 {
        return fail("force pulse failed");
    }

    // 3. Patrol fingerprint determinism
    let mut i1 = BTreeMap::new();
    i1.insert("kind".to_string(), JsonValue::String("repo_unclean".to_string()));
    i1.insert("repo".to_string(), JsonValue::String("demo".to_string()));
    i1.insert("dirty".to_string(), JsonValue::Number(2.0));
    i1.insert("unpushed".to_string(), JsonValue::Number(1.0));
    let mut i2 = BTreeMap::new();
    i2.insert("kind".to_string(), JsonValue::String("errors_log".to_string()));
    i2.insert("count".to_string(), JsonValue::Number(1.0));
    i2.insert("last".to_string(), JsonValue::String("boom".to_string()));
    let fp_a = compute_patrol_fingerprint(&[JsonValue::Object(i1.clone()), JsonValue::Object(i2.clone())]);
    let fp_b = compute_patrol_fingerprint(&[JsonValue::Object(i2), JsonValue::Object(i1)]);
    if fp_a.is_empty() || fp_a != fp_b {
        return fail("fingerprint order-dependent or empty");
    }

    // 4. Pane classification & stuck paste box
    if classify_pane_output("Running command...\nesc to cancel") != "working" {
        return fail("working pane misclassified");
    }
    if classify_pane_output("Do you want to proceed?\n[Y/n]") != "waiting" {
        return fail("waiting pane misclassified");
    }
    let rule = "─".repeat(30);
    let box_cap = format!("{rule}\n> [Pasted text #1]\n{rule}\n");
    if extract_agy_input_box(&box_cap).as_deref() != Some("[Pasted text #1]") {
        return fail("input box extraction failed");
    }

    // 5. Recent error line filtering
    let lines = vec![
        "[2026-12-27 13:55:00] real error happened".to_string(),
        "[2026-12-27 13:56:00] [tmux-hook] command-error in hook".to_string(),
        "[2026-12-27 10:00:00] stale error".to_string(),
    ];
    let kept = filter_recent_error_lines(&lines, now_14, 1800.0);
    if kept.len() != 1 || !kept[0].contains("real error") {
        return fail("error log filter wrong");
    }

    // 6. Multi-message src_msg / src_msgs attribution (comma-split, discord: prefix, link_msg array)
    let sample_ledger = concat!(
        "{\"op\":\"add\",\"id\":\"t1\",\"src_msg\":\"m1, discord:m2\"}\n",
        "{\"op\":\"set\",\"event\":\"link_msg\",\"id\":\"t1\",\"src_msgs\":[\"m3\",\"DISCORD:m4\"]}\n",
    );
    let logged_ids = parse_logged_src_msgs_str(sample_ledger);
    if !logged_ids.contains("m1")
        || !logged_ids.contains("m2")
        || !logged_ids.contains("m3")
        || !logged_ids.contains("m4")
        || logged_ids.contains("m5")
        || logged_ids.contains("discord:m2")
    {
        return fail("multi_src_msg attribution parse wrong");
    }

    println!("SELFTEST_OK checks=6 (waking_hours, pulse_gate, fingerprint, pane_classify, error_filter, multi_src_msg)");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_ok() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn proactive_pulse_staleness_and_live_source_guard() {
        let now = parse_iso_epoch("2026-12-28T15:00:00+08:00").unwrap();
        let stale_dec16 = parse_iso_epoch("2026-12-16T16:55:10+08:00").unwrap();

        // 1. Negative: stale history.jsonl (>24h) with no live inbox/typing-stop -> suppressed.
        assert_eq!(
            check_pulse_source_freshness(now, Some(stale_dec16), Some(stale_dec16), None, None),
            Err("stale_history_source")
        );
        // 2. Negative: live inbox newer than history.jsonl by >1h and no live bot send ts -> suppressed.
        assert_eq!(
            check_pulse_source_freshness(now, Some(stale_dec16), Some(stale_dec16), Some(now - 3600.0), None),
            Err("stale_history_source")
        );
        // 3. Positive: live inbox + live typing-stop present -> allowed to evaluate normally.
        assert_eq!(
            check_pulse_source_freshness(now, Some(stale_dec16), Some(stale_dec16), Some(now - 3600.0), Some(now - 3600.0)),
            Ok(())
        );
        // 4. End-to-end run_proactive_pulse with temp files:
        let td = env::temp_dir().join(format!("pure-patrol-pulse-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();
        let hist = td.join("history.jsonl");
        let inbox = td.join("inbox.jsonl");
        let typing = td.join("typing-stop.ts");
        let events = td.join("events.jsonl");
        let state = td.join("state.json");
        fs::write(
            &hist,
            "{\"ts\":\"2026-12-16T16:55:10+08:00\",\"is_bot\":false}\n",
        )
        .unwrap();

        // Case A: stale history only -> stale_history_source, zero events written.
        let r_stale = run_proactive_pulse(&PulseOptions {
            events_file: events.clone(),
            history_file: hist.clone(),
            inbox_file: Some(inbox.clone()),
            typing_stop_file: Some(typing.clone()),
            state_file: state.clone(),
            min_idle_min: 30.0,
            min_gap_min: 45.0,
            force: false,
            no_write: false,
            now_epoch: Some(now),
        });
        assert_eq!(r_stale.as_object().unwrap().get("reason").and_then(JsonValue::as_str), Some("stale_history_source"));
        assert!(!events.exists());

        // Case B: live inbox shows human chatted 5m ago + live bot ts -> recent_human_activity.
        fs::write(&inbox, "{\"ts\":\"2026-12-28T14:55:00+08:00\",\"author\":\"syuan\"}\n").unwrap();
        fs::write(&typing, format!("{}\n", now - 280.0)).unwrap();
        let r_live_recent = run_proactive_pulse(&PulseOptions {
            events_file: events.clone(),
            history_file: hist.clone(),
            inbox_file: Some(inbox.clone()),
            typing_stop_file: Some(typing.clone()),
            state_file: state.clone(),
            min_idle_min: 30.0,
            min_gap_min: 45.0,
            force: false,
            no_write: false,
            now_epoch: Some(now),
        });
        assert_eq!(r_live_recent.as_object().unwrap().get("reason").and_then(JsonValue::as_str), Some("recent_human_activity"));
        assert!(!events.exists());

        // Case C: live inbox shows real 60m quiet window & live bot ts 60m ago -> eligible!
        fs::write(&inbox, "{\"ts\":\"2026-12-28T14:00:00+08:00\",\"author\":\"syuan\"}\n").unwrap();
        fs::write(&typing, format!("{}\n", now - 3600.0)).unwrap();
        let r_elig = run_proactive_pulse(&PulseOptions {
            events_file: events.clone(),
            history_file: hist,
            inbox_file: Some(inbox),
            typing_stop_file: Some(typing),
            state_file: state,
            min_idle_min: 30.0,
            min_gap_min: 45.0,
            force: false,
            no_write: true,
            now_epoch: Some(now),
        });
        assert_eq!(r_elig.as_object().unwrap().get("reason").and_then(JsonValue::as_str), Some("eligible"));

        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn unlogged_owner_tasks_heuristic_grace_and_src_msg_dedup() {
        // 1. Trivial acks, short approvals & bare URLs MUST NOT trigger.
        // Mutation guard: reverting `strip_urls()` breaks the bare-URL assertions below.
        for ack in [
            "好", "好的", "對", "對啊", "ok", "?", "？", "補", "嗯", "謝謝", "[Button: x]",
            "好你去做", "你去做", "去做吧", "你去做好所有事情",
            "https://x.com/example_user",
            "https://example.com/status/123456?a=1&b=2",
            "  https://example.com/  ",
        ] {
            assert!(!is_likely_actionable_owner_msg(ack), "false positive on ack/bare-url: {ack:?}");
        }
        // 2. Actionable ZH & EN asks (including URL + action verb) MUST trigger.
        for ask in [
            "幫我把舊的定時器關掉",
            "記得去做備份檢查",
            "Please fix the retry bug",
            "看這個 https://example.com/issue 要不要修",
            "我想比照她的github 去做https://github.com/example/repo",
            "這個進度到哪裡了？",
        ] {
            assert!(is_likely_actionable_owner_msg(ask), "missed actionable ask: {ask:?}");
        }

        // 2b. Deterministic PATROL_ALERT event_id format.
        let eid1 = format_patrol_event_id("abc123", 1798471324);
        let eid2 = format_patrol_event_id("abc123", 1798471324);
        let eid3 = format_patrol_event_id("abc123", 1798471924);
        assert_eq!(eid1, "patrol:abc123:1798471324");
        assert_eq!(eid1, eid2);
        assert_ne!(eid1, eid3);

        // 3. End-to-end check with isolated temp inbox.jsonl + tasks.jsonl.
        let now = parse_iso_epoch("2026-12-28T18:00:00+08:00").unwrap();
        let td = env::temp_dir().join(format!("pure-patrol-unlogged-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();
        let inbox = td.join("inbox.jsonl");
        let tasks = td.join("tasks.jsonl");
        fs::write(
            &inbox,
            concat!(
                "{\"id\":\"m1\",\"ts\":\"2026-12-28T17:00:00+08:00\",\"author\":\"owner\",\"content\":\"幫我把舊的定時器關掉\"}\n",
                "{\"id\":\"m2\",\"ts\":\"2026-12-28T17:59:00+08:00\",\"author\":\"owner\",\"content\":\"幫我修這個 bug\"}\n",
                "{\"id\":\"m3\",\"ts\":\"2026-12-28T17:00:00+08:00\",\"author\":\"owner\",\"content\":\"好\"}\n",
                "{\"id\":\"m4\",\"ts\":\"2026-12-28T17:00:00+08:00\",\"author\":\"owner\",\"content\":\"補\"}\n",
                "{\"id\":\"m5\",\"ts\":\"2026-12-28T17:00:00+08:00\",\"author\":\"owner\",\"content\":\"?\"}\n",
                "{\"id\":\"m6\",\"ts\":\"2026-12-26T10:00:00+08:00\",\"author\":\"owner\",\"content\":\"幫我檢查舊任務\"}\n",
            ),
        )
        .unwrap();

        // Only m1 (60m old, actionable, unlogged) should be flagged.
        let f1 = check_unlogged_owner_tasks(&inbox, &tasks, now, 15.0, 24.0);
        assert_eq!(f1.len(), 1, "expected only m1, got {f1:?}");
        assert_eq!(f1[0].msg_id, "m1");

        // After logging m1 via src_msg in tasks.jsonl -> cleared!
        fs::write(
            &tasks,
            "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"disable timer\",\"status\":\"open\",\"src_msg\":\"m1\"}\n",
        )
        .unwrap();
        let f2 = check_unlogged_owner_tasks(&inbox, &tasks, now, 15.0, 24.0);
        assert!(f2.is_empty(), "expected m1 cleared after logging, got {f2:?}");

        // 4. Newest-first ordering & fingerprint change when newer message arrives.
        let mut batch = String::new();
        for i in 0..12 {
            let hh = 10 + (i * 10) / 60;
            let mm = (i * 10) % 60;
            batch.push_str(&format!(
                "{{\"id\":\"n{i:02}\",\"ts\":\"2026-12-28T{hh:02}:{mm:02}:00+00:00\",\"author\":\"owner\",\"content\":\"幫我檢查項目 {i:02}\"}}\n"
            ));
        }
        fs::write(&inbox, &batch).unwrap();
        let tasks_empty = td.join("tasks-empty.jsonl");
        let now_batch = parse_iso_epoch("2026-12-28T12:30:00+00:00").unwrap();
        let f_12 = check_unlogged_owner_tasks(&inbox, &tasks_empty, now_batch, 15.0, 24.0);
        let ids_12: Vec<&str> = f_12.iter().take(10).map(|u| u.msg_id.as_str()).collect();
        assert_eq!(ids_12, vec!["n11", "n10", "n09", "n08", "n07", "n06", "n05", "n04", "n03", "n02"]);

        let mk_issue = |fs_slice: &[UnloggedTaskFinding]| {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("unlogged_owner_task".to_string()));
            m.insert("msg_ids".to_string(), JsonValue::Array(fs_slice.iter().take(10).map(|u| JsonValue::String(u.msg_id.clone())).collect()));
            vec![JsonValue::Object(m)]
        };
        let fp1 = compute_patrol_fingerprint(&mk_issue(&f_12));
        batch.push_str("{\"id\":\"n12\",\"ts\":\"2026-12-28T12:00:00+00:00\",\"author\":\"owner\",\"content\":\"幫我檢查最新項目 12\"}\n");
        fs::write(&inbox, &batch).unwrap();
        let f_13 = check_unlogged_owner_tasks(&inbox, &tasks_empty, now_batch, 15.0, 24.0);
        assert_eq!(f_13[0].msg_id, "n12");
        let fp2 = compute_patrol_fingerprint(&mk_issue(&f_13));
        assert_ne!(fp1, fp2, "new unlogged msg must change fingerprint");

        // 5. No-colon RFC3339 offsets (+0800, -0530) and invalid offset rejection.
        let t_utc = parse_iso_epoch("2026-12-28T11:00:00Z").unwrap();
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+0800"), Some(t_utc));
        assert_eq!(parse_iso_epoch("2026-12-28T05:30:00-0530"), Some(t_utc));
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+2500"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+0860"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00BOGUS"), None);

        // 6. Configurable ignored_sessions + unlogged_ignore_before watermark + ignored_msg_ids.
        let pcfg = td.join("patrol.json");
        fs::write(
            &pcfg,
            "{\"ignored_sessions\":[\"custom-ignore\"],\"unlogged_ignore_before\":\"2026-12-28T17:15:00+08:00\",\"ignored_msg_ids\":[\"m-ign\"]}\n",
        )
        .unwrap();
        let ign = load_ignored_sessions(Some(&pcfg));
        assert!(is_ignored_session("chief-popup", "0", &ign));
        assert!(is_ignored_session("custom-ignore", "0", &ign));
        assert!(!is_ignored_session("other-proj", "0", &ign));

        let uf = load_unlogged_filter_config(Some(&pcfg));
        fs::write(
            &inbox,
            concat!(
                "{\"id\":\"m-old\",\"ts\":\"2026-12-28T17:00:00+08:00\",\"author\":\"owner\",\"content\":\"幫我檢查舊任務\"}\n",
                "{\"id\":\"m-ign\",\"ts\":\"2026-12-28T17:30:00+08:00\",\"author\":\"owner\",\"content\":\"幫我檢查已忽略\"}\n",
                "{\"id\":\"m-new\",\"ts\":\"2026-12-28T17:35:00+08:00\",\"author\":\"owner\",\"content\":\"幫我檢查新任務\"}\n",
            ),
        )
        .unwrap();
        let f_wm = check_unlogged_owner_tasks_with_config(&inbox, &tasks_empty, now, 15.0, 24.0, &uf);
        assert_eq!(f_wm.len(), 1, "expected only m-new past watermark, got {f_wm:?}");
        assert_eq!(f_wm[0].msg_id, "m-new");

        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn run_cmd_nulls_stdin() {
        if std::env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out) = run_cmd("sh", &["-c", "cat"]);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::run_cmd_nulls_stdin"])
            .env("PURE_W2C_CHILD", "stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(b"SECRET_STDIN\n");
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "stdin child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
