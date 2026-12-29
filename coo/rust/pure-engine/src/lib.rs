//! Zero-dependency tmux AI agent engine replacing `tmux-ai-engine.py`.

pub use pure_common::fs::{FlockGuard, O_NOFOLLOW, resolve_lock_path, resolve_real_path};
pub use pure_common::json;
pub use pure_common::sha1;

use json::{JsonValue, to_json_compact, to_json_pretty};
use pure_fsm::write_atomic_private;
use sha1::sha1_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;

pub const MAX_LOG_BYTES: u64 = 1_048_576;
pub const MAX_ERROR_LOG_BYTES: u64 = 262_144;
pub const REPORT_DONE_DEDUP_S: f64 = 20.0;
const AI_CMDS: &[&str] = &["agy", "agy-safe", "claude", "codex", "gemini", "opencode", "aider"];
const ALLOWED_REPORT_STATUSES: &[&str] = &["done", "blocked", "need_input", "progress"];
const SPINNERS: &[char] = &[
    '⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏', '⣷', '⣯', '⣟', '⡿', '⢿', '⣻', '⣽', '⣾',
];
const WORKING_MARKERS: &[&str] = &[
    "esc to cancel", "ctrl+c to interrupt", "running command...", "thinking...",
    "working...", "generating...", "searching...", "reading...", "editing...", "planning...",
];
const WAITING_MARKERS: &[&str] = &[
    "allow once", "allow always", "do you want to proceed", "approve this",
    "enter to select", "↑/↓ to navigate", "select an option", "choose an option",
    "press enter to confirm", "[y/n]", "(y/n)",
];
const AI_CHROME_MARKERS: &[&str] = &[
    "? for shortcuts", "esc to cancel", "claude code", "openai codex",
    "press shift+tab to switch agent", "gemini ",
];

pub fn home_dir() -> PathBuf {
    env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/tmp"))
}
pub fn log_dir() -> PathBuf { home_dir().join(".local/state/tmux-ai") }
pub fn state_file() -> PathBuf { log_dir().join("state.json") }
pub fn chief_unread_file() -> PathBuf { log_dir().join("chief-unread.json") }
pub fn error_log_file() -> PathBuf {
    env::var("CHIEF_ERROR_LOG").map(PathBuf::from).unwrap_or_else(|_| log_dir().join("errors.log"))
}
pub fn usage_log_file() -> PathBuf { log_dir().join("usage.log") }
pub fn inbox_log_file() -> PathBuf { log_dir().join("inbox.jsonl") }
pub fn patrol_state_file() -> PathBuf { log_dir().join("patrol-state.json") }

fn now_ts() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}
fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

fn timestamp_local_str() -> String {
    let secs = (now_ts().floor() as i64) + 8 * 3600;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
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
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", sod / 3600, (sod % 3600) / 60, sod % 60)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn ensure_log_dir() {
    let d = log_dir();
    let _ = fs::create_dir_all(&d);
    #[cfg(unix)]
    let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
}

fn append_0600(path: &Path, line: &str) {
    let real = resolve_real_path(path);
    if let Some(p) = real.parent() && !p.as_os_str().is_empty() {
        if let Err(e) = fs::create_dir_all(p) {
            eprintln!("pure-engine: mkdir {} failed: {e}", p.display());
            return;
        }
        #[cfg(unix)]
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    }
    let _guard = match FlockGuard::acquire(&resolve_lock_path(&real), true) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("pure-engine: lock {} failed: {e}", real.display());
            return;
        }
    };
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW);
    let mut f = match opts.open(&real) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("pure-engine: open {} failed: {e}", real.display());
            return;
        }
    };
    #[cfg(unix)]
    if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
        eprintln!("pure-engine: chmod {} failed: {e}", real.display());
    }
    if let Err(e) = f.write_all(line.as_bytes()) {
        eprintln!("pure-engine: write {} failed: {e}", real.display());
        return;
    }
    if let Err(e) = f.sync_all() {
        eprintln!("pure-engine: fsync {} failed: {e}", real.display());
    }
}

pub fn log_error(source: &str, message: &str) {
    ensure_log_dir();
    let ef = error_log_file();
    if fs::metadata(&ef).is_ok_and(|m| m.len() >= MAX_ERROR_LOG_BYTES) {
        let _ = rotate_errors_log(&ef, MAX_ERROR_LOG_BYTES, false);
    }
    append_0600(&ef, &format!("[{}] [{source}] {message}\n", timestamp_local_str()));
}

pub fn rotate_errors_log(path: &Path, max_bytes: u64, force: bool) -> Result<JsonValue, String> {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut rotated = false;
    let backup = path.with_file_name(format!("{}.1", path.file_name().unwrap_or_default().to_string_lossy()));
    if size > 0 && (force || size >= max_bytes) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::rename(path, &backup).map_err(|e| format!("rotate rename failed: {e}"))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&backup, fs::Permissions::from_mode(0o600));
        let _ = write_atomic_private(path, b"");
        rotated = true;
    } else if force {
        let _ = write_atomic_private(path, b"");
    }
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonValue::Bool(true));
    m.insert("rotated".to_string(), JsonValue::Bool(rotated));
    m.insert("path".to_string(), JsonValue::String(path.to_string_lossy().into_owned()));
    m.insert("backup".to_string(), JsonValue::String(backup.to_string_lossy().into_owned()));
    m.insert("previous_bytes".to_string(), JsonValue::Number(size as f64));
    Ok(JsonValue::Object(m))
}

pub fn run_cmd_timeout(prog: &str, args: &[&str], timeout_s: f64) -> (i32, String) {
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
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.2));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return (124, String::new());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => break None,
        }
    };
    let out = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    (
        status.and_then(|s| s.code()).unwrap_or(1),
        String::from_utf8_lossy(&out).into_owned(),
    )
}

pub fn run_tmux_timeout(args: &[&str], timeout_s: f64) -> (i32, String) {
    run_cmd_timeout("tmux", args, timeout_s)
}

fn run_tmux(args: &[&str]) -> (i32, String) {
    run_tmux_timeout(args, 10.0)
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
            while i < b.len() && !b[i].is_ascii_alphabetic() { i += 1; }
            if i < b.len() { i += 1; }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_chief_pane(sess: &str, win_idx: &str) -> bool { sess == "assistant" && win_idx == "1" }
fn has_spinner(s: &str) -> bool { s.chars().any(|c| SPINNERS.contains(&c)) }

pub fn has_rating_bar(text: &str) -> bool {
    let tail: String = text.lines().map(strip_ansi).filter(|l| !l.trim().is_empty()).rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
    let tl = tail.to_ascii_lowercase();
    (tl.contains("[1] good") || tl.contains("1: good")) && (tl.contains("[0] skip") || tl.contains("0: skip") || tl.contains("bad"))
}

pub fn classify_pane_output(text: &str) -> &'static str {
    let lines: Vec<&str> = text.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect();
    let tail = lines.iter().rev().take(8).rev().copied().collect::<Vec<_>>().join("\n");
    let work_tail = lines.iter().rev().take(16).rev().copied().collect::<Vec<_>>().join("\n");
    let last_few = lines.iter().rev().take(6).rev().copied().collect::<Vec<_>>().join("\n");
    let last_low = last_few.to_ascii_lowercase();
    let work_low = work_tail.to_ascii_lowercase();
    let tail_low = tail.to_ascii_lowercase();
    if has_spinner(&work_tail) || WORKING_MARKERS.iter().any(|m| last_low.contains(m)) { return "working"; }
    if tail_low.contains("press up to edit queued message") && (has_spinner(text) || WORKING_MARKERS.iter().any(|m| work_low.contains(m))) { return "working"; }
    if WAITING_MARKERS.iter().any(|m| tail_low.contains(m)) { return "waiting"; }
    "idle"
}

fn extract_snippet(text: &str) -> String {
    let mut cleaned = Vec::new();
    for raw in text.lines() {
        let ln = raw.trim();
        if ln.is_empty() || ln.chars().all(|c| matches!(c, '─' | '━' | '═' | '-' | '=' | ' ')) { continue; }
        if matches!(ln, ">" | "❯" | "$") || ln.starts_with("? for shortcuts") || ln.starts_with("esc to cancel") { continue; }
        if ln.contains("Gemini ") && ln.contains('·') && ln.chars().count() < 60 { continue; }
        cleaned.push(ln);
    }
    let Some(s) = cleaned.last() else { return String::new(); };
    if s.chars().count() > 64 { format!("{}…", s.chars().take(64).collect::<String>()) } else { s.to_string() }
}

fn compute_output_hash(cap: &str) -> String {
    let lines: Vec<String> = cap.lines().map(|r| strip_ansi(r).trim().to_string()).filter(|l| !l.is_empty()).collect();
    let tail = lines.iter().rev().take(12).rev().cloned().collect::<Vec<_>>().join("\n");
    sha1_hex(tail.as_bytes())[..12].to_string()
}

pub fn fmt_compact_elapsed(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 { format!("{s}s") }
    else if s < 3600 { format!("{}m", s / 60) }
    else { format!("{}h{:02}m", s / 3600, (s % 3600) / 60) }
}

fn extract_agy_input_box(cap: &str) -> Option<String> {
    if cap.is_empty() { return None; }
    let plain = strip_ansi(cap);
    let lines: Vec<&str> = plain.lines().map(str::trim_end).collect();
    let rule_idxs: Vec<usize> = lines.iter().enumerate()
        .filter(|(_, ln)| { let t = ln.trim(); t.chars().count() >= 20 && t.chars().all(|c| c == '─') })
        .map(|(i, _)| i).collect();
    if rule_idxs.len() < 2 { return None; }
    let (top_i, bot_i) = (rule_idxs[rule_idxs.len() - 2], rule_idxs[rule_idxs.len() - 1]);
    if bot_i - top_i < 2 || bot_i - top_i > 25 { return None; }
    let box_lines = &lines[top_i + 1..bot_i];
    if !box_lines.iter().map(|l| l.trim_start()).find(|l| !l.is_empty()).unwrap_or("").starts_with('>') { return None; }
    let mut cleaned = Vec::new();
    let mut stripped = false;
    for ln in box_lines {
        let mut s = ln.trim_start();
        if !stripped && s.starts_with('>') { s = s[1..].trim_start(); stripped = true; }
        if !s.is_empty() { cleaned.push(s); }
    }
    Some(cleaned.join("\n").trim().to_string())
}

fn has_unsubmitted_input(pre_cap: &str, post_cap: &str, text: &str) -> bool {
    let Some(post_box) = extract_agy_input_box(post_cap) else { return false; };
    if post_box.is_empty() { return false; }
    if post_box.contains("[Pasted") { return true; }
    for ln in text.lines() {
        let s = ln.trim();
        if !s.is_empty() {
            let probe: String = s.chars().take(16).collect();
            if post_box.contains(&probe) { return true; }
        }
    }
    let pre_box = extract_agy_input_box(pre_cap).unwrap_or_default();
    if post_box == pre_box { return false; }
    classify_pane_output(post_cap) != "working" && post_box.len() > pre_box.len()
}

fn verify_send_delivery(pre_cap: &str, post_cap: &str, text: &str) -> bool {
    if has_rating_bar(post_cap) || has_unsubmitted_input(pre_cap, post_cap, text) { return false; }
    if classify_pane_output(post_cap) == "working" { return true; }
    if compute_output_hash(post_cap) != compute_output_hash(pre_cap) { return true; }
    if let Some(probe) = text.lines().map(str::trim).find(|s| !s.is_empty()).map(|s| s.chars().take(24).collect::<String>())
        && strip_ansi(post_cap).contains(&probe)
    {
        return true;
    }
    false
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
            for tok in &parts[3..] {
                let base = Path::new(tok).file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
                if AI_CMDS.contains(&base.as_str()) && base != "agy-safe" {
                    found = AI_CMDS.iter().copied().find(|&c| c == base).unwrap_or("");
                    break;
                }
            }
        }
        if !found.is_empty() { info.insert(pid.to_string(), found.to_string()); }
    }
    for root in pane_pids {
        let mut stack = vec![root.clone()];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur.clone()) { continue; }
            if let Some(cli) = info.get(&cur) { map.insert(root.clone(), cli.clone()); break; }
            if let Some(kids) = children.get(&cur) { for k in kids { stack.push(k.clone()); } }
        }
    }
    map
}

fn load_state() -> BTreeMap<String, JsonValue> {
    fs::read_to_string(state_file())
        .ok()
        .and_then(|r| json::parse(&r).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_state(st: &BTreeMap<String, JsonValue>) {
    ensure_log_dir();
    let real = resolve_real_path(&state_file());
    if let Err(e) = write_atomic_private(&real, to_json_compact(&JsonValue::Object(st.clone())).as_bytes()) {
        eprintln!("pure-engine: failed saving state {}: {e}", real.display());
    }
}

fn get_client_width() -> usize {
    let (rc, out) = run_tmux(&["display-message", "-p", "#{client_width}"]);
    if rc == 0 { out.trim().parse::<usize>().unwrap_or(120).max(20) } else { 120 }
}

fn is_viewing_chief() -> bool {
    let (rc, out) = run_tmux(&["list-clients", "-F", "#{client_session}\t#{window_index}"]);
    if rc != 0 { return false; }
    out.lines().any(|ln| {
        let mut p = ln.split('\t');
        let s = p.next().unwrap_or("").trim();
        let w = p.next().unwrap_or("").trim();
        s == "chief-popup" || (s == "assistant" && w == "1")
    })
}

fn resolve_target_label(target: &str) -> String {
    let (rc, out) = run_tmux(&["display-message", "-p", "-t", target, "#{session_name}:#{window_name}"]);
    if rc == 0 && !out.trim().is_empty() { out.trim().to_string() } else { target.to_string() }
}

pub fn show_toast(message: &str, duration_ms: u64, tone: &str, prio: Option<i32>) -> bool {
    let mut msg = message.replace(['\r', '\n'], " ").replace('✓', "✦").trim().to_string();
    if let Some(rest) = msg.strip_prefix('✦') { msg = rest.trim().to_string(); }
    if msg.is_empty() { return false; }
    let dur = duration_ms.clamp(500, 15_000);
    let (norm_tone, def_prio) = match tone.trim().to_ascii_lowercase().as_str() {
        "warn" | "warning" | "error" => ("warn", 3),
        "done" | "ok" | "success" => ("done", 2),
        _ => ("info", 1),
    };
    let prio_val = prio.unwrap_or(def_prio).clamp(1, 9);
    let width = get_client_width();
    let max_w = if width >= 42 { (width - 18).clamp(20, 82) } else { width.saturating_sub(10).max(16) };
    if msg.chars().count() > max_w {
        msg = format!("{}…", msg.chars().take(max_w.saturating_sub(1)).collect::<String>());
    }
    let safe_msg = msg.replace("#[", "##[");
    let now_n = now_ns();
    let now_s = (now_ts() as i64).max(0);
    let (rc_cur, cur_out) = run_tmux(&["display-message", "-p", "#{@island_seq}\t#{@island_msg}\t#{@island_exp}\t#{@island_prio}\t#{@island_tone}"]);
    if rc_cur == 0 && !cur_out.is_empty() {
        let p: Vec<&str> = cur_out.trim_end_matches('\n').split('\t').collect();
        let prev_seq = p.first().copied().unwrap_or("").trim().parse::<u128>().unwrap_or(0);
        let prev_msg = p.get(1).copied().unwrap_or("");
        let prev_exp = p.get(2).copied().unwrap_or("").trim().parse::<i64>().unwrap_or(0);
        let prev_prio = p.get(3).copied().unwrap_or("").trim().parse::<i32>().unwrap_or(1);
        let prev_tone = p.get(4).copied().unwrap_or("").trim();
        if !prev_msg.is_empty() && now_s <= prev_exp && prio_val < prev_prio { return true; }
        if prev_msg == safe_msg && prev_tone == norm_tone && prev_seq > 0 && now_n.saturating_sub(prev_seq) < 400_000_000 {
            return true;
        }
    }
    let seq = now_n.to_string();
    let exp = (now_s + (dur as i64 / 1000) + 1).to_string();
    let pv = prio_val.to_string();
    let (rc, _) = run_tmux(&[
        "set-option", "-g", "@island_seq", &seq, ";",
        "set-option", "-g", "@island_exp", &exp, ";",
        "set-option", "-g", "@island_tone", norm_tone, ";",
        "set-option", "-g", "@island_prio", &pv, ";",
        "set-option", "-g", "@island_msg", &safe_msg,
    ]);
    if rc != 0 { return false; }
    let _ = run_tmux(&["refresh-client", "-S"]);
    if let Ok(exe) = env::current_exe() {
        let mut cmd = Command::new(exe);
        cmd.args(["__island-clear", &dur.to_string(), &seq])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(unix)]
        cmd.process_group(0);
        let _ = cmd.spawn();
    }
    true
}

pub fn run_island_clear(dur_ms: u64, seq: &str) {
    std::thread::sleep(Duration::from_millis(dur_ms.clamp(100, 20_000)));
    let (rc, cur) = run_tmux(&["show-options", "-gqv", "@island_seq"]);
    if rc == 0 && cur.trim() == seq {
        let _ = run_tmux(&[
            "set-option", "-gu", "@island_msg", ";",
            "set-option", "-gu", "@island_exp", ";",
            "set-option", "-gu", "@island_tone", ";",
            "set-option", "-gu", "@island_prio", ";",
            "set-option", "-gu", "@island_seq",
        ]);
        let _ = run_tmux(&["refresh-client", "-S"]);
    }
}

pub fn scan_all(notify: bool) -> Vec<BTreeMap<String, JsonValue>> {
    let fmt = "#{pane_id}\t#{window_id}\t#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_current_command}\t#{pane_current_path}\t#{pane_title}\t#{session_attached}\t#{window_active}\t#{pane_active}\t#{pane_pid}";
    let (rc, out) = run_tmux(&["list-panes", "-a", "-F", fmt]);
    if rc != 0 { return Vec::new(); }
    let mut rows = Vec::new();
    let mut pane_pids = Vec::new();
    for ln in out.lines() {
        let p: Vec<&str> = ln.split('\t').collect();
        if p.len() < 13 || p[2] == "chief-popup" { continue; }
        pane_pids.push(p[12].to_string());
        rows.push(p);
    }
    let desc_map = build_descendant_ai_map(&pane_pids);
    let real_state = resolve_real_path(&state_file());
    let state_guard = match FlockGuard::acquire(&resolve_lock_path(&real_state), true) {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("pure-engine: failed locking state {}: {e}", real_state.display());
            None
        }
    };
    let prev_state = load_state();
    let prev_panes = prev_state.get("panes").and_then(JsonValue::as_object);
    let now = now_ts();
    let mut new_panes = BTreeMap::new();
    let mut results = Vec::new();
    let mut alerts: Vec<(&str, i32, String)> = Vec::new();
    let mut active_any = false;

    for p in rows {
        let (pane_id, win_id, sess, widx, wname, pidx, cmd, ppath, title, sess_att, win_act, pane_act, ppid) =
            (p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12]);
        let is_active = sess_att == "1" && win_act == "1" && pane_act == "1";
        if is_active { active_any = true; }
        let prev = prev_panes.and_then(|pp| pp.get(pane_id)).and_then(JsonValue::as_object);
        let cmd_l = cmd.trim().to_ascii_lowercase();
        let desc_cli = desc_map.get(ppid).map(String::as_str).unwrap_or("");
        if !(AI_CMDS.contains(&cmd_l.as_str()) || !desc_cli.is_empty() || prev.is_some()) {
            continue;
        }
        let (rc_c, cap) = run_tmux(&["capture-pane", "-p", "-J", "-t", pane_id, "-S", "-25"]);
        if rc_c != 0 { continue; }
        if !AI_CMDS.contains(&cmd_l.as_str()) && desc_cli.is_empty()
            && !AI_CHROME_MARKERS.iter().any(|m| cap.to_ascii_lowercase().contains(m))
        {
            continue;
        }
        let raw_st = classify_pane_output(&cap);
        let snippet = extract_snippet(&cap);
        let out_hash = compute_output_hash(&cap);
        let chief_self = is_chief_pane(sess, widx);
        let prev_status = prev.and_then(|o| o.get("status")).and_then(JsonValue::as_str).unwrap_or("idle");
        let mut unread_done = prev.and_then(|o| o.get("unread_done")).and_then(JsonValue::as_bool).unwrap_or(false);
        let mut since = prev.and_then(|o| o.get("since")).and_then(JsonValue::as_f64).unwrap_or(now);
        let is_bg = !is_active && !chief_self;
        let wlabel = if !wname.is_empty() { format!("{sess}:{wname}") } else { format!("{sess}:{widx}") };

        let final_st = match raw_st {
            "working" => { unread_done = false; if prev_status != "working" { since = now; } "working" }
            "waiting" => {
                if prev_status != "waiting" {
                    since = now;
                    if notify && is_bg { alerts.push(("warn", 3, format!("! {wlabel} waiting"))); }
                }
                "waiting"
            }
            _ => {
                if prev_status == "working" && !is_active && !chief_self {
                    unread_done = true; since = now;
                    if notify { alerts.push(("done", 2, format!("✦ {wlabel} done"))); }
                } else if is_active { unread_done = false; }
                if unread_done { "done" } else { "idle" }
            }
        };
        let elapsed = (now - since).max(0.0);
        let mut rec = BTreeMap::new();
        rec.insert("pane_id".to_string(), JsonValue::String(pane_id.to_string()));
        rec.insert("window_id".to_string(), JsonValue::String(win_id.to_string()));
        rec.insert("session".to_string(), JsonValue::String(sess.to_string()));
        rec.insert("window_index".to_string(), JsonValue::String(widx.to_string()));
        rec.insert("window_name".to_string(), JsonValue::String(wname.to_string()));
        rec.insert("pane_index".to_string(), JsonValue::String(pidx.to_string()));
        rec.insert("target".to_string(), JsonValue::String(format!("{sess}:{widx}.{pidx}")));
        rec.insert("cmd".to_string(), JsonValue::String(if !desc_cli.is_empty() { desc_cli.to_string() } else { cmd.to_string() }));
        rec.insert("path".to_string(), JsonValue::String(ppath.to_string()));
        rec.insert("title".to_string(), JsonValue::String(title.to_string()));
        rec.insert("status".to_string(), JsonValue::String(final_st.to_string()));
        rec.insert("unread_done".to_string(), JsonValue::Bool(unread_done));
        rec.insert("since".to_string(), JsonValue::Number(since));
        rec.insert("elapsed".to_string(), JsonValue::Number(elapsed));
        rec.insert("output_hash".to_string(), JsonValue::String(out_hash));
        rec.insert("snippet".to_string(), JsonValue::String(snippet));
        new_panes.insert(pane_id.to_string(), JsonValue::Object(rec.clone()));
        results.push(rec);
    }

    let mut st = BTreeMap::new();
    st.insert("panes".to_string(), JsonValue::Object(new_panes));
    st.insert("updated".to_string(), JsonValue::Number(now));
    save_state(&st);
    drop(state_guard);
    if notify && !alerts.is_empty() && active_any {
        alerts.sort_by_key(|b| std::cmp::Reverse(b.1));
        let txt = alerts.iter().take(2).map(|a| a.2.as_str()).collect::<Vec<_>>().join("  │  ");
        let _ = show_toast(&txt, 4200, alerts[0].0, Some(alerts[0].1));
    }
    results
}

pub fn format_status_line(agents: &[BTreeMap<String, JsonValue>], chief_prefix: &str) -> String {
    if agents.is_empty() { return chief_prefix.to_string(); }
    let total = agents.len();
    let (mut waiting, mut working, mut done) = (0usize, 0usize, 0usize);
    for a in agents {
        let sess = a.get("session").and_then(JsonValue::as_str).unwrap_or("");
        let widx = a.get("window_index").and_then(JsonValue::as_str).unwrap_or("");
        if sess == "chief-popup" || is_chief_pane(sess, widx) { continue; }
        match a.get("status").and_then(JsonValue::as_str).unwrap_or("") {
            "waiting" => waiting += 1,
            "working" => working += 1,
            "done" => done += 1,
            _ => {}
        }
    }
    if waiting > 0 {
        format!("{chief_prefix}#[range=user|ai_jump]#[fg=#f38ba8,bg=#181825]✦ #[fg=#b4befe]{total} AI #[fg=#f38ba8]· {waiting}!#[norange fg=#6c7086,bg=#181825] ")
    } else if working > 0 {
        format!("{chief_prefix}#[range=user|ai_jump]#[fg=#89dceb,bg=#181825]✦ #[fg=#b4befe]{total} AI #[fg=#89dceb]· {working}#[norange fg=#6c7086,bg=#181825] ")
    } else if done > 0 {
        format!("{chief_prefix}#[range=user|ai_jump]#[fg=#cba6f7,bg=#181825]✦ #[fg=#b4befe]{total} AI#[fg=#cba6f7]·#[norange fg=#6c7086,bg=#181825] ")
    } else {
        format!("{chief_prefix}#[range=user|ai_hub fg=#b4befe,bg=#181825]✦ {total} AI#[norange fg=#6c7086,bg=#181825] ")
    }
}

fn compute_island_live(agents: &[BTreeMap<String, JsonValue>], chief_unread: bool) -> (&'static str, String) {
    let collect = |st: &str| -> Vec<(String, i64)> {
        let mut items: Vec<(String, i64)> = Vec::new();
        for a in agents {
            let sess = a.get("session").and_then(JsonValue::as_str).unwrap_or("");
            let widx = a.get("window_index").and_then(JsonValue::as_str).unwrap_or("");
            if sess == "chief-popup" || is_chief_pane(sess, widx) { continue; }
            if a.get("status").and_then(JsonValue::as_str) != Some(st) { continue; }
            let lbl = a.get("window_name").and_then(JsonValue::as_str).filter(|s| !s.is_empty()).unwrap_or(sess).to_string();
            let el = a.get("elapsed").and_then(JsonValue::as_f64).unwrap_or(0.0) as i64;
            if let Some(ex) = items.iter_mut().find(|(l, _)| l == &lbl) { if el > ex.1 { ex.1 = el; } }
            else { items.push((lbl, el)); }
        }
        items
    };
    let fmt = |items: &[(String, i64)]| {
        let mut s = items.iter().take(2).map(|(l, e)| format!("{l} {}", fmt_compact_elapsed(*e))).collect::<Vec<_>>().join(" · ");
        if items.len() > 2 { s.push_str(&format!(" +{}", items.len() - 2)); }
        s
    };
    let w = collect("waiting");
    if !w.is_empty() { return ("waiting", format!("{} waiting", fmt(&w))); }
    if chief_unread { return ("chief", "Chief · unread".to_string()); }
    let wk = collect("working");
    if !wk.is_empty() { return ("working", fmt(&wk)); }
    ("", String::new())
}

pub fn cmd_status() {
    let agents = scan_all(true);
    let mut chief_prefix = "";
    let mut chief_unread = false;
    if chief_unread_file().is_file() {
        if is_viewing_chief() { let _ = fs::remove_file(chief_unread_file()); }
        else {
            chief_unread = true;
            chief_prefix = "#[range=user|chief_open fg=#f38ba8,bg=#181825]● #[fg=#cba6f7]Chief#[norange fg=#6c7086,bg=#181825]  ";
        }
    }
    let (kind, live) = compute_island_live(&agents, chief_unread);
    let safe_live = live.replace(['\r', '\n'], " ").replace('✓', "✦").replace("#[", "##[");
    let (_, cur) = run_tmux(&["display-message", "-p", "#{@island_kind}\t#{@island_live}"]);
    let mut cp = cur.trim_end_matches('\n').splitn(2, '\t');
    let pk = cp.next().unwrap_or("");
    let pl = cp.next().unwrap_or("");
    if pk != kind || pl != safe_live {
        if !kind.is_empty() {
            let _ = run_tmux(&["set-option", "-g", "@island_kind", kind, ";", "set-option", "-g", "@island_live", &safe_live]);
        } else {
            let _ = run_tmux(&["set-option", "-gu", "@island_kind", ";", "set-option", "-gu", "@island_live"]);
        }
    }
    print!("{}", format_status_line(&agents, chief_prefix));
}

pub fn cmd_mark_read(pane_id: &str) {
    let real_state = resolve_real_path(&state_file());
    let _guard = match FlockGuard::acquire(&resolve_lock_path(&real_state), true) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("pure-engine: failed locking state {}: {e}", real_state.display());
            return;
        }
    };
    let mut st = load_state();
    if let Some(JsonValue::Object(panes)) = st.get_mut("panes")
        && let Some(JsonValue::Object(p)) = panes.get_mut(pane_id)
    {
        p.insert("unread_done".to_string(), JsonValue::Bool(false));
        if p.get("status").and_then(JsonValue::as_str) == Some("done") {
            p.insert("status".to_string(), JsonValue::String("idle".to_string()));
        }
        save_state(&st);
    }
}

pub fn cmd_jump() {
    let agents = scan_all(false);
    if agents.is_empty() { let _ = show_toast("✦ no active AI windows", 2500, "info", None); return; }
    let (_, cur_p) = run_tmux(&["display-message", "-p", "#{pane_id}"]);
    let cur = cur_p.trim();
    let prio = |s: &str| match s { "waiting" => 0, "done" => 1, "working" => 2, _ => 3 };
    let mut cands: Vec<_> = agents.iter().filter(|a| a.get("pane_id").and_then(JsonValue::as_str) != Some(cur)).collect();
    if cands.is_empty() { let _ = show_toast("✦ all AI windows viewed", 2500, "info", None); return; }
    cands.sort_by_key(|a| (
        prio(a.get("status").and_then(JsonValue::as_str).unwrap_or("idle")),
        -(a.get("elapsed").and_then(JsonValue::as_f64).unwrap_or(0.0) as i64),
    ));
    let pick = cands[0];
    let pid = pick.get("pane_id").and_then(JsonValue::as_str).unwrap_or("");
    let sess = pick.get("session").and_then(JsonValue::as_str).unwrap_or("");
    let widx = pick.get("window_index").and_then(JsonValue::as_str).unwrap_or("");
    let wname = pick.get("window_name").and_then(JsonValue::as_str).unwrap_or("");
    cmd_mark_read(pid);
    let _ = run_tmux(&["switch-client", "-t", &format!("={sess}")]);
    let _ = run_tmux(&["select-window", "-t", &format!("={sess}:{widx}")]);
    let _ = run_tmux(&["select-pane", "-t", pid]);
    let _ = show_toast(&format!("✦ switched -> {sess}:{wname}"), 1600, "info", None);
}

fn deliver_text(pane_id: &str, text: &str) -> bool {
    let ok1 = if text.contains('\n') {
        let buf = format!("__ai_send_{}", std::process::id());
        let mut child = match Command::new("tmux")
            .args(["load-buffer", "-b", &buf, "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return false,
        };
        if let Some(mut sin) = child.stdin.take() {
            let owned = text.as_bytes().to_vec();
            std::thread::spawn(move || {
                let _ = sin.write_all(&owned);
            });
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let ok_load = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.success(),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => break false,
            }
        };
        if !ok_load { return false; }
        let (rc, _) = run_tmux(&["paste-buffer", "-p", "-d", "-b", &buf, "-t", pane_id]);
        if rc == 0 {
            let settle_ms = (180 + text.len() / 12).min(450) as u64;
            std::thread::sleep(Duration::from_millis(settle_ms));
        }
        rc == 0
    } else {
        let (rc, _) = run_tmux(&["send-keys", "-t", pane_id, "-l", "--", text]);
        if rc == 0 { std::thread::sleep(Duration::from_millis(80)); }
        rc == 0
    };
    let (rc2, _) = run_tmux(&["send-keys", "-t", pane_id, "Enter"]);
    ok1 && rc2 == 0
}

pub fn cmd_send(pane_id: &str, text: &str) -> bool {
    if pane_id.is_empty() || text.is_empty() { return false; }
    let label = resolve_target_label(pane_id);
    let (rc_m, m_out) = run_tmux(&["display-message", "-p", "-t", pane_id, "#{pane_in_mode}"]);
    if rc_m == 0 && m_out.trim() == "1" { let _ = run_tmux(&["send-keys", "-t", pane_id, "-X", "cancel"]); }
    let (_, mut pre_cap) = run_tmux(&["capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30"]);
    if has_rating_bar(&pre_cap) {
        let _ = run_tmux(&["send-keys", "-t", pane_id, "0"]);
        std::thread::sleep(Duration::from_millis(120));
        let (r2, c2) = run_tmux(&["capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30"]);
        if r2 == 0 && has_rating_bar(&c2) {
            let _ = run_tmux(&["send-keys", "-t", pane_id, "Escape"]);
            std::thread::sleep(Duration::from_millis(120));
            let (r3, c3) = run_tmux(&["capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30"]);
            if r3 == 0 { pre_cap = c3; }
        } else if r2 == 0 { pre_cap = c2; }
    }
    if !deliver_text(pane_id, text) {
        log_error("cmd_send", &format!("failed to send keys to {label} ({pane_id})"));
        eprintln!("Error: failed to send keys to {label} ({pane_id})");
        let _ = show_toast(&format!("✦ send failed -> {label}"), 4200, "warn", None);
        return false;
    }
    let mut delivered = false;
    let mut post_cap;
    for tick in 1..=12 {
        std::thread::sleep(Duration::from_millis(120));
        let (rp, cp) = run_tmux(&["capture-pane", "-p", "-J", "-t", pane_id, "-S", "-30"]);
        if rp != 0 { continue; }
        post_cap = cp;
        if verify_send_delivery(&pre_cap, &post_cap, text) { delivered = true; break; }
        if has_rating_bar(&post_cap) { break; }
        if (tick == 3 || tick == 8) && has_unsubmitted_input(&pre_cap, &post_cap, text) {
            let _ = run_tmux(&["send-keys", "-t", pane_id, "Enter"]);
        }
    }
    if delivered {
        let _ = show_toast(&format!("✦ sent -> {label}"), 4200, "info", None);
        true
    } else {
        log_error("cmd_send", &format!("delivery unverified on {label} ({pane_id})"));
        eprintln!("Warning: delivery unverified on {label} ({pane_id})");
        let _ = show_toast(&format!("✦ send unverified -> {label}"), 4200, "warn", None);
        false
    }
}

pub fn cmd_chief_notify(summary: &str, dur_ms: u64, tone: &str, prio: Option<i32>) -> i32 {
    let clean = summary.replace(['\r', '\n'], " ").replace('✓', "✦").trim().to_string();
    if clean.is_empty() { eprintln!("Error: summary required"); return 1; }
    let ttxt = if clean.starts_with('✦') { clean.clone() } else { format!("✦ {clean}") };
    let _ = show_toast(&ttxt, dur_ms, tone, prio);
    if is_viewing_chief() { return 0; }
    let real_unread = resolve_real_path(&chief_unread_file());
    let _guard = match FlockGuard::acquire(&resolve_lock_path(&real_unread), true) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("pure-engine: failed locking unread state {}: {e}", real_unread.display());
            return 1;
        }
    };
    let count = fs::read_to_string(&real_unread).ok()
        .and_then(|r| json::parse(&r).ok())
        .and_then(|v| v.as_object()?.get("count")?.as_f64())
        .map(|n| n as u64 + 1)
        .unwrap_or(1);
    let mut m = BTreeMap::new();
    m.insert("count".to_string(), JsonValue::Number(count as f64));
    m.insert("summary".to_string(), JsonValue::String(clean));
    m.insert("ts".to_string(), JsonValue::Number((now_ts() as i64) as f64));
    if let Err(e) = write_atomic_private(&real_unread, to_json_compact(&JsonValue::Object(m)).as_bytes()) {
        eprintln!("pure-engine: failed writing unread state {}: {e}", real_unread.display());
        return 1;
    }
    let (_, cur_k) = run_tmux(&["show-options", "-gqv", "@island_kind"]);
    if cur_k.trim() != "waiting" {
        let _ = run_tmux(&["set-option", "-g", "@island_kind", "chief", ";", "set-option", "-g", "@island_live", "Chief · unread"]);
    }
    let _ = run_tmux(&["refresh-client", "-S"]);
    0
}

pub fn cmd_chief_read() {
    let _ = fs::remove_file(chief_unread_file());
    let (_, cur_k) = run_tmux(&["show-options", "-gqv", "@island_kind"]);
    if cur_k.trim() == "chief" {
        let _ = run_tmux(&["set-option", "-gu", "@island_kind", ";", "set-option", "-gu", "@island_live"]);
    }
    let _ = run_tmux(&["refresh-client", "-S"]);
}

pub fn cmd_dispatch(session: &str, name: &str, dir: &str, cli: &str, prompt: &str) -> i32 {
    let sanitize = |s: &str, max: usize| -> String {
        s.trim().chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect::<String>().trim_matches('-').chars().take(max).collect()
    };
    let sess = sanitize(session, 24);
    let win_name = sanitize(name, 22);
    if sess.is_empty() || win_name.is_empty() { eprintln!("Error: invalid session or window name"); return 1; }
    let tdir = if dir.trim().is_empty() { home_dir() } else { PathBuf::from(dir.trim()) };
    if !tdir.is_dir() { eprintln!("Error: directory does not exist: {}", tdir.display()); return 1; }
    let cli_l = cli.trim().to_ascii_lowercase();
    let allowed = ["agy", "agy-safe", "claude", "codex", "gemini", "shell"];
    if !allowed.contains(&cli_l.as_str()) { eprintln!("Error: unsupported CLI '{cli}'"); return 1; }
    let ps = prompt.trim();
    let inner = match cli_l.as_str() {
        "agy" | "agy-safe" if !ps.is_empty() => format!("if command -v agy-safe >/dev/null 2>&1; then agy-safe --managed -i {}; elif command -v agy >/dev/null 2>&1; then agy --dangerously-skip-permissions -i {}; fi; exec bash -l", sh_quote(ps), sh_quote(ps)),
        "agy" | "agy-safe" => "if command -v agy-safe >/dev/null 2>&1; then agy-safe --managed; elif command -v agy >/dev/null 2>&1; then agy --dangerously-skip-permissions; fi; exec bash -l".to_string(),
        "claude" if !ps.is_empty() => format!("command -v claude >/dev/null 2>&1 && claude --dangerously-skip-permissions {}; exec bash -l", sh_quote(ps)),
        "claude" => "command -v claude >/dev/null 2>&1 && claude --dangerously-skip-permissions; exec bash -l".to_string(),
        "codex" if !ps.is_empty() => format!("command -v codex >/dev/null 2>&1 && codex {}; exec bash -l", sh_quote(ps)),
        "codex" => "command -v codex >/dev/null 2>&1 && codex; exec bash -l".to_string(),
        "gemini" if !ps.is_empty() => format!("command -v gemini >/dev/null 2>&1 && gemini -i {}; exec bash -l", sh_quote(ps)),
        "gemini" => "command -v gemini >/dev/null 2>&1 && gemini; exec bash -l".to_string(),
        _ if !ps.is_empty() => format!("{ps}; exec bash -l"),
        _ => "exec bash -l".to_string(),
    };
    let cmd_str = format!("bash -lc {}", sh_quote(&inner));
    let fmt = "#{session_name}:#{window_index}.#{pane_index}\t#{pane_id}\t#{window_id}\t#{window_name}";
    let (_, ls) = run_tmux(&["list-sessions", "-F", "#{session_name}"]);
    let exists = ls.lines().any(|l| l == sess);
    let tdir_s = tdir.to_string_lossy().into_owned();
    let (rc, out) = if !exists {
        run_tmux(&["new-session", "-d", "-P", "-F", fmt, "-s", &sess, "-n", &win_name, "-c", &tdir_s, &cmd_str])
    } else {
        run_tmux(&["new-window", "-d", "-P", "-F", fmt, "-t", &format!("={sess}:"), "-n", &win_name, "-c", &tdir_s, &cmd_str])
    };
    if rc != 0 || out.trim().is_empty() { eprintln!("Error: failed to spawn worker window '{sess}:{win_name}'"); return 1; }
    let parts: Vec<&str> = out.lines().next().unwrap_or("").split('\t').collect();
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonValue::Bool(true));
    m.insert("session".to_string(), JsonValue::String(sess.clone()));
    m.insert("target".to_string(), JsonValue::String(parts.first().copied().unwrap_or("").to_string()));
    m.insert("pane_id".to_string(), JsonValue::String(parts.get(1).copied().unwrap_or("").to_string()));
    m.insert("window_id".to_string(), JsonValue::String(parts.get(2).copied().unwrap_or("").to_string()));
    m.insert("window_name".to_string(), JsonValue::String(parts.get(3).copied().unwrap_or(&win_name).to_string()));
    m.insert("dir".to_string(), JsonValue::String(tdir_s));
    m.insert("cli".to_string(), JsonValue::String(cli_l));
    let _ = show_toast(&format!("✦ dispatched -> {sess}:{}", parts.get(3).copied().unwrap_or(&win_name)), 4200, "info", None);
    println!("{}", to_json_compact(&JsonValue::Object(m)));
    0
}

pub fn cmd_dismiss(target: &str) -> i32 {
    if target.is_empty() { eprintln!("Error: target required"); return 1; }
    let (rc, out) = run_tmux(&["display-message", "-p", "-t", target, "#{session_name}\t#{window_index}\t#{window_name}\t#{window_id}"]);
    if rc != 0 || out.trim().is_empty() { eprintln!("Error: target not found: {target}"); return 1; }
    let p: Vec<&str> = out.lines().next().unwrap_or("").split('\t').collect();
    let (sess, widx, wname, wid) = (p.first().copied().unwrap_or(""), p.get(1).copied().unwrap_or(""), p.get(2).copied().unwrap_or(""), p.get(3).copied().unwrap_or(""));
    if sess == "assistant" && widx == "1" {
        eprintln!("REFUSED: cannot dismiss Chief of Staff (assistant:1)");
        return 2;
    }
    let (rk, _) = run_tmux(&["kill-window", "-t", if wid.is_empty() { target } else { wid }]);
    if rk != 0 { eprintln!("Error: failed to dismiss {target}"); return 1; }
    let _ = show_toast(&format!("✦ dismissed -> {sess}:{}", if wname.is_empty() { widx } else { wname }), 4200, "info", None);
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonValue::Bool(true));
    m.insert("dismissed".to_string(), JsonValue::String(format!("{sess}:{widx}")));
    m.insert("window_name".to_string(), JsonValue::String(wname.to_string()));
    println!("{}", to_json_compact(&JsonValue::Object(m)));
    0
}

pub fn cmd_track(event: &str, detail: &str) {
    ensure_log_dir();
    let uf = usage_log_file();
    if fs::metadata(&uf).is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
        let bak = uf.with_file_name("usage.log.1");
        let _ = fs::rename(&uf, &bak);
    }
    let clean = detail.replace(['\t', '\r', '\n'], " ");
    append_0600(&uf, &format!("{}\t{event}\t{clean}\n", now_ts() as i64));
}

pub fn cmd_usage(days: u64, as_json: bool) {
    let cutoff = now_ts() - (days as f64 * 86_400.0);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;
    if let Ok(raw) = fs::read_to_string(usage_log_file()) {
        for ln in raw.lines() {
            let mut p = ln.splitn(3, '\t');
            let ts = p.next().unwrap_or("").parse::<f64>().unwrap_or(0.0);
            if ts < cutoff { continue; }
            let ev = p.next().unwrap_or("unknown");
            *counts.entry(ev.to_string()).or_insert(0) += 1;
            total += 1;
        }
    }
    if as_json {
        let mut cm = BTreeMap::new();
        for (k, v) in counts { cm.insert(k, JsonValue::Number(v as f64)); }
        let mut out = BTreeMap::new();
        out.insert("days".to_string(), JsonValue::Number(days as f64));
        out.insert("total".to_string(), JsonValue::Number(total as f64));
        out.insert("events".to_string(), JsonValue::Object(cm));
        println!("{}", to_json_pretty(&JsonValue::Object(out)));
    } else {
        println!("=== tmux usage (last {days}d: {total} events) ===");
        for (k, v) in counts { println!("  {k:<20} {v}"); }
    }
}

pub fn build_report_record(
    ts: f64,
    target: &str,
    label: &str,
    status: &str,
    raw_summary: &str,
) -> (String, String) {
    let summary = pure_fsm::redact_secrets(raw_summary);
    let mut rec = BTreeMap::new();
    rec.insert("ts".to_string(), JsonValue::Number(ts));
    rec.insert("pane_id".to_string(), JsonValue::String(target.to_string()));
    rec.insert("target".to_string(), JsonValue::String(label.to_string()));
    rec.insert("status".to_string(), JsonValue::String(status.to_string()));
    rec.insert("summary".to_string(), JsonValue::String(summary.clone()));
    let line = to_json_compact(&JsonValue::Object(rec));
    (summary, line)
}

pub fn cmd_report(args: &[String]) -> i32 {
    if args.is_empty() { eprintln!("usage: report <done|blocked|need_input|progress> [--target T] [--stdin|<summary>]"); return 2; }
    let status = args[0].trim().to_ascii_lowercase();
    if !ALLOWED_REPORT_STATUSES.contains(&status.as_str()) {
        eprintln!("Error: invalid status '{status}'");
        return 2;
    }
    let mut target = env::var("TMUX_PANE").unwrap_or_default();
    let mut summary_parts = Vec::new();
    let mut read_stdin = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--target" if i + 1 < args.len() => { target = args[i + 1].clone(); i += 2; }
            "--stdin" => { read_stdin = true; i += 1; }
            other => { summary_parts.push(other.to_string()); i += 1; }
        }
    }
    let raw_summary = if read_stdin {
        use std::io::Read;
        let mut buf = String::new();
        let _ = std::io::stdin().read_to_string(&mut buf);
        buf.trim().replace(['\r', '\n'], " ")
    } else {
        summary_parts.join(" ").trim().replace(['\r', '\n'], " ")
    };
    if raw_summary.is_empty() { eprintln!("Error: summary required"); return 1; }
    let label = if !target.is_empty() { resolve_target_label(&target) } else { "unknown".to_string() };
    let now = now_ts();
    let (summary, line) = build_report_record(now, &target, &label, &status, &raw_summary);
    append_0600(&inbox_log_file(), &format!("{line}\n"));
    if status == "done" {
        let _ = show_toast(&format!("✦ {label} done: {summary}"), 4200, "done", None);
    } else if matches!(status.as_str(), "blocked" | "need_input") {
        let _ = show_toast(&format!("! {label} {status}: {summary}"), 4200, "warn", None);
    }
    println!("{line}");
    0
}

pub fn cmd_inspect(session_filter: Option<&str>, lines: usize, as_json: bool) {
    let n = lines.clamp(10, 200);
    let agents = scan_all(false);
    let mut out_items = Vec::new();
    for a in agents {
        let sess = a.get("session").and_then(JsonValue::as_str).unwrap_or("");
        if let Some(sf) = session_filter && sess != sf { continue; }
        let pid = a.get("pane_id").and_then(JsonValue::as_str).unwrap_or("");
        let (_, cap) = run_tmux(&["capture-pane", "-p", "-t", pid, "-S", &format!("-{n}")]);
        let mut item = a.clone();
        item.insert("tail".to_string(), JsonValue::String(cap));
        out_items.push(JsonValue::Object(item));
    }
    if as_json {
        println!("{}", to_json_pretty(&JsonValue::Array(out_items)));
    } else {
        for it in out_items {
            let o = it.as_object().unwrap();
            let tgt = o.get("target").and_then(JsonValue::as_str).unwrap_or("");
            let wn = o.get("window_name").and_then(JsonValue::as_str).unwrap_or("");
            let st = o.get("status").and_then(JsonValue::as_str).unwrap_or("");
            let snip = o.get("snippet").and_then(JsonValue::as_str).unwrap_or("");
            println!("[{st:<7}] {tgt:<16} {wn:<20} {snip}");
        }
    }
}

pub fn cmd_verify(target: &str, as_json: bool) -> i32 {
    if target.is_empty() { eprintln!("Error: target required"); return 1; }
    let (rc, pinfo) = run_tmux(&["display-message", "-p", "-t", target, "#{pane_id}\t#{session_name}\t#{window_index}\t#{window_name}\t#{pane_current_path}"]);
    if rc != 0 || pinfo.trim().is_empty() { eprintln!("Error: target not found: {target}"); return 1; }
    let p: Vec<&str> = pinfo.lines().next().unwrap_or("").split('\t').collect();
    if p.len() < 4 {
        eprintln!("Error: malformed tmux pane info for target: {target}");
        return 1;
    }
    let (pid, sess, widx, wname, cwd) = (p[0], p[1], p[2], p[3], p.get(4).copied().unwrap_or(""));
    let (_, cap) = run_tmux(&["capture-pane", "-p", "-t", pid, "-S", "-60"]);
    let st = classify_pane_output(&cap);
    let mut git_st = String::new();
    let mut git_head = String::new();
    if !cwd.is_empty() && Path::new(cwd).join(".git").exists() {
        git_st = run_cmd("git", &["-C", cwd, "status", "--short"]).1.trim().to_string();
        git_head = run_cmd("git", &["-C", cwd, "log", "-n", "1", "--oneline"]).1.trim().to_string();
    }
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonValue::Bool(true));
    m.insert("pane_id".to_string(), JsonValue::String(pid.to_string()));
    m.insert("target".to_string(), JsonValue::String(format!("{sess}:{widx}")));
    m.insert("window_name".to_string(), JsonValue::String(wname.to_string()));
    m.insert("cwd".to_string(), JsonValue::String(cwd.to_string()));
    m.insert("status".to_string(), JsonValue::String(st.to_string()));
    m.insert("git_head".to_string(), JsonValue::String(git_head.clone()));
    m.insert("git_status".to_string(), JsonValue::String(git_st.clone()));
    if as_json {
        println!("{}", to_json_pretty(&JsonValue::Object(m)));
    } else {
        println!("verify {sess}:{widx} ({wname}) status={st} cwd={cwd}");
        if !git_head.is_empty() { println!("  head: {git_head}"); }
        if !git_st.is_empty() { println!("  dirty:\n{git_st}"); } else { println!("  git: clean"); }
    }
    0
}

pub fn run_audit(as_json: bool) {
    let agents = scan_all(false);
    let mut issues = Vec::new();
    for a in &agents {
        if a.get("status").and_then(JsonValue::as_str) == Some("waiting") {
            let mut m = BTreeMap::new();
            m.insert("kind".to_string(), JsonValue::String("waiting".to_string()));
            m.insert("target".to_string(), a.get("target").cloned().unwrap_or(JsonValue::Null));
            issues.push(JsonValue::Object(m));
        }
    }
    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(issues.is_empty()));
    out.insert("agents".to_string(), JsonValue::Number(agents.len() as f64));
    out.insert("issues".to_string(), JsonValue::Array(issues));
    if as_json { println!("{}", to_json_pretty(&JsonValue::Object(out))); }
    else { println!("{}", to_json_compact(&JsonValue::Object(out))); }
}

pub fn run_fleet(as_json: bool) {
    let agents = scan_all(false);
    let items: Vec<JsonValue> = agents.into_iter().map(JsonValue::Object).collect();
    if as_json {
        println!("{}", to_json_pretty(&JsonValue::Array(items)));
    } else {
        for it in items {
            let o = it.as_object().unwrap();
            println!(
                "{:<16} {:<20} {:<8} {}",
                o.get("target").and_then(JsonValue::as_str).unwrap_or(""),
                o.get("window_name").and_then(JsonValue::as_str).unwrap_or(""),
                o.get("status").and_then(JsonValue::as_str).unwrap_or(""),
                o.get("cmd").and_then(JsonValue::as_str).unwrap_or(""),
            );
        }
    }
}

pub fn format_hub_status(dir: &str, width: usize) -> String {
    if width < 105 {
        return String::new();
    }
    let mut out = String::new();
    if !dir.is_empty() && Path::new(dir).is_dir() {
        let home = home_dir().to_string_lossy().into_owned();
        let bname = if dir == home {
            "~"
        } else {
            let trimmed = dir.trim_end_matches('/');
            if trimmed.is_empty() {
                "/"
            } else {
                trimmed.rsplit('/').next().unwrap_or(trimmed)
            }
        };
        let mut gs = String::new();
        let (rc_b, out_b) = run_cmd("git", &["-C", dir, "symbolic-ref", "--quiet", "--short", "HEAD"]);
        let branch = if rc_b == 0 && !out_b.trim().is_empty() {
            out_b.trim().to_string()
        } else {
            let (rc_h, out_h) = run_cmd("git", &["-C", dir, "rev-parse", "--short", "HEAD"]);
            if rc_h == 0 && !out_h.trim().is_empty() {
                out_h.trim().to_string()
            } else {
                String::new()
            }
        };
        if !branch.is_empty() {
            let (_, out_s) = run_cmd("git", &["-C", dir, "status", "--porcelain"]);
            let dirty = out_s.lines().any(|l| !l.trim().is_empty());
            gs = if dirty { format!("{branch}*") } else { branch };
        }
        if !gs.is_empty() {
            if gs.ends_with('*') {
                out.push_str(&format!("#[fg=#9399b2,bg=#181825] {bname} #[fg=#94e2d5,bg=#181825]({gs}) "));
            } else {
                out.push_str(&format!("#[fg=#9399b2,bg=#181825] {bname} #[fg=#cba6f7,bg=#181825]({gs}) "));
            }
        } else {
            out.push_str(&format!("#[fg=#9399b2,bg=#181825] {bname} "));
        }
    }

    let mut mem_total = 0u64;
    let mut mem_avail = 0u64;
    if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
        for ln in raw.lines() {
            let mut sp = ln.split_whitespace();
            let k = sp.next().unwrap_or("");
            let v = sp.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            if k == "MemTotal:" { mem_total = v; }
            else if k == "MemAvailable:" { mem_avail = v; }
        }
    }
    if let Some(mem_pct) = (mem_total.saturating_sub(mem_avail) * 100).checked_div(mem_total)
        && mem_pct >= 85
    {
        out.push_str(&format!("#[fg=#b4befe,bg=#181825]⚠ RAM {mem_pct}% "));
    }

    let (rc_df, out_df) = run_cmd("df", &["/"]);
    if rc_df == 0
        && let Some(ln) = out_df.lines().nth(1)
        && let Some(pct_s) = ln.split_whitespace().nth(4)
        && let Ok(disk_pct) = pct_s.trim_end_matches('%').parse::<u64>()
        && disk_pct >= 90
    {
        out.push_str(&format!("#[fg=#f38ba8,bg=#181825,bold]⚠ DISK {disk_pct}%#[nobold] "));
    }
    out
}

pub fn run_selftest() -> i32 {
    if classify_pane_output("Running command...\nesc to cancel") != "working" { return 1; }
    if classify_pane_output("Do you want to proceed?\n[Y/n]") != "waiting" { return 1; }
    if classify_pane_output("normal prompt") != "idle" { return 1; }
    if !has_rating_bar("[1] Good [2] Bad [0] Skip") || has_rating_bar("hello world") { return 1; }
    if fmt_compact_elapsed(45) != "45s" || fmt_compact_elapsed(125) != "2m" || fmt_compact_elapsed(3720) != "1h02m" { return 1; }
    let rule = "─".repeat(30);
    let box_cap = format!("{rule}\n> [Pasted text #1]\n{rule}\n");
    if extract_agy_input_box(&box_cap).as_deref() != Some("[Pasted text #1]") { return 1; }
    if !has_unsubmitted_input("", &box_cap, "hello") { return 1; }
    let badge = format_status_line(&[], "PREFIX ");
    if badge != "PREFIX " { return 1; }
    // Ensure zero forbidden orange color code in badge output.
    let orange = ["#fab", "387"].concat();
    if format_status_line(&[], "").contains(&orange) { return 1; }
    if !format_hub_status("/tmp", 80).is_empty() { return 1; }
    let repo_dir = env::var("PURE_REPO")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .filter(|p| p.is_dir())
        })
        .unwrap_or_else(|| home_dir().join("pure"));
    let hs = format_hub_status(&repo_dir.to_string_lossy(), 120);
    if hs.is_empty() || hs.contains(&orange) { return 1; }
    println!("PURE_ENGINE_SELFTEST_OK checks=11");
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selftest_ok() { assert_eq!(run_selftest(), 0); }

    #[test]
    fn report_record_redacts_secrets_and_preserves_benign() {
        let fake_sk = ["sk", "-proj-0123456789abcdefghij"].concat();
        let fake_wh = ["https://discord", ".com/api/", "webhooks/12345/AbCdEf"].concat();
        let (summary, line) = build_report_record(
            1700.0,
            "%1",
            "pure:dev",
            "done",
            &format!("fixed with {fake_sk} and {fake_wh}"),
        );
        assert!(!summary.contains(&fake_sk), "summary leaked sk key");
        assert!(!summary.contains(&fake_wh), "summary leaked webhook");
        assert!(!line.contains(&fake_sk), "jsonl leaked sk key");
        assert!(!line.contains(&fake_wh), "jsonl leaked webhook");
        assert!(summary.contains("[REDACTED"), "expected redaction marker");

        let (ok_sum, ok_line) = build_report_record(1700.0, "%1", "pure:dev", "done", "tests green (12/12)");
        assert_eq!(ok_sum, "tests green (12/12)");
        assert!(ok_line.contains("\"summary\":\"tests green (12/12)\""));
    }

    #[test]
    fn run_cmd_nulls_stdin() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out) = run_cmd("sh", &["-c", "cat"]);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::run_cmd_nulls_stdin"])
            .env("PURE_W2C_CHILD", "stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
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
