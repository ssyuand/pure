//! Unified control-plane CLI for Pure v2 (`pure` parity, cold Catppuccin Mocha palette).

pub mod hygiene;
pub mod setup;
pub use hygiene::cmd_hygiene;
pub use setup::cmd_setup;
pub use pure_common::json;

use json::{JsonValue, push_json_str};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Cold Catppuccin Mocha ANSI truecolor (zero orange).
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const MAUVE: &str = "\x1b[38;2;203;166;247m";
const LAVENDER: &str = "\x1b[38;2;180;190;254m";
const SKY: &str = "\x1b[38;2;137;220;235m";
const BLUE: &str = "\x1b[38;2;137;180;250m";
const TEAL: &str = "\x1b[38;2;148;226;213m";
const GREEN: &str = "\x1b[38;2;166;227;161m";
const YELLOW: &str = "\x1b[38;2;249;226;175m";
const RED: &str = "\x1b[38;2;243;139;168m";
const MUTED: &str = "\x1b[38;2;108;112;134m";
const TEXT: &str = "\x1b[38;2;205;214;244m";

pub fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn detect_pure_repo() -> PathBuf {
    if let Ok(ov) = env::var("PURE_REPO")
        && !ov.trim().is_empty()
    {
        return PathBuf::from(ov);
    }
    home_dir().join("pure")
}

/// Retired legacy scripts that must stay absent from the repository.
pub const RETIRED_LEGACY_SCRIPTS: &[&str] = &[
    ".github/scripts/hygiene-check.sh",
    "coo/debian/project-mail.py",
    "coo/debian/pure-learn.py",
    "coo/debian/pure-reflect.py",
    "coo/debian/pure-watchdog.py",
    "coo/debian/reply-lint.py",
    "coo/debian/tmux-ai-engine.py",
    "coo/debian/tmux-mcp.py",
    "coo/debian/yt-read.py",
    "coo/debian/scp-guard.sh",
    "coo/debian/ssh-guard.sh",
    "coo/debian/chat_fsm_spec_gen.py",
    "coo/scripts/pure-tasks.py",
    "coo/scripts/pure-task-dispatcher.py",
    "coo/scripts/gen-task-fsm.py",
    "coo/scripts/task_fsm_spec_gen.py",
    "coo/scripts/gen-fsm.py",
    "coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py",
    "coo/scripts/check-ci-pins.py",
    "coo/scripts/check-worktree-isolation.py",
];

fn use_color() -> bool {
    if env::var("NO_COLOR").is_ok_and(|v| !v.is_empty()) {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn paint(text: &str, codes: &[&str]) -> String {
    if !use_color() || codes.is_empty() {
        return text.to_string();
    }
    let mut out = String::new();
    for c in codes {
        out.push_str(c);
    }
    out.push_str(text);
    out.push_str(RESET);
    out
}

fn badge(ok: bool) -> String {
    if ok {
        paint("✓", &[GREEN])
    } else {
        paint("✕", &[RED])
    }
}

fn is_executable(path: &Path) -> bool {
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

pub fn resolve_tool(name: &str, prefer_debian: bool) -> Option<PathBuf> {
    let home = home_dir();
    let repo = detect_pure_repo();
    let cands = if prefer_debian {
        vec![
            home.join(".config/debian").join(name),
            repo.join("coo/debian").join(name),
            home.join(".local/bin").join(name),
        ]
    } else {
        vec![
            home.join(".local/bin").join(name),
            repo.join("coo/bin").join(name),
            home.join(".config/debian").join(name),
        ]
    };
    for c in cands {
        if is_executable(&c) {
            return Some(c);
        }
    }
    if let Ok(pv) = env::var("PATH") {
        for d in pv.split(':') {
            let c = Path::new(d).join(name);
            if is_executable(&c) {
                return Some(c);
            }
        }
    }
    None
}

pub fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    timeout_s: f64,
    cwd: Option<&Path>,
) -> (i32, String, String) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let rc = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                1
            };
            return (rc, String::new(), e.to_string());
        }
    };
    let out_h = child.stdout.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let err_h = child.stderr.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.5));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    if timed_out {
        return (124, String::new(), format!("timeout after {timeout_s:.0}s"));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    (status.and_then(|s| s.code()).unwrap_or(-1), out_s, err_s)
}

fn parse_json_obj(raw: &str) -> Option<BTreeMap<String, JsonValue>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(JsonValue::Object(m)) = json::parse(trimmed) {
        return Some(m);
    }
    for line in trimmed.lines().rev() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}')
            && let Ok(JsonValue::Object(m)) = json::parse(t)
        {
            return Some(m);
        }
    }
    None
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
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
    (y, m as i64, d as i64)
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn utc_now_iso() -> String {
    let secs = now_epoch_secs();
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn parse_iso_epoch(raw: &str) -> Option<i64> {
    pure_common::time::parse_iso_epoch(raw).map(|ts| ts.floor() as i64)
}

fn format_age(iso_opt: Option<&str>) -> String {
    let Some(iso) = iso_opt else {
        return "unknown".to_string();
    };
    let Some(ts) = parse_iso_epoch(iso) else {
        return "unknown".to_string();
    };
    let delta = (now_epoch_secs() - ts).max(0);
    if delta < 60 {
        format!("{delta}s")
    } else if delta < 3600 {
        format!("{}m", delta / 60)
    } else if delta < 86_400 {
        format!("{}h{:02}m", delta / 3600, (delta % 3600) / 60)
    } else {
        format!("{}d", delta / 86_400)
    }
}

fn fmt_compact(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Maximum raw UTF-8 bytes allowed when reading the pinned conversation ID file.
pub const PINNED_CONV_ID_MAX_BYTES: usize = 256;

/// Reads the pinned `chief-conversation-id` file using `O_NOFOLLOW | O_NONBLOCK`,
/// regular-file verification, and a `256`-byte read cap.
pub fn read_pinned_conv_id_from(path: &Path) -> Option<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take((PINNED_CONV_ID_MAX_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > PINNED_CONV_ID_MAX_BYTES {
        return None;
    }
    let raw = String::from_utf8(buf).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn read_pinned_conv_id() -> Option<String> {
    let p = home_dir().join(".local/state/assistant/chief-conversation-id");
    read_pinned_conv_id_from(&p)
}

fn find_chief_agy_pid(conv_id: Option<&str>) -> (Option<u32>, Option<i32>) {
    let Ok(rd) = fs::read_dir("/proc") else {
        return (None, None);
    };
    let mut found = None;
    for entry in rd.filter_map(Result::ok) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let argv: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let Some(a0) = argv.first() else {
            continue;
        };
        if Path::new(a0).file_name().and_then(|n| n.to_str()) != Some("agy") {
            continue;
        }
        if let Some(cid) = conv_id
            && let Some(pos) = argv.iter().position(|a| a == "--conversation")
            && argv.get(pos + 1).map(String::as_str) == Some(cid)
        {
            found = Some(pid);
            break;
        }
    }
    let oom = found.and_then(|pid| {
        fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
    });
    (found, oom)
}

pub struct ChiefStatus {
    pub service: String,
    pub active: bool,
    pub agy_pid: Option<u32>,
    pub oom_score_adj: Option<i32>,
    pub watchdog_timer: String,
    pub watchdog_active: bool,
    pub portal: String,
    pub conv_id_short: Option<String>,
}

impl ChiefStatus {
    pub fn to_json(&self) -> String {
        let opt_s = |o: &Option<String>| o.as_deref().map_or_else(|| "null".to_string(), |s| {
            let mut b = String::new();
            push_json_str(&mut b, s);
            b
        });
        let pid_j = self.agy_pid.map_or_else(|| "null".to_string(), |p| p.to_string());
        let oom_j = self.oom_score_adj.map_or_else(|| "null".to_string(), |o| o.to_string());
        let mut out = String::from("{\"service\":");
        push_json_str(&mut out, &self.service);
        out.push_str(&format!(
            ",\"active\":{},\"agy_pid\":{pid_j},\"oom_score_adj\":{oom_j},\"watchdog_timer\":",
            self.active
        ));
        push_json_str(&mut out, &self.watchdog_timer);
        out.push_str(&format!(",\"watchdog_active\":{},\"portal\":", self.watchdog_active));
        push_json_str(&mut out, &self.portal);
        out.push_str(&format!(",\"conv_id_short\":{}}}", opt_s(&self.conv_id_short)));
        out
    }
}

pub fn collect_chief() -> ChiefStatus {
    let conv_id = read_pinned_conv_id();
    let (rc_c, out_c, _) = run_cmd_timeout("systemctl", &["is-active", "chief-core.service"], 3.0, None);
    let (rc_w, out_w, _) = run_cmd_timeout("systemctl", &["is-active", "chief-watchdog.timer"], 3.0, None);
    let (agy_pid, oom_score_adj) = find_chief_agy_pid(conv_id.as_deref());
    let mut portal = "absent".to_string();
    let (rc_t, out_t, _) = run_cmd_timeout(
        "tmux",
        &["list-windows", "-t", "assistant", "-F", "#{window_index}|#{window_name}"],
        3.0,
        None,
    );
    if rc_t == 0 {
        for ln in out_t.lines() {
            let parts: Vec<&str> = ln.split('|').collect();
            if parts.first() == Some(&"1") {
                portal = format!("assistant:1 ({})", parts.get(1).copied().unwrap_or("ok"));
                break;
            }
        }
    }
    let svc = out_c.trim();
    let wd = out_w.trim();
    let conv_id_short = conv_id.map(|s| {
        if s.chars().count() <= 8 {
            s
        } else {
            let short: String = s.chars().take(8).collect();
            format!("{short}...")
        }
    });
    ChiefStatus {
        service: if svc.is_empty() { format!("rc={rc_c}") } else { svc.to_string() },
        active: rc_c == 0 && svc == "active",
        agy_pid,
        oom_score_adj,
        watchdog_timer: if wd.is_empty() { format!("rc={rc_w}") } else { wd.to_string() },
        watchdog_active: rc_w == 0 && wd == "active",
        portal,
        conv_id_short,
    }
}

pub struct DiscordStatus {
    pub service: String,
    pub active: bool,
    pub ok: bool,
    pub state: String,
    pub heartbeat_ms: Option<i64>,
    pub unread_count: u64,
}

impl DiscordStatus {
    pub fn to_json(&self) -> String {
        let hb_j = self.heartbeat_ms.map_or_else(|| "null".to_string(), |v| v.to_string());
        let mut out = String::from("{\"service\":");
        push_json_str(&mut out, &self.service);
        out.push_str(&format!(",\"active\":{},\"ok\":{},\"state\":", self.active, self.ok));
        push_json_str(&mut out, &self.state);
        out.push_str(&format!(",\"heartbeat_ms\":{hb_j},\"unread_count\":{}}}", self.unread_count));
        out
    }
}

pub fn collect_discord() -> DiscordStatus {
    let (rc_s, out_s, _) = run_cmd_timeout("systemctl", &["--user", "is-active", "chief-discord.service"], 3.0, None);
    let svc = out_s.trim();
    let active = rc_s == 0 && svc == "active";
    let mut ok = false;
    let mut state = "UNKNOWN".to_string();
    let mut heartbeat_ms = None;
    let mut unread_count = 0u64;
    if let Some(tool) = resolve_tool("pure-discord", false) {
        let ts = tool.to_string_lossy().into_owned();
        let (_, out_h, _) = run_cmd_timeout(&ts, &["health", "--json"], 4.0, None);
        if let Some(obj) = parse_json_obj(&out_h) {
            ok = obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            if let Some(st) = obj.get("state").and_then(JsonValue::as_str) {
                state = st.to_string();
            }
            heartbeat_ms = obj.get("heartbeat_ms").and_then(JsonValue::as_f64).map(|n| n as i64);
            unread_count = obj
                .get("inbox")
                .and_then(JsonValue::as_object)
                .and_then(|i| i.get("unread_count"))
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.0) as u64;
        }
    }
    DiscordStatus {
        service: if svc.is_empty() { format!("rc={rc_s}") } else { svc.to_string() },
        active,
        ok,
        state,
        heartbeat_ms,
        unread_count,
    }
}

pub struct BackupStatus {
    pub timer: String,
    pub timer_active: bool,
    pub snapshot_id: Option<String>,
    pub age: String,
    pub integrity_check: String,
    pub snapshot_count: u64,
    pub remote_status: String,
    pub remote_ok: bool,
}

impl BackupStatus {
    pub fn to_json(&self) -> String {
        let snap_j = self.snapshot_id.as_deref().map_or_else(|| "null".to_string(), |s| {
            let mut b = String::new();
            push_json_str(&mut b, s);
            b
        });
        let mut out = String::from("{\"timer\":");
        push_json_str(&mut out, &self.timer);
        out.push_str(&format!(",\"timer_active\":{},\"snapshot_id\":{snap_j},\"age\":", self.timer_active));
        push_json_str(&mut out, &self.age);
        out.push_str(",\"integrity_check\":");
        push_json_str(&mut out, &self.integrity_check);
        out.push_str(&format!(",\"snapshot_count\":{},\"remote_status\":", self.snapshot_count));
        push_json_str(&mut out, &self.remote_status);
        out.push_str(&format!(",\"remote_ok\":{}}}", self.remote_ok));
        out
    }
}

pub fn collect_backup() -> BackupStatus {
    let (rc_t, out_t, _) = run_cmd_timeout("systemctl", &["--user", "is-active", "chief-context-backup.timer"], 3.0, None);
    let tmr = out_t.trim();
    let timer_active = rc_t == 0 && tmr == "active";
    let mut snapshot_id = None;
    let mut age = "unknown".to_string();
    let mut integrity_check = "missing".to_string();
    let mut snapshot_count = 0u64;
    let mut remote_status = "unknown".to_string();
    let mut remote_ok = false;
    if let Some(tool) = resolve_tool("chief-context-backup", false) {
        let ts = tool.to_string_lossy().into_owned();
        let (_, out_s, _) = run_cmd_timeout(&ts, &["--status"], 4.0, None);
        if let Some(obj) = parse_json_obj(&out_s) {
            snapshot_count = obj.get("snapshot_count").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
            let man = obj
                .get("manifest")
                .or_else(|| obj.get("latest_manifest"))
                .and_then(JsonValue::as_object);
            if let Some(m) = man {
                snapshot_id = m.get("snapshot_id").and_then(JsonValue::as_str).map(str::to_string);
                age = format_age(m.get("timestamp_utc").and_then(JsonValue::as_str));
                if let Some(ic) = m.get("integrity_check").and_then(JsonValue::as_str) {
                    integrity_check = ic.to_string();
                }
            }
            if let Some(rem) = obj
                .get("last_status")
                .and_then(JsonValue::as_object)
                .and_then(|ls| ls.get("remote"))
                .and_then(JsonValue::as_object)
            {
                if let Some(rs) = rem.get("status").and_then(JsonValue::as_str) {
                    remote_status = rs.to_string();
                }
                remote_ok = rem.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            }
        }
    }
    BackupStatus {
        timer: if tmr.is_empty() { format!("rc={rc_t}") } else { tmr.to_string() },
        timer_active,
        snapshot_id,
        age,
        integrity_check,
        snapshot_count,
        remote_status,
        remote_ok,
    }
}

pub struct ModelsStatus {
    pub model_count: u64,
    pub latest_release: Option<String>,
    pub latest_release_date: Option<String>,
    pub backup_key_configured: bool,
    pub in_tokens: u64,
    pub out_tokens: u64,
    pub cache_tokens: u64,
    pub quota_raw: Option<String>,
}

impl ModelsStatus {
    pub fn to_json(&self) -> String {
        let opt_s = |o: &Option<String>| o.as_deref().map_or_else(|| "null".to_string(), |s| {
            let mut b = String::new();
            push_json_str(&mut b, s);
            b
        });
        let q_part = match &self.quota_raw {
            Some(q) => format!(",\"quota\":{}", {
                let mut b = String::new();
                push_json_str(&mut b, q);
                b
            }),
            None => String::new(),
        };
        format!(
            "{{\"model_count\":{},\"latest_release\":{},\"latest_release_date\":{},\"backup_key_configured\":{},\"local_24h_tokens\":{{\"input_tokens\":{},\"output_tokens\":{},\"cache_read_tokens\":{}}}{q_part}}}",
            self.model_count,
            opt_s(&self.latest_release),
            opt_s(&self.latest_release_date),
            self.backup_key_configured,
            self.in_tokens,
            self.out_tokens,
            self.cache_tokens
        )
    }
}

pub fn collect_models(include_quota: bool) -> ModelsStatus {
    let mut model_count = 0u64;
    let mut latest_release = None;
    let mut latest_release_date = None;
    if let Some(mw) = resolve_tool("agy-model-watch", false) {
        let ms = mw.to_string_lossy().into_owned();
        let (_, out, _) = run_cmd_timeout(&ms, &["--status"], 4.0, None);
        if let Some(obj) = parse_json_obj(&out) {
            model_count = obj.get("model_count").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
            if let Some(rel) = obj.get("releases_latest").and_then(JsonValue::as_object) {
                latest_release = rel.get("version").and_then(JsonValue::as_str).map(str::to_string);
                latest_release_date = rel.get("date").and_then(JsonValue::as_str).map(str::to_string);
            }
        }
    }
    let mut backup_key_configured = false;
    let mut in_tokens = 0u64;
    let mut out_tokens = 0u64;
    let mut cache_tokens = 0u64;
    let mut quota_raw = None;
    if let Some(agy_safe) = resolve_tool("agy-safe", false) {
        let a_s = agy_safe.to_string_lossy().into_owned();
        let (_, out_api, _) = run_cmd_timeout(&a_s, &["api-usage", "--json"], 4.0, None);
        if let Some(obj) = parse_json_obj(&out_api) {
            backup_key_configured = obj.get("backup_key_configured").and_then(JsonValue::as_bool).unwrap_or(false);
            if let Some(tok) = obj.get("local_24h_tokens").and_then(JsonValue::as_object) {
                in_tokens = tok.get("input_tokens").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
                out_tokens = tok.get("output_tokens").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
                cache_tokens = tok.get("cache_read_tokens").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
            }
        }
        if include_quota {
            let (_, out_q, err_q) = run_cmd_timeout(&a_s, &["usage", "--json"], 12.0, None);
            let txt = if !out_q.trim().is_empty() { out_q.trim() } else { err_q.trim() };
            quota_raw = Some(txt.chars().take(500).collect());
        }
    }
    ModelsStatus {
        model_count,
        latest_release,
        latest_release_date,
        backup_key_configured,
        in_tokens,
        out_tokens,
        cache_tokens,
        quota_raw,
    }
}

pub struct HostStatus {
    pub ram_total_gib: f64,
    pub ram_avail_gib: f64,
    pub disk_total_gib: f64,
    pub disk_free_gib: f64,
    pub patrol_ok: bool,
    pub patrol_issues: usize,
    pub git_head: String,
    pub git_dirty: usize,
}

impl HostStatus {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"ram_total_gib\":{:.2},\"ram_avail_gib\":{:.2},\"disk_total_gib\":{:.1},\"disk_free_gib\":{:.1},\"patrol_ok\":{},\"patrol_issues\":{},\"git_head\":",
            self.ram_total_gib,
            self.ram_avail_gib,
            self.disk_total_gib,
            self.disk_free_gib,
            self.patrol_ok,
            self.patrol_issues
        );
        push_json_str(&mut out, &self.git_head);
        out.push_str(&format!(",\"git_dirty\":{}}}", self.git_dirty));
        out
    }
}

pub fn collect_host() -> HostStatus {
    let mut mem_total = 0u64;
    let mut mem_avail = 0u64;
    if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
        for ln in raw.lines() {
            let parts: Vec<&str> = ln.split_whitespace().collect();
            if parts.len() >= 2 {
                if parts[0] == "MemTotal:" {
                    mem_total = parts[1].parse::<u64>().unwrap_or(0) * 1024;
                } else if parts[0] == "MemAvailable:" {
                    mem_avail = parts[1].parse::<u64>().unwrap_or(0) * 1024;
                }
            }
        }
    }
    let mut disk_total = 0.0f64;
    let mut disk_free = 0.0f64;
    let (rc_df, out_df, _) = run_cmd_timeout("df", &["-P", "-B1", "/"], 3.0, None);
    if rc_df == 0
        && let Some(ln) = out_df.lines().nth(1)
    {
        let cols: Vec<&str> = ln.split_whitespace().collect();
        if cols.len() >= 4 {
            disk_total = cols[1].parse::<f64>().unwrap_or(0.0) / (1024.0 * 1024.0 * 1024.0);
            disk_free = cols[3].parse::<f64>().unwrap_or(0.0) / (1024.0 * 1024.0 * 1024.0);
        }
    }
    let mut patrol_ok = false;
    let mut patrol_issues = 0usize;
    if let Some(pp) = resolve_tool("pure-patrol", false) {
        let ps = pp.to_string_lossy().into_owned();
        let (_, out_p, _) = run_cmd_timeout(&ps, &["patrol-check", "--no-write"], 5.0, None);
        if let Some(obj) = parse_json_obj(&out_p) {
            patrol_ok = obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            patrol_issues = obj.get("issues").and_then(JsonValue::as_array).map_or(0, |a| a.len());
        }
    } else if let Some(eng) = resolve_tool("tmux-ai-engine.py", true) {
        let es = eng.to_string_lossy().into_owned();
        let (_, out_p, _) = run_cmd_timeout("python3", &[&es, "patrol-check", "--no-write"], 5.0, None);
        if let Some(obj) = parse_json_obj(&out_p) {
            patrol_ok = obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            patrol_issues = obj.get("issues").and_then(JsonValue::as_array).map_or(0, |a| a.len());
        }
    }
    let repo = detect_pure_repo();
    let mut git_head = "unknown".to_string();
    let mut git_dirty = 0usize;
    if repo.join(".git").exists() {
        let rs = repo.to_string_lossy().into_owned();
        let (rc_h, out_h, _) = run_cmd_timeout("git", &["-C", &rs, "rev-parse", "--short", "HEAD"], 3.0, None);
        if rc_h == 0 && !out_h.trim().is_empty() {
            git_head = out_h.trim().to_string();
        }
        let (rc_s, out_s, _) = run_cmd_timeout("git", &["-C", &rs, "status", "--porcelain"], 3.0, None);
        if rc_s == 0 {
            git_dirty = out_s.lines().filter(|l| !l.trim().is_empty()).count();
        }
    }
    HostStatus {
        ram_total_gib: mem_total as f64 / 1_073_741_824.0,
        ram_avail_gib: mem_avail as f64 / 1_073_741_824.0,
        disk_total_gib: disk_total,
        disk_free_gib: disk_free,
        patrol_ok,
        patrol_issues,
        git_head,
        git_dirty,
    }
}

pub struct FullStatus {
    pub timestamp_utc: String,
    pub elapsed_ms: u128,
    pub chief: ChiefStatus,
    pub discord: DiscordStatus,
    pub backup: BackupStatus,
    pub models: ModelsStatus,
    pub host: HostStatus,
}

impl FullStatus {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"timestamp_utc\":\"{}\",\"elapsed_ms\":{},\"chief\":{},\"discord\":{},\"backup\":{},\"models_api\":{},\"host\":{}}}",
            self.timestamp_utc,
            self.elapsed_ms,
            self.chief.to_json(),
            self.discord.to_json(),
            self.backup.to_json(),
            self.models.to_json(),
            self.host.to_json()
        )
    }

    pub fn render(&self) {
        let rule = paint(&"─".repeat(64), &[MUTED]);
        let stamp = format!("{} ({}ms)", self.timestamp_utc, self.elapsed_ms);
        println!("{}  {}", paint("◉ PURE v2 CONTROL PLANE", &[BOLD, MAUVE]), paint(&stamp, &[MUTED]));
        println!("{rule}");

        let c = &self.chief;
        let c_ok = c.active && c.watchdog_active && c.oom_score_adj == Some(-900);
        println!(
            "  {} {} svc={}  pid={}  oom={}  wd={}  portal={}  conv={}",
            badge(c_ok),
            paint("Chief   ", &[BOLD, LAVENDER]),
            c.service,
            c.agy_pid.map_or_else(|| "n/a".into(), |p| p.to_string()),
            c.oom_score_adj.map_or_else(|| "n/a".into(), |o| o.to_string()),
            c.watchdog_timer,
            c.portal,
            c.conv_id_short.as_deref().unwrap_or("none")
        );

        let d = &self.discord;
        let d_ok = d.active && d.ok && d.state == "READY";
        println!(
            "  {} {} svc={}  state={}  hb={}  unread={}",
            badge(d_ok),
            paint("Discord ", &[BOLD, SKY]),
            d.service,
            d.state,
            d.heartbeat_ms.map_or_else(|| "n/a".into(), |h| format!("{h}ms")),
            d.unread_count
        );

        let b = &self.backup;
        let b_ok = b.timer_active && b.integrity_check == "ok" && b.remote_ok;
        println!(
            "  {} {} snap={} ({})  db={}  mirror={}  timer={}  kept={}",
            badge(b_ok),
            paint("Backup  ", &[BOLD, TEAL]),
            b.snapshot_id.as_deref().unwrap_or("none"),
            b.age,
            b.integrity_check,
            b.remote_status,
            b.timer,
            b.snapshot_count
        );

        let m = &self.models;
        let rel = match (&m.latest_release, &m.latest_release_date) {
            (Some(v), Some(dt)) => format!("{v} ({dt})"),
            (Some(v), None) => v.clone(),
            _ => "none".to_string(),
        };
        println!(
            "  {} {} count={}  latest={}  key={}  24h=in:{}/out:{}/cache:{}",
            badge(m.model_count > 0),
            paint("Models  ", &[BOLD, BLUE]),
            m.model_count,
            rel,
            if m.backup_key_configured { "ready" } else { "missing" },
            fmt_compact(m.in_tokens),
            fmt_compact(m.out_tokens),
            fmt_compact(m.cache_tokens)
        );
        if let Some(q) = &m.quota_raw {
            println!("    {}  {}", paint("◎ Quota", &[MUTED]), q.chars().take(160).collect::<String>());
        }

        let h = &self.host;
        let h_ok = h.patrol_ok && h.patrol_issues == 0;
        let dirty_txt = if h.git_dirty == 0 {
            "clean".to_string()
        } else {
            format!("dirty:{}", h.git_dirty)
        };
        println!(
            "  {} {} ram={:.1}/{:.1}G  disk={:.1}/{:.1}G  patrol={} issues  pure={} ({dirty_txt})",
            badge(h_ok),
            paint("Host    ", &[BOLD, TEXT]),
            h.ram_avail_gib,
            h.ram_total_gib,
            h.disk_free_gib,
            h.disk_total_gib,
            h.patrol_issues,
            h.git_head
        );
        println!("{rule}");
    }
}

pub fn gather_status(include_quota: bool) -> FullStatus {
    let t0 = Instant::now();
    let (chief, discord, backup, models, host) = std::thread::scope(|s| {
        let jc = s.spawn(collect_chief);
        let jd = s.spawn(collect_discord);
        let jb = s.spawn(collect_backup);
        let jm = s.spawn(move || collect_models(include_quota));
        let jh = s.spawn(collect_host);
        (
            jc.join().unwrap(),
            jd.join().unwrap(),
            jb.join().unwrap(),
            jm.join().unwrap(),
            jh.join().unwrap(),
        )
    });
    FullStatus {
        timestamp_utc: utc_now_iso(),
        elapsed_ms: t0.elapsed().as_millis(),
        chief,
        discord,
        backup,
        models,
        host,
    }
}

pub fn cmd_doctor(fix: bool) -> i32 {
    println!("{}", paint("◉ PURE v2 DOCTOR", &[BOLD, MAUVE]));
    let mut checks: Vec<(&str, String, Vec<String>, bool)> = Vec::new();
    let hub_local = home_dir().join(".local/bin/pure-hub");
    if is_executable(&hub_local) {
        checks.push((
            "pure-hub --doctor",
            hub_local.to_string_lossy().into_owned(),
            vec!["--doctor".into(), if fix { "--fix" } else { "--check" }.into()],
            false,
        ));
    } else if let Some(hub) = resolve_tool("tmux-hub", true) {
        checks.push((
            "tmux-hub --doctor",
            hub.to_string_lossy().into_owned(),
            vec!["--doctor".into(), if fix { "--fix" } else { "--check" }.into()],
            false,
        ));
    }
    if let Some(sr) = resolve_tool("sync-agent-rules", false) {
        checks.push((
            "sync-agent-rules --check",
            sr.to_string_lossy().into_owned(),
            vec!["--check".into()],
            false,
        ));
    } else if let Some(sr) = resolve_tool("sync-agent-rules.sh", true) {
        checks.push((
            "sync-agent-rules --check",
            sr.to_string_lossy().into_owned(),
            vec!["--check".into()],
            false,
        ));
    }
    if let Some(dc) = resolve_tool("pure-discord", false) {
        checks.push((
            "pure-discord health",
            dc.to_string_lossy().into_owned(),
            vec!["health".into(), "--json".into()],
            true,
        ));
    }
    if let Some(pp) = resolve_tool("pure-patrol", false) {
        checks.push((
            "patrol-check",
            pp.to_string_lossy().into_owned(),
            vec!["patrol-check".into(), "--no-write".into()],
            true,
        ));
    } else if let Some(eng) = resolve_tool("tmux-ai-engine.py", true) {
        checks.push((
            "patrol-check",
            "python3".into(),
            vec![eng.to_string_lossy().into_owned(), "patrol-check".into(), "--no-write".into()],
            true,
        ));
    }

    let mut fails = 0usize;
    for (label, prog, args, check_ok_json) in &checks {
        let t0 = Instant::now();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (rc, out, err) = run_cmd_timeout(prog, &arg_refs, 20.0, None);
        let ms = t0.elapsed().as_millis();
        let mut ok = rc == 0;
        if *check_ok_json {
            ok = ok
                && parse_json_obj(&out)
                    .and_then(|o| o.get("ok").and_then(JsonValue::as_bool))
                    .unwrap_or(false);
        }
        if !ok {
            fails += 1;
        }
        let detail: String = if !out.trim().is_empty() { &out } else { &err }
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .chars()
            .take(88)
            .collect();
        println!("  {} {:<26} {}  {detail}", badge(ok), label, paint(&format!("{ms:>4}ms"), &[MUTED]));
    }
    if fails > 0 {
        println!("{}", paint(&format!("DOCTOR FAIL ({fails} critical failure(s))"), &[BOLD, RED]));
        1
    } else {
        println!("{}", paint(&format!("DOCTOR PASS ({}/{} gates ok)", checks.len(), checks.len()), &[BOLD, GREEN]));
        0
    }
}

pub fn cmd_test(fast: bool, ci: bool) -> i32 {
    let repo = detect_pure_repo();
    let rust_root = repo.join("coo/rust");
    let mut results: Vec<(String, &'static str, u128, String)> = Vec::new();

    let exec_step = |results: &mut Vec<(String, &'static str, u128, String)>,
                     label: String,
                     prog: &str,
                     args: &[&str],
                     timeout_s: f64,
                     cwd: Option<&Path>| {
        let t0 = Instant::now();
        let (rc, out, err) = run_cmd_timeout(prog, args, timeout_s, cwd);
        let ms = t0.elapsed().as_millis();
        let hay = if rc == 0 && !out.trim().is_empty() { &out } else { &err };
        let summary: String = hay
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or(if rc == 0 { "ok" } else { "failed" })
            .trim()
            .chars()
            .take(72)
            .collect();
        results.push((label, if rc == 0 { "PASS" } else { "FAIL" }, ms, summary));
    };

    // 1. All Rust crates cargo test --offline (single workspace run when unified)
    if rust_root.join("Cargo.toml").is_file() {
        exec_step(
            &mut results,
            "cargo test --workspace".to_string(),
            "cargo",
            &["test", "--offline", "--workspace", "-q"],
            240.0,
            Some(&rust_root),
        );
    } else if let Ok(rd) = fs::read_dir(&rust_root) {
        let mut crates: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.join("Cargo.toml").is_file())
            .collect();
        crates.sort();
        for cdir in crates {
            let name = cdir.file_name().and_then(|n| n.to_str()).unwrap_or("crate");
            exec_step(&mut results, format!("cargo test {name}"), "cargo", &["test", "--offline", "-q"], 120.0, Some(&cdir));
        }
    }

    let resolve_test_bin = |name: &str| -> Option<PathBuf> {
        env::var("PURE_BIN_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|d| PathBuf::from(d).join(name))
            .filter(|p| is_executable(p))
            .or_else(|| {
                let loc = home_dir().join(".local/bin").join(name);
                is_executable(&loc).then_some(loc)
            })
            .or_else(|| {
                let rel = repo.join("coo/rust/target/release").join(name);
                is_executable(&rel).then_some(rel)
            })
    };

    // 2. Installed / built Rust binary selftests
    for bin in [
        "reply-lint",
        "project-mail",
        "pure-learn",
        "chief-auto-compact",
        "pure-alert-poller",
        "agy-model-watch",
        "pure-upstream-watch",
        "chief-guard",
        "chief-context-backup",
        "chief-watchdog",
        "chief-core",
        "pure-reflect",
        "yt-read",
        "agy-safe",
        "pure-patrol",
        "pure-guards",
        "pure-engine",
        "pure-portal",
        "pure-hub",
        "pure-adr",
    ] {
        let p = home_dir().join(".local/bin").join(bin);
        if is_executable(&p) {
            let ps = p.to_string_lossy().into_owned();
            exec_step(&mut results, format!("{bin} --selftest"), &ps, &["--selftest"], 60.0, None);
        }
    }
    for bin in ["pure-tasks", "pure-task-dispatcher", "pure-pre-tool-guard"] {
        if let Some(p) = resolve_test_bin(bin) {
            let ps = p.to_string_lossy().into_owned();
            exec_step(&mut results, format!("{bin} --selftest"), &ps, &["--selftest"], 60.0, None);
        } else {
            results.push((format!("{bin} --selftest"), "SKIP", 0, "binary absent".into()));
        }
    }
    if repo.join("coo/specs").is_dir() {
        if let Some(fsm_bin) = resolve_test_bin("pure-fsm") {
            let fs_s = fsm_bin.to_string_lossy().into_owned();
            let repo_s = repo.to_string_lossy().into_owned();
            exec_step(
                &mut results,
                "pure-fsm verify-specs".into(),
                &fs_s,
                &["verify-specs", "--repo", &repo_s],
                30.0,
                None,
            );
        } else {
            results.push(("pure-fsm verify-specs".into(), "SKIP", 0, "binary absent".into()));
        }
    } else {
        results.push(("pure-fsm verify-specs".into(), "SKIP", 0, "coo/specs absent".into()));
    }

    // 3. Retired legacy-script regression guard (must NOT exist) + pure hygiene
    let retired_scripts = RETIRED_LEGACY_SCRIPTS;
    let present: Vec<&str> = retired_scripts
        .iter()
        .copied()
        .filter(|rel| repo.join(rel).exists())
        .collect();
    if present.is_empty() {
        results.push((
            "retired legacy scripts".into(),
            "PASS",
            0,
            format!("0/{} present", retired_scripts.len()),
        ));
    } else {
        results.push((
            "retired legacy scripts".into(),
            "FAIL",
            0,
            format!("still present: {}", present.join(", ")),
        ));
    }
    let pure_bin = env::current_exe()
        .ok()
        .filter(|p| p.file_name().and_then(|n| n.to_str()) == Some("pure"))
        .or_else(|| resolve_tool("pure", false));
    if let Some(pb) = pure_bin {
        let ps = pb.to_string_lossy().into_owned();
        exec_step(&mut results, "pure hygiene".into(), &ps, &["hygiene"], 30.0, Some(&repo));
    }

    println!("{}", paint(&format!("◉ PURE v2 TEST SUITE (fast={fast} ci={ci})"), &[BOLD, MAUVE]));
    println!("{}", paint(&"─".repeat(78), &[MUTED]));
    let (mut pass, mut fail, mut skip) = (0usize, 0usize, 0usize);
    for (name, st, ms, detail) in &results {
        let tag = match *st {
            "PASS" => { pass += 1; paint("✓ PASS", &[GREEN]) }
            "SKIP" => { skip += 1; paint("○ SKIP", &[YELLOW]) }
            _ => { fail += 1; paint("✕ FAIL", &[RED]) }
        };
        println!("  {tag}  {name:<34} {}  {detail}", paint(&format!("{ms:>5}ms"), &[MUTED]));
    }
    println!("{}", paint(&"─".repeat(78), &[MUTED]));
    let sum = format!("SUMMARY pass={pass} fail={fail} skip={skip} total={}", results.len());
    println!("{}", paint(&sum, &[BOLD, if fail > 0 { RED } else { GREEN }]));
    if fail > 0 { 1 } else { 0 }
}

pub fn run_selftest() -> i32 {
    let Ok(exe) = env::current_exe() else {
        return 1;
    };
    let exe_s = exe.to_string_lossy().into_owned();
    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        1
    };

    // Positive 1: status --json contains all 5 sections
    let (rc, out, err) = run_cmd_timeout(&exe_s, &["status", "--json"], 15.0, None);
    if rc != 0 {
        return fail(&format!("status --json failed rc={rc} err={err}"));
    }
    let Some(obj) = parse_json_obj(&out) else {
        return fail("status --json invalid JSON");
    };
    for key in ["chief", "discord", "backup", "models_api", "host"] {
        if !obj.contains_key(key) {
            return fail(&format!("missing key {key} in status --json"));
        }
    }

    // Positive 2: zero-orange palette check
    let orange_seq = ["250;179;", "135"].concat();
    let lib_src = detect_pure_repo().join("coo/rust/pure-cli/src/lib.rs");
    if let Ok(txt) = fs::read_to_string(&lib_src)
        && txt.contains(&orange_seq)
    {
        return fail("forbidden orange ANSI sequence found");
    }

    // Positive 3: AGENTS.md removal regression
    let rules_p = detect_pure_repo().join("coo/gemini/plugins/syuan-core/rules/AGENTS.md");
    if let Ok(rtxt) = fs::read_to_string(&rules_p)
        && (rtxt.contains("Universal Discord Progress Mirroring") || !rtxt.contains("No Discord Progress Cards"))
    {
        return fail("AGENTS.md Discord progress card regression");
    }

    // Negative 1: unknown command fails
    if run_cmd_timeout(&exe_s, &["nonexistent-cmd"], 5.0, None).0 == 0 {
        return fail("unknown command exited 0");
    }

    // Negative 2: chief restart without --yes MUST be refused
    let (rc_rst, _, err_rst) = run_cmd_timeout(&exe_s, &["chief", "restart"], 5.0, None);
    if rc_rst == 0 || !err_rst.contains("REFUSED") {
        return fail("chief restart without --yes was not refused");
    }

    println!("SELFTEST PASS: positive (status --json, zero-orange palette, AGENTS.md regression) + negative (invalid cmd, restart guard)");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_iso_epoch_rejects_utf8_signed_trailing_dot_and_bad_leap() {
        assert_eq!(parse_iso_epoch("2026-12-28T11:00:中Z"), None);
        assert_eq!(parse_iso_epoch("2026-+1-+1T-0:+5:-0"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T11:00:00."), None);
        assert_eq!(parse_iso_epoch("1900-02-29T00:00:00Z"), None);
        assert!(parse_iso_epoch("2000-02-29T00:00:00Z").is_some());
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out, _) = run_cmd_timeout("sh", &["-c", "cat"], 1.5, None);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::run_cmd_timeout_nulls_stdin"])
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
