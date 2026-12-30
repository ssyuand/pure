//! Safe off-peak idle context compaction for Chief (`chief-auto-compact` parity).

pub mod rotate;
pub use pure_common::json;

use json::{JsonValue, push_json_f64, push_json_str};
use pure_fsm::write_atomic_private;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_SOCKET: &str = "chief";
pub const DEFAULT_SESSION: &str = "chief";
pub const DEFAULT_IDLE_MINS: f64 = 15.0;
pub const DEFAULT_REGULAR_INTERVAL_MINS: f64 = 240.0;
pub const URGENT_IDLE_MINS_THRESHOLD: f64 = 3.0;
pub const DEFAULT_COMPACT_FLAG_FILE: &str = "compact-needed.flag";
pub const DEFAULT_READY_REGEX: &str = "for shortcuts";
const IDLE_CHILD_PATTERNS: &[&str] = &[
    "wait-event",
    "tmux-mcp.py",
    "pure-tmux-mcp",
    "pure-watch",
    "chief-auto-compact",
];

fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(s)
}

fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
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

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

pub fn format_utc_iso(epoch_s: f64) -> String {
    let secs = epoch_s.max(0.0).floor() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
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

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

pub fn parse_timestamp_value(val: &JsonValue) -> Option<f64> {
    match val {
        JsonValue::Number(n) if n.is_finite() => Some(*n),
        JsonValue::String(raw) => {
            let s = raw.trim();
            if s.is_empty() {
                return None;
            }
            if let Ok(n) = s.parse::<f64>()
                && n.is_finite()
            {
                return Some(n);
            }
            let b = s.as_bytes();
            if b.len() < 19 {
                return None;
            }
            if b[4] != b'-'
                || b[7] != b'-'
                || (b[10] != b'T' && b[10] != b' ')
                || b[13] != b':'
                || b[16] != b':'
            {
                return None;
            }
            let year = parse_ascii_digits(&b[0..4])?;
            let month = parse_ascii_digits(&b[5..7])?;
            let day = parse_ascii_digits(&b[8..10])?;
            let hour = parse_ascii_digits(&b[11..13])?;
            let min = parse_ascii_digits(&b[14..16])?;
            let sec = parse_ascii_digits(&b[17..19])?;
            if !(1..=12).contains(&month)
                || day < 1
                || day > days_in_month(year, month)
                || !(0..=23).contains(&hour)
                || !(0..=59).contains(&min)
                || !(0..=59).contains(&sec)
            {
                return None;
            }
            let mut base = (days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec) as f64;
            let mut rest = &b[19..];
            if rest.first() == Some(&b'.') {
                let frac_end = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
                if frac_end > 0
                    && let Ok(digits) = std::str::from_utf8(&rest[1..1 + frac_end])
                    && let Ok(frac) = format!("0.{digits}").parse::<f64>()
                {
                    base += frac;
                }
                rest = &rest[1 + frac_end..];
            }
            if rest.is_empty() || rest == b"Z" || rest == b"z" {
                return Some(base);
            }
            let sign = match rest[0] {
                b'+' => 1.0,
                b'-' => -1.0,
                _ => return None,
            };
            let tz = &rest[1..];
            let (oh, om) = if tz.len() == 5 && tz[2] == b':' {
                (parse_ascii_digits(&tz[0..2])?, parse_ascii_digits(&tz[3..5])?)
            } else if tz.len() == 4 {
                (parse_ascii_digits(&tz[0..2])?, parse_ascii_digits(&tz[2..4])?)
            } else {
                return None;
            };
            if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                return None;
            }
            Some(base - sign * (oh as f64 * 3600.0 + om as f64 * 60.0))
        }
        _ => None,
    }
}

pub fn run_cmd_timeout(program: &str, args: &[&str], timeout_s: f64) -> (i32, String, String) {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let code = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                1
            };
            return (code, String::new(), e.to_string());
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
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.2));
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
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    if timed_out {
        return (124, String::new(), format!("timeout after {timeout_s:.1}s"));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    (status.and_then(|s| s.code()).unwrap_or(-1), out_s, err_s)
}

fn find_in_path_var(name: &str, path_var: Option<&str>) -> Option<PathBuf> {
    let raw = path_var?;
    for dir in raw.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

fn find_in_path(name: &str) -> Option<String> {
    let path_var = env::var("PATH").ok();
    find_in_path_var(name, path_var.as_deref()).map(|p| p.to_string_lossy().into_owned())
}

fn resolve_agy_bin_in(
    home: &Path,
    env_agy_bin: Option<&str>,
    system_agy: &Path,
    path_var: Option<&str>,
) -> Option<PathBuf> {
    if let Some(raw) = env_agy_bin {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(expand_tilde(trimmed));
        }
    }
    let local_agy = home.join(".local/bin/agy");
    if is_executable(&local_agy) {
        return Some(local_agy);
    }
    if is_executable(system_agy) {
        return Some(system_agy.to_path_buf());
    }
    find_in_path_var("agy", path_var)
}

pub fn resolve_agy_bin_with(
    home: &Path,
    env_agy_bin: Option<&str>,
    path_var: Option<&str>,
) -> Option<PathBuf> {
    resolve_agy_bin_in(home, env_agy_bin, Path::new("/usr/local/bin/agy"), path_var)
}

pub fn resolve_agy_bin() -> Option<PathBuf> {
    let env_agy = env::var("CHIEF_AUTO_COMPACT_AGY_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("AGY_BIN").ok().filter(|s| !s.trim().is_empty()));
    let path_var = env::var("PATH").ok();
    resolve_agy_bin_with(&home_dir(), env_agy.as_deref(), path_var.as_deref())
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

pub fn last_discord_age_mins(inbox_path: &Path, now_s: f64) -> Option<f64> {
    let raw = fs::read_to_string(inbox_path).ok()?;
    for line in raw.lines().rev() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Ok(val) = json::parse(t) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        for key in ["ts", "timestamp", "created_at"] {
            if let Some(v) = obj.get(key)
                && let Some(ts) = parse_timestamp_value(v)
            {
                return Some(((now_s - ts) / 60.0).max(0.0));
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct BusyChild {
    pub pid: u32,
    pub exe: String,
    pub cmd: String,
}

impl BusyChild {
    fn to_json(&self) -> String {
        let mut out = format!("{{\"pid\":{},\"exe\":", self.pid);
        push_json_str(&mut out, &self.exe);
        out.push_str(",\"cmd\":");
        push_json_str(&mut out, &self.cmd);
        out.push('}');
        out
    }
}

fn parse_stat_ppid(stat_text: &str) -> Option<u32> {
    let rparen = stat_text.rfind(')')?;
    let rest = stat_text.get(rparen + 1..)?.strip_prefix(' ')?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    fields.get(1)?.parse::<u32>().ok()
}

fn read_cmdline_argv(proc_dir: &Path) -> Option<Vec<String>> {
    let raw = fs::read(proc_dir.join("cmdline")).ok()?;
    let argv: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    Some(argv)
}

pub fn find_busy_children(root_pid: Option<u32>, proc_root: &Path) -> Vec<BusyChild> {
    let Some(root_pid) = root_pid else {
        return Vec::new();
    };
    if root_pid == 0 || !proc_root.is_dir() {
        return Vec::new();
    }
    let self_pid = std::process::id();
    let mut children_map: BTreeMap<u32, Vec<(u32, String, String)>> = BTreeMap::new();

    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    for entry in rd.filter_map(Result::ok) {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let pdir = entry.path();
        let Ok(stat_txt) = fs::read_to_string(pdir.join("stat")) else {
            continue;
        };
        let Some(ppid) = parse_stat_ppid(&stat_txt) else {
            continue;
        };
        let Some(argv) = read_cmdline_argv(&pdir) else {
            continue;
        };
        let exe = argv
            .first()
            .and_then(|a| Path::new(a).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cmdline = argv.join(" ");
        children_map.entry(ppid).or_default().push((pid, exe, cmdline));
    }

    let collect_desc = |start: u32| -> Vec<(u32, String, String)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut stack = children_map.get(&start).cloned().unwrap_or_default();
        while let Some((pid, exe, cmd)) = stack.pop() {
            if !seen.insert(pid) {
                continue;
            }
            if let Some(kids) = children_map.get(&pid) {
                stack.extend(kids.iter().cloned());
            }
            out.push((pid, exe, cmd));
        }
        out
    };

    let mut target_roots = Vec::new();
    if let Some(root_argv) = read_cmdline_argv(&proc_root.join(root_pid.to_string()))
        && root_argv
            .first()
            .and_then(|a| Path::new(a).file_name())
            .map(|n| n == "agy")
            .unwrap_or(false)
    {
        target_roots.push(root_pid);
    }
    if target_roots.is_empty() {
        for (pid, exe, _cmd) in collect_desc(root_pid) {
            if exe == "agy" {
                target_roots.push(pid);
            }
        }
    }
    if target_roots.is_empty() {
        return Vec::new();
    }

    let mut busy = Vec::new();
    for agy_pid in target_roots {
        for (pid, exe, cmd) in collect_desc(agy_pid) {
            if pid == self_pid {
                continue;
            }
            if IDLE_CHILD_PATTERNS.iter().any(|pat| cmd.contains(pat)) {
                continue;
            }
            let cmd_trunc: String = cmd.chars().take(120).collect();
            busy.push(BusyChild {
                pid,
                exe,
                cmd: cmd_trunc,
            });
        }
    }
    busy
}

fn resolve_chief_pane(tmux_bin: &str, socket: &str, session: &str) -> (bool, Option<String>, Option<u32>) {
    let target = format!("={session}");
    let (rc_has, _, _) = run_cmd_timeout(tmux_bin, &["-L", socket, "has-session", "-t", &target], 5.0);
    if rc_has != 0 {
        return (false, None, None);
    }
    let (rc_lp, out_lp, _) = run_cmd_timeout(
        tmux_bin,
        &[
            "-L",
            socket,
            "list-panes",
            "-t",
            &target,
            "-F",
            "#{pane_id}|#{pane_pid}|#{pane_dead}",
        ],
        5.0,
    );
    if rc_lp != 0 {
        return (true, None, None);
    }
    for line in out_lp.lines() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.len() >= 3 && !parts[0].is_empty() && parts[2] != "1" {
            let pid = parts[1].parse::<u32>().ok();
            return (true, Some(parts[0].to_string()), pid);
        }
    }
    (true, None, None)
}

#[derive(Debug, Clone)]
pub struct CompactStatus {
    pub timestamp_utc: String,
    pub ok: bool,
    pub action: String,
    pub reason: String,
    pub socket: String,
    pub session: String,
    pub pane_id: Option<String>,
    pub idle_mins_threshold: f64,
    pub compact_flag_active: bool,
    pub last_discord_age_mins: Option<f64>,
    pub busy_children: Vec<BusyChild>,
    pub backup_ok: Option<bool>,
    pub backup_rc: Option<i32>,
    pub disk_compact_ok: Option<bool>,
    pub disk_compact_rc: Option<i32>,
    pub disk_compact_note: Option<String>,
    pub snapshot_refreshed: Option<bool>,
    pub snapshot_note: Option<String>,
    pub rotation_needed: Option<bool>,
    pub rotation_reason: Option<String>,
    pub rotation_db_bytes: Option<u64>,
    pub rotation_step_count: Option<u64>,
    pub compact_sent: bool,
    pub last_compact_ts: Option<f64>,
    pub error: Option<String>,
}

impl CompactStatus {
    pub fn to_json(&self) -> String {
        let opt_str = |o: &Option<String>| match o {
            Some(s) => {
                let mut buf = String::new();
                push_json_str(&mut buf, s);
                buf
            }
            None => "null".to_string(),
        };
        let opt_bool = |o: Option<bool>| match o {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        let opt_i32 = |o: Option<i32>| o.map_or_else(|| "null".to_string(), |v| v.to_string());
        let opt_f64 = |o: Option<f64>| match o {
            Some(v) => {
                let mut buf = String::new();
                push_json_f64(&mut buf, v);
                buf
            }
            None => "null".to_string(),
        };
        let kids = self
            .busy_children
            .iter()
            .map(BusyChild::to_json)
            .collect::<Vec<_>>()
            .join(",");

        let mut out = format!(
            "{{\"timestamp_utc\":{},\"ok\":{},\"action\":{},\"reason\":{},\"socket\":{},\"session\":{},\"pane_id\":{},\"idle_mins_threshold\":",
            opt_str(&Some(self.timestamp_utc.clone())),
            self.ok,
            opt_str(&Some(self.action.clone())),
            opt_str(&Some(self.reason.clone())),
            opt_str(&Some(self.socket.clone())),
            opt_str(&Some(self.session.clone())),
            opt_str(&self.pane_id),
        );
        push_json_f64(&mut out, self.idle_mins_threshold);
        out.push_str(&format!(
            ",\"compact_flag_active\":{},\"last_discord_age_mins\":{},\"busy_children\":[{}],\"backup_ok\":{},\"backup_rc\":{},\"disk_compact_ok\":{},\"disk_compact_rc\":{},\"compact_sent\":{},\"last_compact_ts\":{}",
            self.compact_flag_active,
            opt_f64(self.last_discord_age_mins),
            kids,
            opt_bool(self.backup_ok),
            opt_i32(self.backup_rc),
            opt_bool(self.disk_compact_ok),
            opt_i32(self.disk_compact_rc),
            self.compact_sent,
            opt_f64(self.last_compact_ts),
        ));
        if let Some(note) = &self.disk_compact_note {
            out.push_str(",\"disk_compact_note\":");
            push_json_str(&mut out, note);
        }
        if let Some(ok) = self.snapshot_refreshed {
            out.push_str(&format!(",\"snapshot_refreshed\":{ok}"));
        }
        if let Some(note) = &self.snapshot_note {
            out.push_str(",\"snapshot_note\":");
            push_json_str(&mut out, note);
        }
        if let Some(needed) = self.rotation_needed {
            out.push_str(&format!(",\"rotation_needed\":{needed}"));
        }
        if let Some(reason) = &self.rotation_reason {
            out.push_str(",\"rotation_reason\":");
            push_json_str(&mut out, reason);
        }
        if let Some(bytes) = self.rotation_db_bytes {
            out.push_str(&format!(",\"rotation_db_bytes\":{bytes}"));
        }
        if let Some(steps) = self.rotation_step_count {
            out.push_str(&format!(",\"rotation_step_count\":{steps}"));
        }
        if let Some(err) = &self.error {
            out.push_str(",\"error\":");
            push_json_str(&mut out, err);
        }
        out.push('}');
        out
    }
}

fn save_status(path: &Path, status: &CompactStatus) {
    let mut payload = status.to_json();
    payload.push('\n');
    let _ = write_atomic_private(path, payload.as_bytes());
}

pub fn read_last_compact_ts(status_path: &Path) -> Option<f64> {
    let raw = fs::read_to_string(status_path).ok()?;
    let val = json::parse(raw.trim()).ok()?;
    let obj = val.as_object()?;
    let v = obj.get("last_compact_ts")?;
    parse_timestamp_value(v)
}

pub struct CompactOptions {
    pub socket: String,
    pub session: String,
    pub idle_mins: f64,
    pub dry_run: bool,
    pub inbox_path: PathBuf,
    pub flag_path: PathBuf,
    pub status_path: PathBuf,
    pub snapshot_path: PathBuf,
    pub backup_bin: String,
    pub agy_bin: Option<String>,
    pub tmux_bin: String,
    pub ready_pattern: String,
    pub skip_systemd_check: bool,
    pub proc_root: PathBuf,
    pub now_s: f64,
}

pub fn compact_flag_is_active(flag_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(flag_path) else {
        return false;
    };
    !raw.trim().is_empty()
}

impl CompactOptions {
    pub fn from_env(socket: String, session: String, idle_mins: f64, dry_run: bool) -> Self {
        let home = home_dir();
        let inbox_path = env::var("CHIEF_AUTO_COMPACT_INBOX")
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(|_| home.join(".local/share/chief-discord/inbox.jsonl"));
        let flag_path = env::var("CHIEF_AUTO_COMPACT_FLAG_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(|| {
                home.join(".local/share/chief-discord")
                    .join(DEFAULT_COMPACT_FLAG_FILE)
            });
        let status_path = env::var("CHIEF_AUTO_COMPACT_STATUS")
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(|_| home.join(".local/state/pure/auto-compact-status.json"));
        let snapshot_path = env::var("CHIEF_AUTO_COMPACT_SNAPSHOT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(|| home.join(rotate::DEFAULT_SNAPSHOT_REL));
        let backup_bin = env::var("CHIEF_AUTO_COMPACT_BACKUP_BIN")
            .unwrap_or_else(|_| home.join(".local/bin/chief-context-backup").to_string_lossy().into_owned());
        let agy_bin = resolve_agy_bin().map(|p| p.to_string_lossy().into_owned());
        let tmux_bin = env::var("CHIEF_AUTO_COMPACT_TMUX_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| find_in_path("tmux"))
            .unwrap_or_else(|| "tmux".to_string());
        let ready_pattern = env::var("CHIEF_AUTO_COMPACT_READY_REGEX")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_READY_REGEX.to_string());

        Self {
            socket,
            session,
            idle_mins,
            dry_run,
            inbox_path,
            flag_path,
            status_path,
            snapshot_path,
            backup_bin,
            agy_bin,
            tmux_bin,
            ready_pattern,
            skip_systemd_check: false,
            proc_root: PathBuf::from("/proc"),
            now_s: now_epoch_secs(),
        }
    }
}

pub fn execute_auto_compact(opts: &CompactOptions) -> (i32, CompactStatus) {
    let compact_flag_active = compact_flag_is_active(&opts.flag_path);
    let prev_last_compact_ts = read_last_compact_ts(&opts.status_path);
    let effective_idle_mins = if compact_flag_active {
        opts.idle_mins.min(URGENT_IDLE_MINS_THRESHOLD)
    } else {
        opts.idle_mins
    };
    let mut status = CompactStatus {
        timestamp_utc: format_utc_iso(opts.now_s),
        ok: false,
        action: if opts.dry_run { "dry_run" } else { "run" }.to_string(),
        reason: String::new(),
        socket: opts.socket.clone(),
        session: opts.session.clone(),
        pane_id: None,
        idle_mins_threshold: effective_idle_mins,
        compact_flag_active,
        last_discord_age_mins: None,
        busy_children: Vec::new(),
        backup_ok: None,
        backup_rc: None,
        disk_compact_ok: None,
        disk_compact_rc: None,
        disk_compact_note: None,
        snapshot_refreshed: None,
        snapshot_note: None,
        rotation_needed: None,
        rotation_reason: None,
        rotation_db_bytes: None,
        rotation_step_count: None,
        compact_sent: false,
        last_compact_ts: prev_last_compact_ts,
        error: None,
    };

    // Gate 0: regular 4h cooldown when compact-needed.flag is absent
    if !compact_flag_active
        && let Some(last_ts) = prev_last_compact_ts
    {
        let elapsed_mins = (opts.now_s - last_ts) / 60.0;
        if (0.0..DEFAULT_REGULAR_INTERVAL_MINS).contains(&elapsed_mins) {
            status.ok = true;
            status.reason = "cooldown_not_elapsed".to_string();
            save_status(&opts.status_path, &status);
            return (0, status);
        }
    }

    // Gate 1a: systemd active for default socket
    if !opts.skip_systemd_check && opts.socket == DEFAULT_SOCKET && find_in_path("systemctl").is_some() {
        let (rc_svc, out_svc, _) = run_cmd_timeout("systemctl", &["is-active", "chief-core.service"], 5.0);
        if rc_svc != 0 || out_svc.trim() != "active" {
            status.ok = true;
            status.reason = "service_inactive".to_string();
            save_status(&opts.status_path, &status);
            return (0, status);
        }
    }

    // Gate 1b: tmux session & pane resolution
    let (has_sess, pane_id_opt, pane_pid) = resolve_chief_pane(&opts.tmux_bin, &opts.socket, &opts.session);
    let Some(pane_id) = pane_id_opt.filter(|_| has_sess) else {
        status.ok = true;
        status.reason = "session_inactive".to_string();
        save_status(&opts.status_path, &status);
        return (0, status);
    };
    status.pane_id = Some(pane_id.clone());

    // Gate 1c: pane capture shows ready marker in last 16 non-empty lines
    let (rc_cap, out_cap, _) = run_cmd_timeout(
        &opts.tmux_bin,
        &["-L", &opts.socket, "capture-pane", "-p", "-t", &pane_id],
        5.0,
    );
    if rc_cap != 0 || out_cap.trim().is_empty() {
        status.ok = true;
        status.reason = "pane_busy".to_string();
        save_status(&opts.status_path, &status);
        return (0, status);
    }
    let non_empty: Vec<&str> = out_cap.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail_start = non_empty.len().saturating_sub(16);
    let tail = non_empty[tail_start..].join("\n");
    if !tail.contains(&opts.ready_pattern) {
        status.ok = true;
        status.reason = "pane_busy".to_string();
        save_status(&opts.status_path, &status);
        return (0, status);
    }

    // Gate 2: recent Discord activity check
    if let Some(age_mins) = last_discord_age_mins(&opts.inbox_path, opts.now_s) {
        status.last_discord_age_mins = Some((age_mins * 100.0).round() / 100.0);
        if age_mins < effective_idle_mins {
            status.ok = true;
            status.reason = "recent_activity".to_string();
            save_status(&opts.status_path, &status);
            return (0, status);
        }
    }

    // Gate 3: zero active non-idle child processes under agy
    let busy = find_busy_children(pane_pid, &opts.proc_root);
    if !busy.is_empty() {
        status.busy_children = busy;
        status.ok = true;
        status.reason = "child_busy".to_string();
        save_status(&opts.status_path, &status);
        return (0, status);
    }

    if opts.dry_run {
        let mut rot_opts = rotate::RotateOptions::from_env(false, Some(opts.snapshot_path.clone()));
        rot_opts.inbox_path = opts.inbox_path.clone();
        rot_opts.run_systemctl = !opts.skip_systemd_check;
        rot_opts.now_s = opts.now_s;
        let gate = rotate::measure_rotation_gate(&rot_opts);
        status.rotation_needed = Some(gate.rotation_needed);
        status.rotation_reason = Some(gate.reason);
        status.rotation_db_bytes = Some(gate.db_bytes);
        status.rotation_step_count = Some(gate.step_count);
        status.ok = true;
        status.reason = "dry_run_ready".to_string();
        save_status(&opts.status_path, &status);
        return (0, status);
    }

    // Action 1: mandatory safety backup FIRST
    let backup_p = Path::new(&opts.backup_bin);
    if !is_executable(backup_p) {
        status.ok = false;
        status.reason = "backup_failed".to_string();
        status.backup_ok = Some(false);
        status.backup_rc = Some(127);
        status.error = Some(format!("backup binary missing or not executable: {}", opts.backup_bin));
        save_status(&opts.status_path, &status);
        return (1, status);
    }
    let (rc_bak, _, err_bak) = run_cmd_timeout(&opts.backup_bin, &[], 180.0);
    status.backup_rc = Some(rc_bak);
    status.backup_ok = Some(rc_bak == 0);
    if rc_bak != 0 {
        let msg = if err_bak.trim().is_empty() {
            "backup returned non-zero".to_string()
        } else {
            err_bak.trim().chars().take(240).collect()
        };
        status.ok = false;
        status.reason = "backup_failed".to_string();
        status.error = Some(msg);
        save_status(&opts.status_path, &status);
        return (1, status);
    }

    // Action 2: best-effort disk shrinking of idle historical conversations
    if let Some(agy_bin) = &opts.agy_bin {
        let (rc_disk, _, err_disk) =
            run_cmd_timeout(agy_bin, &["conversations", "compact", "--yes"], 120.0);
        status.disk_compact_rc = Some(rc_disk);
        status.disk_compact_ok = Some(rc_disk == 0);
        if rc_disk != 0 && !err_disk.trim().is_empty() {
            status.disk_compact_note = Some(err_disk.trim().chars().take(240).collect());
        }
    } else {
        status.disk_compact_rc = Some(127);
        status.disk_compact_ok = Some(false);
        status.disk_compact_note = Some(
            "agy binary not found (checked AGY_BIN, ~/.local/bin/agy, /usr/local/bin/agy, PATH)"
                .to_string(),
        );
    }

    // Action 2b: best-effort refresh of handoff-snapshot.md right before /compact
    {
        let mut rot_opts = rotate::RotateOptions::from_env(false, Some(opts.snapshot_path.clone()));
        rot_opts.inbox_path = opts.inbox_path.clone();
        rot_opts.run_systemctl = !opts.skip_systemd_check;
        rot_opts.now_s = opts.now_s;
        match rotate::write_snapshot_only(&rot_opts) {
            Ok(rep) => {
                status.snapshot_refreshed = Some(true);
                status.rotation_needed = Some(rep.rotation_gate.rotation_needed);
                status.rotation_reason = Some(rep.rotation_gate.reason);
                status.rotation_db_bytes = Some(rep.rotation_gate.db_bytes);
                status.rotation_step_count = Some(rep.rotation_gate.step_count);
            }
            Err(err) => {
                status.snapshot_refreshed = Some(false);
                status.snapshot_note = Some(err.chars().take(240).collect());
            }
        }
    }

    // Action 3: send /compact + Enter
    let (rc_txt, _, err_txt) = run_cmd_timeout(
        &opts.tmux_bin,
        &["-L", &opts.socket, "send-keys", "-t", &pane_id, "-l", "--", "/compact"],
        5.0,
    );
    if rc_txt != 0 {
        status.ok = false;
        status.reason = "send_failed".to_string();
        status.error = Some(if err_txt.trim().is_empty() {
            "tmux send-keys /compact failed".to_string()
        } else {
            err_txt.trim().chars().take(240).collect()
        });
        save_status(&opts.status_path, &status);
        return (1, status);
    }
    std::thread::sleep(Duration::from_millis(200));
    let (rc_ent, _, err_ent) = run_cmd_timeout(
        &opts.tmux_bin,
        &["-L", &opts.socket, "send-keys", "-t", &pane_id, "Enter"],
        5.0,
    );
    if rc_ent != 0 {
        status.ok = false;
        status.reason = "send_failed".to_string();
        status.error = Some(if err_ent.trim().is_empty() {
            "tmux send-keys Enter failed".to_string()
        } else {
            err_ent.trim().chars().take(240).collect()
        });
        save_status(&opts.status_path, &status);
        return (1, status);
    }

    status.compact_sent = true;
    let disk_ok = status.disk_compact_ok.unwrap_or(true);
    status.ok = disk_ok;
    if disk_ok && !opts.dry_run {
        status.last_compact_ts = Some(opts.now_s);
    }
    status.reason = if disk_ok {
        "compacted".to_string()
    } else {
        "compacted_disk_failed".to_string()
    };
    if compact_flag_active
        && status.backup_ok == Some(true)
        && status.disk_compact_ok == Some(true)
        && status.compact_sent
    {
        let _ = fs::remove_file(&opts.flag_path);
    }
    save_status(&opts.status_path, &status);
    (if disk_ok { 0 } else { 1 }, status)
}

pub fn write_exec_script(path: &Path, body: &str) {
    #[cfg(unix)]
    {
        // Write and chmod in a child process so this process never holds a writable
        // FD on the script inode across another thread's fork/clone (avoids ETXTBSY).
        use std::io::Write;
        let mut child = Command::new("/bin/sh")
            .args(["-c", "set -e; cat > \"$1\"; chmod -- 0755 \"$1\"", "sh"])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let write_res = {
            let mut s = child.stdin.take().unwrap();
            s.write_all(body.as_bytes())
        };
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "write_exec_script failed for {}: {status} (write_res={write_res:?})",
            path.display()
        );
        assert!(
            write_res.is_ok(),
            "write_exec_script stdin write failed for {}: {write_res:?}",
            path.display()
        );
    }
    #[cfg(not(unix))]
    {
        fs::write(path, body).unwrap();
    }
}

pub fn run_selftest() -> i32 {
    let root = env::temp_dir().join(format!("chief-auto-compact-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let log_file = root.join("calls.log");
    let inbox = root.join("inbox.jsonl");
    let flag_file = root.join("compact-needed.flag");
    let status_path = root.join("state/auto-compact-status.json");
    let pane_text = root.join("pane.txt");
    let backup_rc = root.join("backup.rc");
    let fake_tmux = root.join("fake-tmux");
    let fake_backup = root.join("fake-backup");
    let fake_agy = root.join("fake-agy");

    write_exec_script(
        &fake_tmux,
        &format!(
            "#!/bin/sh\nprintf 'tmux:%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  *has-session*) exit 0;;\n  *list-panes*) echo '%42|999999|0'; exit 0;;\n  *capture-pane*) cat '{}'; exit 0;;\n  *send-keys*) exit 0;;\nesac\nexit 0\n",
            log_file.display(),
            pane_text.display()
        ),
    );
    write_exec_script(
        &fake_backup,
        &format!(
            "#!/bin/sh\nrc=$(cat '{}')\nprintf 'backup:%s\\n' \"$rc\" >> '{}'\nexit \"$rc\"\n",
            backup_rc.display(),
            log_file.display()
        ),
    );
    write_exec_script(
        &fake_agy,
        &format!(
            "#!/bin/sh\nprintf 'agy:%s\\n' \"$*\" >> '{}'\nexit 0\n",
            log_file.display()
        ),
    );

    let now_s = 1_798_000_000.0;
    let old_ts = format_utc_iso(now_s - 1800.0);
    let recent_ts = format_utc_iso(now_s - 300.0);

    let make_opts_with_agy = |proc_root: PathBuf, agy_bin: Option<String>| CompactOptions {
        socket: "test-sock".to_string(),
        session: "test-sess".to_string(),
        idle_mins: 15.0,
        dry_run: false,
        inbox_path: inbox.clone(),
        flag_path: flag_file.clone(),
        status_path: status_path.clone(),
        snapshot_path: root.join("handoff-snapshot.md"),
        backup_bin: fake_backup.to_string_lossy().into_owned(),
        agy_bin,
        tmux_bin: fake_tmux.to_string_lossy().into_owned(),
        ready_pattern: DEFAULT_READY_REGEX.to_string(),
        skip_systemd_check: true,
        proc_root,
        now_s,
    };
    let make_opts = |proc_root: PathBuf| {
        make_opts_with_agy(proc_root, Some(fake_agy.to_string_lossy().into_owned()))
    };

    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&root);
        1
    };

    // Positive: idle + ready + old message + backup ok -> backup, agy compact, /compact sent, 0600 status
    let _ = fs::remove_file(&log_file);
    fs::write(&pane_text, "Ready\n? for shortcuts\n").unwrap();
    fs::write(&backup_rc, "0\n").unwrap();
    fs::write(&inbox, format!("{{\"id\":\"1\",\"ts\":\"{old_ts}\"}}\n")).unwrap();
    let (rc, st) = execute_auto_compact(&make_opts(root.join("no-proc")));
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    if rc != 0 || !st.ok || st.reason != "compacted" || !st.compact_sent {
        return fail(&format!("positive failed: rc={rc} st={}", st.to_json()));
    }
    if !log.contains("backup:0") || !log.contains("agy:conversations compact --yes") || !log.contains("/compact") || !log.contains("Enter") {
        return fail(&format!("missing calls in log: {log}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&status_path).unwrap().permissions().mode() & 0o777;
        if mode != 0o600 {
            return fail(&format!("status mode={mode:o}, expected 0600"));
        }
    }

    // Negative 1: recent_activity (clear status file so regular 240m cooldown doesn't mask gate)
    let _ = fs::remove_file(&log_file);
    let _ = fs::remove_file(&status_path);
    fs::write(&inbox, format!("{{\"id\":\"2\",\"ts\":\"{recent_ts}\"}}\n")).unwrap();
    let (rc, st) = execute_auto_compact(&make_opts(root.join("no-proc")));
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    if rc != 0 || st.reason != "recent_activity" || log.contains("backup:") || log.contains("send-keys") {
        return fail("recent_activity gate failed");
    }

    // Negative 2: backup_failed
    let _ = fs::remove_file(&log_file);
    fs::write(&inbox, format!("{{\"id\":\"3\",\"ts\":\"{old_ts}\"}}\n")).unwrap();
    fs::write(&backup_rc, "2\n").unwrap();
    let (rc, st) = execute_auto_compact(&make_opts(root.join("no-proc")));
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    if rc == 0 || st.ok || st.reason != "backup_failed" || st.compact_sent || log.contains("agy:") || log.contains("send-keys") {
        return fail("backup_failed gate failed");
    }

    // Negative 3: pane_busy
    let _ = fs::remove_file(&log_file);
    fs::write(&backup_rc, "0\n").unwrap();
    fs::write(&pane_text, "Running tool...\nWorking\n").unwrap();
    let (rc, st) = execute_auto_compact(&make_opts(root.join("no-proc")));
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    if rc != 0 || st.reason != "pane_busy" || log.contains("backup:") || log.contains("send-keys") {
        return fail("pane_busy gate failed");
    }

    // Negative 4: find_busy_children on fake /proc
    let proc_root = root.join("fake-proc");
    for (pid, ppid, cmd) in [
        (100, 1, b"agy\0--conversation\0abc\0".as_slice()),
        (101, 100, b"python3\0/home/user/.config/debian/tmux-mcp.py\0".as_slice()),
        (102, 100, b"pure-watch\0wait-event\0--interval\x000.2\0".as_slice()),
    ] {
        let pd = proc_root.join(pid.to_string());
        fs::create_dir_all(&pd).unwrap();
        fs::write(pd.join("stat"), format!("{pid} (proc) S {ppid} 1 1\n")).unwrap();
        fs::write(pd.join("cmdline"), cmd).unwrap();
    }
    if !find_busy_children(Some(100), &proc_root).is_empty() {
        return fail("idle children falsely flagged busy");
    }
    let pd = proc_root.join("103");
    fs::create_dir_all(&pd).unwrap();
    fs::write(pd.join("stat"), "103 (bash) S 100 1 1\n").unwrap();
    fs::write(pd.join("cmdline"), b"pytest\0-q\0").unwrap();
    let busy = find_busy_children(Some(100), &proc_root);
    if busy.len() != 1 || busy[0].pid != 103 {
        return fail("busy child not detected");
    }

    // Negative 5: missing agy binary surfaces ok=false, rc=1, disk_compact_rc=127
    let _ = fs::remove_file(&log_file);
    fs::write(&pane_text, "Ready\n? for shortcuts\n").unwrap();
    fs::write(&backup_rc, "0\n").unwrap();
    fs::write(&inbox, format!("{{\"id\":\"4\",\"ts\":\"{old_ts}\"}}\n")).unwrap();
    let (rc, st) = execute_auto_compact(&make_opts_with_agy(root.join("no-proc"), None));
    if rc == 0
        || st.ok
        || st.reason != "compacted_disk_failed"
        || st.disk_compact_ok != Some(false)
        || st.disk_compact_rc != Some(127)
        || !st.compact_sent
    {
        return fail(&format!("missing agy gate failed: rc={rc} st={}", st.to_json()));
    }

    // Negative 6: failing agy binary surfaces ok=false, rc=1, disk_compact_rc=2
    let fake_agy_fail = root.join("fake-agy-fail");
    write_exec_script(&fake_agy_fail, "#!/bin/sh\necho 'boom' >&2\nexit 2\n");
    let (rc, st) = execute_auto_compact(&make_opts_with_agy(
        root.join("no-proc"),
        Some(fake_agy_fail.to_string_lossy().into_owned()),
    ));
    if rc == 0
        || st.ok
        || st.reason != "compacted_disk_failed"
        || st.disk_compact_ok != Some(false)
        || st.disk_compact_rc != Some(2)
        || !st.compact_sent
    {
        return fail(&format!("failing agy gate failed: rc={rc} st={}", st.to_json()));
    }

    let _ = fs::remove_dir_all(&root);
    println!("SELFTEST PASS: positive (compact+backup+0600) + negative (recent_activity, backup_failed, pane_busy, child_busy, disk_compact_missing, disk_compact_failed)");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_gates() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn resolve_agy_bin_finds_local_bin_with_minimal_path() {
        let root = env::temp_dir().join(format!("pure-compact-res-local-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let local_bin = root.join(".local/bin");
        fs::create_dir_all(&local_bin).unwrap();
        let agy_path = local_bin.join("agy");
        write_exec_script(&agy_path, "#!/bin/sh\nexit 0\n");

        let resolved = resolve_agy_bin_in(
            &root,
            None,
            &root.join("no-system-agy"),
            Some("/usr/bin:/bin"),
        );
        assert_eq!(resolved, Some(agy_path));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_agy_bin_respects_env_and_fallback_order() {
        let root = env::temp_dir().join(format!("pure-compact-res-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".local/bin")).unwrap();
        let local_agy = root.join(".local/bin/agy");
        let sys_agy = root.join("usr-local-bin/agy");
        let path_dir = root.join("path-bin");
        let path_agy = path_dir.join("agy");
        fs::create_dir_all(sys_agy.parent().unwrap()).unwrap();
        fs::create_dir_all(&path_dir).unwrap();
        write_exec_script(&local_agy, "#!/bin/sh\nexit 0\n");
        write_exec_script(&sys_agy, "#!/bin/sh\nexit 0\n");
        write_exec_script(&path_agy, "#!/bin/sh\nexit 0\n");

        // 1. Explicit env override wins
        let custom = "/custom/path/to/agy";
        assert_eq!(
            resolve_agy_bin_in(&root, Some(custom), &sys_agy, Some(path_dir.to_str().unwrap())),
            Some(PathBuf::from(custom))
        );
        // 2. ~/.local/bin/agy beats system and PATH
        assert_eq!(
            resolve_agy_bin_in(&root, None, &sys_agy, Some(path_dir.to_str().unwrap())),
            Some(local_agy.clone())
        );
        // 3. system /usr/local/bin/agy beats PATH
        fs::remove_file(&local_agy).unwrap();
        assert_eq!(
            resolve_agy_bin_in(&root, None, &sys_agy, Some(path_dir.to_str().unwrap())),
            Some(sys_agy.clone())
        );
        // 4. PATH is used last
        fs::remove_file(&sys_agy).unwrap();
        assert_eq!(
            resolve_agy_bin_in(&root, None, &sys_agy, Some(path_dir.to_str().unwrap())),
            Some(path_agy)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_agy_bin_returns_none_when_absent() {
        let root = env::temp_dir().join(format!("pure-compact-res-none-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let empty_dir = root.join("empty");
        fs::create_dir_all(&empty_dir).unwrap();

        let resolved = resolve_agy_bin_in(
            &root,
            None,
            &root.join("no-system-agy"),
            Some(empty_dir.to_str().unwrap()),
        );
        assert_eq!(resolved, None);
        let _ = fs::remove_dir_all(&root);
    }

    fn setup_flag_fixture(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, f64) {
        let root = env::temp_dir().join(format!("pure-compact-flag-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let inbox = root.join("inbox.jsonl");
        let flag_path = root.join("compact-needed.flag");
        let status_path = root.join("state/auto-compact-status.json");
        let pane_text = root.join("pane.txt");
        let backup_rc = root.join("backup.rc");
        let fake_tmux = root.join("fake-tmux");
        let fake_backup = root.join("fake-backup");
        let fake_agy = root.join("fake-agy");

        fs::write(&pane_text, "Ready\n? for shortcuts\n").unwrap();
        fs::write(&backup_rc, "0\n").unwrap();
        write_exec_script(
            &fake_tmux,
            &format!(
                "#!/bin/sh\ncase \"$*\" in\n  *has-session*) exit 0;;\n  *list-panes*) echo '%42|999999|0'; exit 0;;\n  *capture-pane*) cat '{}'; exit 0;;\n  *send-keys*) exit 0;;\nesac\nexit 0\n",
                pane_text.display()
            ),
        );
        write_exec_script(
            &fake_backup,
            &format!("#!/bin/sh\nexit \"$(cat '{}')\"\n", backup_rc.display()),
        );
        write_exec_script(&fake_agy, "#!/bin/sh\nexit 0\n");

        (root, inbox, flag_path, status_path, pane_text, backup_rc, fake_tmux, fake_backup, 1_798_000_000.0)
    }

    #[test]
    fn compact_flag_absent_keeps_default_threshold() {
        let (root, inbox, flag_path, status_path, _pane, _brc, fake_tmux, fake_backup, now_s) =
            setup_flag_fixture("absent");
        let fake_agy = root.join("fake-agy");
        // 5 minutes ago: idle under 3m, but recent under 15m
        let ts_5m = format_utc_iso(now_s - 300.0);
        fs::write(&inbox, format!("{{\"id\":\"1\",\"ts\":\"{ts_5m}\"}}\n")).unwrap();

        let opts = CompactOptions {
            socket: "test-sock".to_string(),
            session: "test-sess".to_string(),
            idle_mins: DEFAULT_IDLE_MINS,
            dry_run: false,
            inbox_path: inbox,
            flag_path,
            status_path,
            snapshot_path: root.join("handoff-snapshot.md"),
            backup_bin: fake_backup.to_string_lossy().into_owned(),
            agy_bin: Some(fake_agy.to_string_lossy().into_owned()),
            tmux_bin: fake_tmux.to_string_lossy().into_owned(),
            ready_pattern: DEFAULT_READY_REGEX.to_string(),
            skip_systemd_check: true,
            proc_root: root.join("no-proc"),
            now_s,
        };
        let (rc, st) = execute_auto_compact(&opts);
        assert_eq!(rc, 0);
        assert!(!st.compact_flag_active);
        assert_eq!(st.idle_mins_threshold, 15.0);
        assert_eq!(st.reason, "recent_activity");
        assert!(!st.compact_sent);
        let j = st.to_json();
        assert!(j.contains("\"compact_flag_active\":false"), "json={j}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compact_flag_present_lowers_threshold_and_removes_on_success() {
        let (root, inbox, flag_path, status_path, _pane, _brc, fake_tmux, fake_backup, now_s) =
            setup_flag_fixture("present-ok");
        let fake_agy = root.join("fake-agy");
        let ts_5m = format_utc_iso(now_s - 300.0);
        fs::write(&inbox, format!("{{\"id\":\"1\",\"ts\":\"{ts_5m}\"}}\n")).unwrap();
        fs::write(
            &flag_path,
            "{\"ts\":1797999900,\"last_reply_lag_s\":18.5,\"heartbeat_ms\":120}\n",
        )
        .unwrap();

        let snapshot_path = root.join("handoff-snapshot.md");
        let opts = CompactOptions {
            socket: "test-sock".to_string(),
            session: "test-sess".to_string(),
            idle_mins: DEFAULT_IDLE_MINS,
            dry_run: false,
            inbox_path: inbox,
            flag_path: flag_path.clone(),
            status_path,
            snapshot_path: snapshot_path.clone(),
            backup_bin: fake_backup.to_string_lossy().into_owned(),
            agy_bin: Some(fake_agy.to_string_lossy().into_owned()),
            tmux_bin: fake_tmux.to_string_lossy().into_owned(),
            ready_pattern: DEFAULT_READY_REGEX.to_string(),
            skip_systemd_check: true,
            proc_root: root.join("no-proc"),
            now_s,
        };
        let (rc, st) = execute_auto_compact(&opts);
        assert_eq!(rc, 0);
        assert!(st.ok);
        assert!(st.compact_flag_active);
        assert_eq!(st.idle_mins_threshold, 3.0);
        assert_eq!(st.reason, "compacted");
        assert!(st.compact_sent);
        assert_eq!(st.backup_ok, Some(true));
        assert_eq!(st.disk_compact_ok, Some(true));
        assert_eq!(st.snapshot_refreshed, Some(true));
        assert!(snapshot_path.is_file(), "handoff snapshot must be refreshed before /compact");
        assert!(!flag_path.exists(), "flag must be removed after successful compact");
        let j = st.to_json();
        assert!(j.contains("\"compact_flag_active\":true"), "json={j}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compact_flag_preserved_on_busy_recent_and_failures() {
        let (root, inbox, flag_path, status_path, pane_text, backup_rc, fake_tmux, fake_backup, now_s) =
            setup_flag_fixture("preserved");
        let fake_agy = root.join("fake-agy");
        let fake_agy_fail = root.join("fake-agy-fail");
        write_exec_script(&fake_agy_fail, "#!/bin/sh\necho fail >&2\nexit 2\n");
        let flag_body = "{\"ts\":1797999900,\"last_reply_lag_s\":21.0}\n";
        fs::write(&flag_path, flag_body).unwrap();

        let make = |agy_bin: Option<String>, idle_mins: f64| CompactOptions {
            socket: "test-sock".to_string(),
            session: "test-sess".to_string(),
            idle_mins,
            dry_run: false,
            inbox_path: inbox.clone(),
            flag_path: flag_path.clone(),
            status_path: status_path.clone(),
            snapshot_path: root.join("handoff-snapshot.md"),
            backup_bin: fake_backup.to_string_lossy().into_owned(),
            agy_bin,
            tmux_bin: fake_tmux.to_string_lossy().into_owned(),
            ready_pattern: DEFAULT_READY_REGEX.to_string(),
            skip_systemd_check: true,
            proc_root: root.join("no-proc"),
            now_s,
        };

        // 1. pane_busy keeps flag
        fs::write(&pane_text, "Running...\n").unwrap();
        let (rc, st) = execute_auto_compact(&make(Some(fake_agy.to_string_lossy().into_owned()), 15.0));
        assert_eq!(rc, 0);
        assert!(st.compact_flag_active);
        assert_eq!(st.idle_mins_threshold, 3.0);
        assert_eq!(st.reason, "pane_busy");
        assert!(flag_path.exists(), "flag must persist on pane_busy");

        // 2. recent_activity (< 3m) keeps flag
        fs::write(&pane_text, "Ready\n? for shortcuts\n").unwrap();
        let ts_1m = format_utc_iso(now_s - 60.0);
        fs::write(&inbox, format!("{{\"id\":\"2\",\"ts\":\"{ts_1m}\"}}\n")).unwrap();
        let (rc, st) = execute_auto_compact(&make(Some(fake_agy.to_string_lossy().into_owned()), 15.0));
        assert_eq!(rc, 0);
        assert!(st.compact_flag_active);
        assert_eq!(st.reason, "recent_activity");
        assert!(flag_path.exists(), "flag must persist on recent_activity");

        // 3. backup_failed keeps flag
        let ts_5m = format_utc_iso(now_s - 300.0);
        fs::write(&inbox, format!("{{\"id\":\"3\",\"ts\":\"{ts_5m}\"}}\n")).unwrap();
        fs::write(&backup_rc, "2\n").unwrap();
        let (rc, st) = execute_auto_compact(&make(Some(fake_agy.to_string_lossy().into_owned()), 15.0));
        assert_eq!(rc, 1);
        assert!(st.compact_flag_active);
        assert_eq!(st.reason, "backup_failed");
        assert!(flag_path.exists(), "flag must persist on backup_failed");

        // 4. disk_compact_failed keeps flag
        fs::write(&backup_rc, "0\n").unwrap();
        let (rc, st) = execute_auto_compact(&make(Some(fake_agy_fail.to_string_lossy().into_owned()), 15.0));
        assert_eq!(rc, 1);
        assert!(st.compact_flag_active);
        assert_eq!(st.reason, "compacted_disk_failed");
        assert!(flag_path.exists(), "flag must persist on disk_compact_failed");

        // 5. Explicit lower idle_mins is not raised by flag
        let ts_2m = format_utc_iso(now_s - 120.0);
        fs::write(&inbox, format!("{{\"id\":\"4\",\"ts\":\"{ts_2m}\"}}\n")).unwrap();
        let (rc, st) = execute_auto_compact(&make(Some(fake_agy.to_string_lossy().into_owned()), 1.0));
        assert_eq!(rc, 0);
        assert!(st.compact_flag_active);
        assert_eq!(st.idle_mins_threshold, 1.0);
        assert_eq!(st.reason, "compacted");
        assert!(!flag_path.exists(), "flag must be removed once compact succeeds");

        // 6. Empty/whitespace flag is treated as inactive
        fs::write(&flag_path, "   \n").unwrap();
        let _ = fs::remove_file(&status_path);
        let ts_5m_again = format_utc_iso(now_s - 300.0);
        fs::write(&inbox, format!("{{\"id\":\"5\",\"ts\":\"{ts_5m_again}\"}}\n")).unwrap();
        let (rc, st) = execute_auto_compact(&make(Some(fake_agy.to_string_lossy().into_owned()), 15.0));
        assert_eq!(rc, 0);
        assert!(!st.compact_flag_active);
        assert_eq!(st.idle_mins_threshold, 15.0);
        assert_eq!(st.reason, "recent_activity");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unflagged_respects_240m_cooldown_and_flag_bypasses() {
        let (root, inbox, flag_path, status_path, _pane, _brc, fake_tmux, fake_backup, now_s) =
            setup_flag_fixture("cooldown");
        let fake_agy = root.join("fake-agy");
        let ts_old = format_utc_iso(now_s - 1800.0);
        fs::write(&inbox, format!("{{\"id\":\"1\",\"ts\":\"{ts_old}\"}}\n")).unwrap();

        let make = |t: f64| CompactOptions {
            socket: "test-sock".to_string(),
            session: "test-sess".to_string(),
            idle_mins: DEFAULT_IDLE_MINS,
            dry_run: false,
            inbox_path: inbox.clone(),
            flag_path: flag_path.clone(),
            status_path: status_path.clone(),
            snapshot_path: root.join("handoff-snapshot.md"),
            backup_bin: fake_backup.to_string_lossy().into_owned(),
            agy_bin: Some(fake_agy.to_string_lossy().into_owned()),
            tmux_bin: fake_tmux.to_string_lossy().into_owned(),
            ready_pattern: DEFAULT_READY_REGEX.to_string(),
            skip_systemd_check: true,
            proc_root: root.join("no-proc"),
            now_s: t,
        };

        // 1. Initial unflagged compact succeeds and persists last_compact_ts
        let (rc1, st1) = execute_auto_compact(&make(now_s));
        assert_eq!(rc1, 0);
        assert_eq!(st1.reason, "compacted");
        assert_eq!(st1.last_compact_ts, Some(now_s));

        // 2. Unflagged 15m later is skipped with cooldown_not_elapsed and preserves last_compact_ts
        let (rc2, st2) = execute_auto_compact(&make(now_s + 15.0 * 60.0));
        assert_eq!(rc2, 0);
        assert!(st2.ok);
        assert_eq!(st2.reason, "cooldown_not_elapsed");
        assert!(!st2.compact_sent);
        assert_eq!(st2.last_compact_ts, Some(now_s));

        // 3. Unflagged 239m later is still skipped
        let (rc3, st3) = execute_auto_compact(&make(now_s + 239.0 * 60.0));
        assert_eq!(rc3, 0);
        assert_eq!(st3.reason, "cooldown_not_elapsed");
        assert!(!st3.compact_sent);

        // 4. Flagged 20m later bypasses 240m cooldown and uses URGENT_IDLE_MINS_THRESHOLD (3.0)
        let ts_5m = format_utc_iso(now_s + 20.0 * 60.0 - 300.0);
        fs::write(&inbox, format!("{{\"id\":\"2\",\"ts\":\"{ts_5m}\"}}\n")).unwrap();
        fs::write(&flag_path, "{\"ts\":1798000100,\"reason\":\"lag\"}\n").unwrap();
        let (rc4, st4) = execute_auto_compact(&make(now_s + 20.0 * 60.0));
        assert_eq!(rc4, 0);
        assert_eq!(st4.reason, "compacted");
        assert!(st4.compact_flag_active);
        assert_eq!(st4.idle_mins_threshold, URGENT_IDLE_MINS_THRESHOLD);
        assert!(st4.compact_sent);
        assert_eq!(st4.last_compact_ts, Some(now_s + 20.0 * 60.0));
        assert!(!flag_path.exists());

        // 5. Unflagged 240m after last_compact_ts runs normally again
        let t_after = now_s + 260.0 * 60.0;
        let ts_old2 = format_utc_iso(t_after - 1800.0);
        fs::write(&inbox, format!("{{\"id\":\"3\",\"ts\":\"{ts_old2}\"}}\n")).unwrap();
        let (rc5, st5) = execute_auto_compact(&make(t_after));
        assert_eq!(rc5, 0);
        assert_eq!(st5.reason, "compacted");
        assert!(st5.compact_sent);
        assert_eq!(st5.last_compact_ts, Some(t_after));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out, _) = run_cmd_timeout("sh", &["-c", "cat"], 1.5);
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

    #[test]
    fn write_exec_script_handles_special_path_and_mode() {
        if env::var("PURE_WES_CHILD").as_deref() == Ok("dash") {
            let rel = Path::new("-dash-script.sh");
            write_exec_script(rel, "#!/bin/sh\necho dash-ok\n");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(rel).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o755);
            }
            let (rc, out, err) = run_cmd_timeout("./-dash-script.sh", &[], 5.0);
            assert_eq!(rc, 0, "err={err:?}");
            assert_eq!(out.trim(), "dash-ok");
            return;
        }
        let root = env::temp_dir().join(format!("pure-compact-wes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("dir with 'quote'");
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("ok script.sh");
        write_exec_script(&script, "#!/bin/sh\necho ready\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&script).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        let (rc, out, err) = run_cmd_timeout(script.to_str().unwrap(), &[], 5.0);
        assert_eq!(rc, 0, "err={err:?}");
        assert_eq!(out.trim(), "ready");

        // Leading-`-` relative path in an isolated child cwd (avoids mutating process CWD).
        let exe = env::current_exe().unwrap();
        let out_dash = Command::new(exe)
            .args(["--exact", "tests::write_exec_script_handles_special_path_and_mode"])
            .current_dir(&root)
            .env("PURE_WES_CHILD", "dash")
            .output()
            .unwrap();
        assert!(
            out_dash.status.success(),
            "dash child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out_dash.stdout),
            String::from_utf8_lossy(&out_dash.stderr)
        );
        let _ = fs::remove_dir_all(&root);
    }
}
