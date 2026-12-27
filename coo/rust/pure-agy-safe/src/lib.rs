//! Zero-dependency subscription-first + Gemini API key fallback wrapper (`agy-safe` parity).

pub use pure_common::json;

use json::{JsonValue, to_json_compact};
use pure_fsm::redact_secrets as fsm_redact_secrets;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
unsafe extern "C" {
    fn getuid() -> u32;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    fn unlink(path: *const std::ffi::c_char) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

#[cfg(unix)]
const SIGTERM: c_int = 15;

static ACTIVE_CHILD_PID: AtomicI32 = AtomicI32::new(0);
static TEMP_LOG_PTR: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
extern "C" fn handle_sigterm(_sig: c_int) {
    let pid = ACTIVE_CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            let _ = kill(pid, SIGTERM);
        }
    }
    let ptr = TEMP_LOG_PTR.load(Ordering::SeqCst) as *const std::ffi::c_char;
    if !ptr.is_null() {
        unsafe {
            let _ = unlink(ptr);
        }
    }
    unsafe { _exit(143) };
}

pub fn install_sigterm_handler() {
    #[cfg(unix)]
    unsafe {
        let _ = signal(SIGTERM, handle_sigterm);
    }
}

pub const BILLING_URL: &str = "https://aistudio.google.com/usage";
pub const SPEND_URL: &str = "https://aistudio.google.com/spend";
pub const DEFAULT_PREFLIGHT_MIN_PCT: i32 = 3;
pub const DEFAULT_FALLBACK_MODEL: &str = "gemini-3.8-flash";

pub const PASSTHROUGH_SUBCOMMANDS: [&str; 17] = [
    "acp", "usage", "login", "logout", "help", "models", "update", "changelog", "install",
    "plugin", "plugins", "mcp", "conversations", "agent", "agents", "remote-control", "mic-serve",
];

pub const VALUE_FLAGS: [&str; 22] = [
    "--add-dir", "--agent", "--conversation", "-r", "--resume", "--effort", "--hub-port", "-i",
    "--prompt-interactive", "--input-format", "--json-schema", "--log-file", "--mode", "--model",
    "-m", "--output-format", "-p", "--print", "--prompt", "--print-timeout", "--project",
    "--settings",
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

fn is_tty(fd: i32) -> bool {
    #[cfg(unix)]
    {
        unsafe { isatty(fd) == 1 }
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        false
    }
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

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

fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn utc_now_iso() -> String {
    let ts = now_ts();
    let secs = ts.floor() as i64;
    let micros = ((ts - ts.floor()) * 1_000_000.0).round() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}+00:00",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub fn parse_iso_timestamp(ts: &str) -> Option<f64> {
    let s = ts.trim();
    if s.len() < 19 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let mo: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    let hh: i64 = s[11..13].parse().ok()?;
    let mm: i64 = s[14..16].parse().ok()?;
    let ss: i64 = s[17..19].parse().ok()?;
    let mut idx = 19usize;
    let mut frac = 0.0f64;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let fs = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx > fs {
            let fstr = format!("0.{}", &s[fs..idx]);
            frac = fstr.parse::<f64>().unwrap_or(0.0);
        }
    }
    let mut tz_offset_s = 0i64;
    if idx < b.len() {
        let rest = &s[idx..];
        if rest == "Z" || rest == "z" {
            tz_offset_s = 0;
        } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() >= 6 && rest.as_bytes()[3] == b':' {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let th: i64 = rest[1..3].parse().ok()?;
            let tm: i64 = rest[4..6].parse().ok()?;
            tz_offset_s = sign * (th * 3600 + tm * 60);
        }
    }
    let days = days_from_civil(y, mo, d);
    Some((days * 86_400 + hh * 3600 + mm * 60 + ss - tz_offset_s) as f64 + frac)
}

// ---------------------------------------------------------------------------
// Secret redaction & error classification
// ---------------------------------------------------------------------------

pub fn redact_secrets(text: &str, custom_key: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = if custom_key.len() >= 8 {
        text.replace(custom_key, "[REDACTED_API_KEY]")
    } else {
        text.to_string()
    };
    out = fsm_redact_secrets(&out);
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_http_status(lower: &str, code: &str) -> bool {
    let bytes = lower.as_bytes();
    for (i, _) in lower.match_indices(code) {
        let end = i + code.len();
        if end < bytes.len() && is_word_byte(bytes[end]) {
            continue;
        }
        let raw_prefix = &lower[..i];
        let prefix = raw_prefix.trim_end();
        let has_sep = prefix.len() < i || prefix.ends_with(':') || prefix.ends_with('=');
        if !has_sep {
            continue;
        }
        let check_lead = |lead: &str| -> bool {
            if let Some(rest) = prefix.strip_suffix(lead) {
                rest.is_empty() || !is_word_byte(rest.as_bytes()[rest.len() - 1])
            } else {
                false
            }
        };
        for lead in [
            "http status",
            "http",
            "status_code:",
            "status_code=",
            "status code:",
            "status code=",
            "status-code:",
            "status-code=",
            "status:",
            "status=",
            "status",
        ] {
            if check_lead(lead) {
                return true;
            }
        }
    }
    false
}

fn contains_phrase_ci(lower: &str, a: &str, b: &str) -> bool {
    for (i, _) in lower.match_indices(a) {
        let after = i + a.len();
        if i > 0 && is_word_byte(lower.as_bytes()[i - 1]) {
            continue;
        }
        let rest = &lower[after..];
        let mut p = 0;
        let rb = rest.as_bytes();
        while p < rb.len() && (rb[p] as char).is_ascii_whitespace() {
            p += 1;
        }
        if p == 0 {
            continue;
        }
        if rest[p..].starts_with(b) {
            let end = p + b.len();
            if end >= rb.len() || !is_word_byte(rb[end]) {
                return true;
            }
        }
    }
    false
}

pub fn matches_quota_or_auth_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("resource_exhausted")
        || lower.contains("unauthenticated")
        || lower.contains("rate_limit")
        || lower.contains("rate-limit")
        || contains_phrase_ci(&lower, "rate", "limit")
        || lower.contains("ratelimit")
        || contains_phrase_ci(&lower, "quota", "exceeded")
        || contains_phrase_ci(&lower, "weekly", "limit")
        || contains_phrase_ci(&lower, "too", "many requests")
        || contains_phrase_ci(&lower, "usage", "limit")
        || contains_phrase_ci(&lower, "authentication", "failed")
        || contains_phrase_ci(&lower, "token", "expired")
        || contains_phrase_ci(&lower, "not", "logged in")
        || contains_phrase_ci(&lower, "service", "unavailable")
        || contains_phrase_ci(&lower, "deadline", "exceeded")
        || contains_phrase_ci(&lower, "five", "hour limit")
        || contains_phrase_ci(&lower, "sign", "in required")
        || contains_phrase_ci(&lower, "sign_in", "required")
        || contains_phrase_ci(&lower, "sign-in", "required")
        || (lower.contains("sign_in") && lower.contains("required"))
        || contains_http_status(&lower, "429")
        || contains_http_status(&lower, "401")
        || contains_http_status(&lower, "503")
    {
        return true;
    }
    for (p, q) in [
        ("out of", "quota"),
        ("exhausted", "quota"),
        ("invalid", "token"),
        ("oauth", "fail"),
    ] {
        if let Some(pos) = lower.find(p)
            && lower[pos + p.len()..].lines().next().is_some_and(|ln| ln.contains(q))
        {
            return true;
        }
    }
    for prefix in ["connection", "request", "network", "rpc", "api", "upstream"] {
        for suffix in ["timeout", "timed out", "time out", "timedout"] {
            if contains_phrase_ci(&lower, prefix, suffix) {
                return true;
            }
        }
    }
    if contains_phrase_ci(&lower, "connection", "reset") || contains_phrase_ci(&lower, "connection", "refused") {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Key & URL loading (strict 0600, non-symlink, same-UID)
// ---------------------------------------------------------------------------

pub fn resolve_agy_bin() -> String {
    if let Ok(ov) = env::var("AGY_BIN")
        && !ov.trim().is_empty()
    {
        return ov.trim().to_string();
    }
    if let Ok(pv) = env::var("PATH") {
        for d in pv.split(':') {
            let c = Path::new(d).join("agy");
            if is_exec_file(&c) {
                return c.to_string_lossy().into_owned();
            }
        }
    }
    for fb in [
        home_dir().join(".local/bin/agy"),
        PathBuf::from("/usr/local/bin/agy"),
        PathBuf::from("/usr/bin/agy"),
    ] {
        if is_exec_file(&fb) {
            return fb.to_string_lossy().into_owned();
        }
    }
    "agy".to_string()
}

fn is_exec_file(p: &Path) -> bool {
    let Ok(m) = fs::metadata(p) else { return false };
    if !m.is_file() { return false; }
    #[cfg(unix)]
    { m.permissions().mode() & 0o111 != 0 }
    #[cfg(not(unix))]
    { true }
}

pub fn load_backup_api_key(silent: bool) -> String {
    for var in ["GEMINI_API_KEY", "GEMINI_BACKUP_API_KEY"] {
        if let Ok(v) = env::var(var)
            && !v.trim().is_empty()
        {
            return v.trim().to_string();
        }
    }
    let key_file = env::var("AGY_BACKUP_KEY_FILE")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".config/pure/gemini-api.env"));
    if !key_file.exists() {
        return String::new();
    }
    let meta = match fs::symlink_metadata(&key_file) {
        Ok(m) => m,
        Err(e) => {
            if !silent { eprintln!("[agy-safe] warning: failed to stat {}: {e}", key_file.display()); }
            return String::new();
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        if !silent { eprintln!("[agy-safe] warning: backup key file is not a regular file: {}", key_file.display()); }
        return String::new();
    }
    #[cfg(unix)]
    {
        if meta.uid() != unsafe { getuid() } {
            if !silent { eprintln!("[agy-safe] warning: backup key file is not owned by the current user: {}", key_file.display()); }
            return String::new();
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            if !silent { eprintln!("[agy-safe] warning: refusing backup key file with permissions broader than 0600 ({mode:04o})"); }
            return String::new();
        }
    }
    let Ok(raw) = fs::read_to_string(&key_file) else {
        return String::new();
    };
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rest = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        if let Some(after) = rest
            .strip_prefix("GEMINI_BACKUP_API_KEY")
            .or_else(|| rest.strip_prefix("GEMINI_API_KEY"))
            && let Some(eq) = after.trim_start().strip_prefix('=')
        {
            let mut val = eq.trim();
            if val.len() >= 2
                && ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
            {
                val = val[1..val.len() - 1].trim();
            }
            if !val.is_empty() {
                return val.to_string();
            }
        } else if !line.starts_with("export") && !line.contains('=') {
            return line.to_string();
        }
    }
    String::new()
}

pub fn is_valid_https_url(url: &str) -> bool {
    if !url.starts_with("https://") {
        return false;
    }
    if url.chars().any(|c| c.is_whitespace() || (c as u32) < 32 || matches!(c, '`' | '(' | ')' | '<' | '>' | '"' | '\'')) {
        return false;
    }
    let host = url["https://".len()..].split(['/', '?']).next().unwrap_or("");
    !host.is_empty() && host.contains('.')
}

fn load_local_https_url(env_var: &str, file_env_var: &str, default_file: &str, default_url: &str) -> (String, bool) {
    if let Ok(v) = env::var(env_var) {
        let t = v.trim();
        if is_valid_https_url(t) {
            return (t.to_string(), true);
        }
    }
    let path = env::var(file_env_var)
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| expand_tilde(default_file));
    if path.as_os_str().is_empty() {
        return (default_url.to_string(), false);
    }
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return (default_url.to_string(), false);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return (default_url.to_string(), false);
    }
    #[cfg(unix)]
    {
        if meta.uid() != unsafe { getuid() } || (meta.mode() & 0o077) != 0 {
            return (default_url.to_string(), false);
        }
    }
    if let Ok(raw) = fs::read_to_string(&path) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if is_valid_https_url(t) {
                return (t.to_string(), true);
            }
            return (default_url.to_string(), false);
        }
    }
    (default_url.to_string(), false)
}

pub fn load_api_billing_url() -> String {
    load_local_https_url("AGY_API_BILLING_URL", "AGY_API_BILLING_URL_FILE", "~/.config/pure/api-billing-url", BILLING_URL).0
}

pub fn load_api_spend_url() -> (String, bool) {
    load_local_https_url("AGY_API_SPEND_URL", "AGY_API_SPEND_URL_FILE", "~/.config/pure/api-spend-url", SPEND_URL)
}

// ---------------------------------------------------------------------------
// Argument parsing & settings merging
// ---------------------------------------------------------------------------

pub fn find_subcommand(args: &[String]) -> &str {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return "";
        }
        if VALUE_FLAGS.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return a;
    }
    ""
}

fn load_settings_dict(val: &str) -> BTreeMap<String, JsonValue> {
    let s = val.trim();
    if s.starts_with('{') && s.ends_with('}') {
        if let Ok(JsonValue::Object(m)) = json::parse(s) {
            return m;
        }
        return BTreeMap::new();
    }
    if !s.is_empty() && Path::new(s).is_file()
        && let Ok(raw) = fs::read_to_string(s)
        && let Ok(JsonValue::Object(m)) = json::parse(&raw)
    {
        return m;
    }
    BTreeMap::new()
}

pub fn merge_settings_arg(args: &[String], model_provider: &str) -> (Vec<String>, bool) {
    let mut merged = BTreeMap::new();
    let mut cleaned = Vec::new();
    let mut first_pos: Option<usize> = None;
    let mut had_settings = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            cleaned.extend_from_slice(&args[i..]);
            break;
        }
        if a == "--settings" {
            had_settings = true;
            if first_pos.is_none() {
                first_pos = Some(cleaned.len());
            }
            if let Some(next) = args.get(i + 1) {
                merged.extend(load_settings_dict(next));
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(rest) = a.strip_prefix("--settings=") {
            had_settings = true;
            if first_pos.is_none() {
                first_pos = Some(cleaned.len());
            }
            merged.extend(load_settings_dict(rest));
            i += 1;
            continue;
        }
        cleaned.push(a.clone());
        i += 1;
    }
    merged.insert("modelProvider".to_string(), JsonValue::String(model_provider.to_string()));
    let payload = to_json_compact(&JsonValue::Object(merged));
    if had_settings
        && let Some(pos) = first_pos
    {
        cleaned.insert(pos, "--settings".to_string());
        cleaned.insert(pos + 1, payload);
        return (cleaned, true);
    }
    cleaned.push("--settings".to_string());
    cleaned.push(payload);
    (cleaned, false)
}

pub fn extract_requested_model(args: &[String]) -> String {
    let mut model = String::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            break;
        }
        if a == "-m" || a == "--model" {
            if let Some(next) = args.get(i + 1) {
                model = next.trim().to_string();
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--model=").or_else(|| a.strip_prefix("-m=")) {
            model = rest.trim().to_string();
        }
        i += 1;
    }
    model
}

pub fn rewrite_model_for_api_mode(args: &[String]) -> (Vec<String>, String) {
    let fb = env::var("AGY_FALLBACK_MODEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_FALLBACK_MODEL.to_string());
    let mut out = args.to_vec();
    let mut mapped = String::new();
    let mut i = 0;
    while i < out.len() {
        let a = out[i].clone();
        if a == "--" {
            break;
        }
        if (a == "-m" || a == "--model") && i + 1 < out.len() {
            let curr = out[i + 1].trim().to_string();
            if !curr.is_empty() && !curr.to_ascii_lowercase().starts_with("gemini") {
                out[i + 1] = fb.clone();
                mapped = format!("{curr} -> {fb}");
            }
            i += 2;
            continue;
        }
        if let Some(curr) = a.strip_prefix("--model=") {
            let ct = curr.trim();
            if !ct.is_empty() && !ct.to_ascii_lowercase().starts_with("gemini") {
                out[i] = format!("--model={fb}");
                mapped = format!("{ct} -> {fb}");
            }
        } else if let Some(curr) = a.strip_prefix("-m=") {
            let ct = curr.trim();
            if !ct.is_empty() && !ct.to_ascii_lowercase().starts_with("gemini") {
                out[i] = format!("-m={fb}");
                mapped = format!("{ct} -> {fb}");
            }
        }
        i += 1;
    }
    (out, mapped)
}

pub fn rewrite_interactive_args(args: &[String], elapsed_s: f64) -> Vec<String> {
    let has_resume = args.iter().any(|a| {
        matches!(a.as_str(), "--continue" | "-c" | "--resume" | "--conversation")
            || a.starts_with("--conversation=")
    });
    if has_resume || elapsed_s < 15.0 {
        return args.to_vec();
    }
    let mut out = Vec::new();
    let mut removed = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-i" || a == "--prompt-interactive" {
            removed = true;
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if a.starts_with("--prompt-interactive=") {
            removed = true;
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    if removed {
        out.push("--continue".to_string());
    }
    out
}

pub fn apply_managed_permission_mode(args: &[String], managed: bool) -> Result<Vec<String>, String> {
    if !managed {
        return Ok(args.to_vec());
    }
    let mode = env::var("AGY_PERMISSION_MODE")
        .unwrap_or_else(|_| "full".to_string())
        .trim()
        .to_ascii_lowercase();
    let mode = if mode.is_empty() { "full" } else { mode.as_str() };
    if !matches!(mode, "full" | "auto" | "strict") {
        return Err(format!("invalid AGY_PERMISSION_MODE={mode:?} (expected: full, auto, strict)"));
    }
    if args.iter().any(|a| matches!(a.as_str(), "--mode" | "--dangerously-skip-permissions") || a.starts_with("--mode=")) {
        return Ok(args.to_vec());
    }
    let mut out = match mode {
        "full" => vec!["--dangerously-skip-permissions".to_string()],
        "auto" => vec!["--mode".to_string(), "auto".to_string()],
        _ => vec!["--mode".to_string(), "accept-edits".to_string()],
    };
    out.extend_from_slice(args);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pre-flight quota check & local telemetry
// ---------------------------------------------------------------------------

pub fn resolve_preflight_min_pct() -> i32 {
    env::var("AGY_PREFLIGHT_MIN_PCT")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .map(|v| v.clamp(0, 50))
        .unwrap_or(DEFAULT_PREFLIGHT_MIN_PCT)
}

fn group_matches_pool(grp: &BTreeMap<String, JsonValue>, target_pool: &str) -> bool {
    let name = grp.get("name").and_then(JsonValue::as_str).unwrap_or("").to_ascii_lowercase();
    let buckets = grp.get("buckets").and_then(JsonValue::as_array).unwrap_or(&[]);
    let has_id = |prefix: &str| {
        buckets.iter().any(|b| {
            b.as_object()
                .and_then(|o| o.get("id"))
                .and_then(JsonValue::as_str)
                .is_some_and(|id| id.to_ascii_lowercase().starts_with(prefix))
        })
    };
    if target_pool == "3p" {
        name.contains("claude") || name.contains("gpt") || has_id("3p-")
    } else {
        name.contains("gemini") || has_id("gemini-")
    }
}

pub fn check_preflight_quota_exhausted(
    agy_bin: &str,
    sub_env: &[(String, String)],
    requested_model: &str,
    min_pct: i32,
) -> (bool, &'static str) {
    let req_l = requested_model.trim().to_ascii_lowercase();
    let target_pool = if !req_l.is_empty() && !req_l.starts_with("gemini") { "3p" } else { "gemini" };
    let label = if target_pool == "3p" { "Claude/GPT" } else { "Gemini" };
    let mut cmd = Command::new(agy_bin);
    cmd.args(["--settings", "{\"modelProvider\":\"\"}", "usage", "--json"])
        .env_clear()
        .envs(sub_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else { return (false, label); };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut out_h = child.stdout.take().map(|mut r| {
        std::thread::spawn(move || { let mut b = Vec::new(); let _ = r.read_to_end(&mut b); b })
    });
    let st = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break None,
        }
    };
    let stdout = out_h.take().and_then(|h| h.join().ok()).unwrap_or_default();
    if st.is_none_or(|s| !s.success()) || stdout.is_empty() {
        return (false, label);
    }
    let Ok(parsed) = json::parse(&String::from_utf8_lossy(&stdout)) else {
        return (false, label);
    };
    let Some(groups) = parsed
        .as_object()
        .and_then(|o| o.get("command"))
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|d| d.get("groups"))
        .and_then(JsonValue::as_array)
    else {
        return (false, label);
    };
    for grp in groups {
        let Some(go) = grp.as_object() else { continue };
        if !group_matches_pool(go, target_pool) { continue; }
        let Some(buckets) = go.get("buckets").and_then(JsonValue::as_array) else { continue };
        for b in buckets {
            if let Some(frac) = b.as_object().and_then(|o| o.get("remaining_fraction")).and_then(JsonValue::as_f64)
                && (frac * 100.0).round() as i32 <= min_pct
            {
                return (true, label);
            }
        }
    }
    (false, label)
}

fn fmt_compact_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

pub fn scan_local_24h_tokens(now_ts_override: Option<f64>) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    totals.insert("input_tokens".to_string(), 0u64);
    totals.insert("cache_read_tokens".to_string(), 0u64);
    totals.insert("output_tokens".to_string(), 0u64);
    totals.insert("steps".to_string(), 0u64);

    let brain_dir = env::var("AGY_BRAIN_DIR")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".gemini/antigravity-cli/brain"));
    if !brain_dir.is_dir() {
        return totals;
    }
    let cutoff = now_ts_override.unwrap_or_else(now_ts) - 86_400.0;
    let cutoff_sys = UNIX_EPOCH + Duration::from_secs_f64(cutoff.max(0.0));
    let mut cands = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(&brain_dir) {
        for entry in rd.filter_map(Result::ok) {
            let dp = entry.path();
            if !dp.is_dir() { continue; }
            let tl = dp.join(".system_generated/logs/transcript.jsonl");
            if tl.is_file() { cands.insert(tl); }
            if let Ok(sub) = fs::read_dir(&dp) {
                for fe in sub.filter_map(Result::ok) {
                    let fp = fe.path();
                    if fp.is_file()
                        && fp.extension().is_some_and(|e| e == "jsonl")
                        && fp.file_name().is_some_and(|n| n != "transcript_full.jsonl")
                    {
                        cands.insert(fp);
                    }
                }
            }
        }
    }
    for path in cands {
        if fs::metadata(&path).and_then(|m| m.modified()).is_ok_and(|mt| mt < cutoff_sys) {
            continue;
        }
        let Ok(file) = File::open(&path) else { continue };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("\"PLANNER_RESPONSE\"") {
                continue;
            }
            let Ok(JsonValue::Object(obj)) = json::parse(&line) else { continue };
            if obj.get("type").and_then(JsonValue::as_str) != Some("PLANNER_RESPONSE") { continue; }
            let Some(ts_s) = obj.get("created_at").and_then(JsonValue::as_str) else { continue };
            let Some(ts) = parse_iso_timestamp(ts_s) else { continue };
            if ts < cutoff { continue; }
            let add = |k: &str, m: &mut BTreeMap<String, u64>| {
                let v = obj.get(k).and_then(JsonValue::as_f64).map(|n| n.max(0.0) as u64).unwrap_or(0);
                *m.entry(k.to_string()).or_insert(0) += v;
            };
            add("input_tokens", &mut totals);
            add("cache_read_tokens", &mut totals);
            add("output_tokens", &mut totals);
            *totals.entry("steps".to_string()).or_insert(0) += 1;
        }
    }
    totals
}

pub fn build_api_usage_report() -> Result<BTreeMap<String, JsonValue>, String> {
    let log_file = env::var("AGY_FALLBACK_LOG")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".local/state/tmux-ai/agy-fallback.log"));
    let mut count = 0u64;
    let mut latest = String::new();
    match fs::read_to_string(&log_file) {
        Ok(raw) => {
            for line in raw.lines() {
                if let Ok(JsonValue::Object(obj)) = json::parse(line)
                    && obj.get("event").and_then(JsonValue::as_str) == Some("agy_fallback")
                {
                    count += 1;
                    if let Some(ts) = obj.get("ts").and_then(JsonValue::as_str)
                        && ts > latest.as_str()
                    {
                        latest = ts.to_string();
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot read local fallback log: {e}")),
    }
    let (spend_url, spend_cfg) = load_api_spend_url();
    let tok_map = scan_local_24h_tokens(None);
    let mut tok_obj = BTreeMap::new();
    for (k, v) in tok_map {
        tok_obj.insert(k, JsonValue::Number(v as f64));
    }
    let mut rep = BTreeMap::new();
    rep.insert("fallback_attempts".to_string(), JsonValue::Number(count as f64));
    rep.insert("latest_fallback_at".to_string(), if latest.is_empty() { JsonValue::Null } else { JsonValue::String(latest) });
    rep.insert("token_usage".to_string(), JsonValue::Null);
    rep.insert("cost".to_string(), JsonValue::Null);
    rep.insert("backup_key_configured".to_string(), JsonValue::Bool(!load_backup_api_key(true).is_empty()));
    rep.insert("local_24h_tokens".to_string(), JsonValue::Object(tok_obj));
    rep.insert("billing_url".to_string(), JsonValue::String(load_api_billing_url()));
    rep.insert("spend_url".to_string(), JsonValue::String(spend_url));
    rep.insert("spend_url_configured".to_string(), JsonValue::Bool(spend_cfg));
    Ok(rep)
}

pub fn format_usage_telemetry_block(rep: &BTreeMap<String, JsonValue>) -> String {
    let key_txt = if rep.get("backup_key_configured").and_then(JsonValue::as_bool) == Some(true) { "ready (0600)" } else { "missing" };
    let fb = rep.get("fallback_attempts").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
    let loc = rep.get("local_24h_tokens").and_then(JsonValue::as_object);
    let get_u = |k: &str| loc.and_then(|m| m.get(k)).and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
    let billing = rep.get("billing_url").and_then(JsonValue::as_str).unwrap_or(BILLING_URL);
    let spend = rep.get("spend_url").and_then(JsonValue::as_str).unwrap_or(SPEND_URL);
    format!(
        "Gemini API (Local Telemetry):\n  Backup key: {key_txt} | Fallbacks: {fb}\n  Local 24h tokens (all local sessions): in={} / cache={} / out={} ({} steps)\n  Billing: {billing}\n  Spend:   {spend}",
        fmt_compact_tokens(get_u("input_tokens")),
        fmt_compact_tokens(get_u("cache_read_tokens")),
        fmt_compact_tokens(get_u("output_tokens")),
        get_u("steps"),
    )
}

pub fn log_fallback_event(reason: &str, exit_code: i32, model_map: &str, custom_key: &str) {
    let log_file = env::var("AGY_FALLBACK_LOG")
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(|_| home_dir().join(".local/state/tmux-ai/agy-fallback.log"));
    if let Some(parent) = log_file.parent() {
        let _ = fs::create_dir_all(parent);
        #[cfg(unix)]
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut entry = BTreeMap::new();
    entry.insert("ts".to_string(), JsonValue::String(utc_now_iso()));
    entry.insert("event".to_string(), JsonValue::String("agy_fallback".to_string()));
    entry.insert("switch".to_string(), JsonValue::String("subscription -> gemini_api_key".to_string()));
    entry.insert("trigger".to_string(), JsonValue::String(redact_secrets(reason, custom_key)));
    entry.insert("model_mapped".to_string(), JsonValue::String(model_map.to_string()));
    entry.insert("attempt1_exit".to_string(), JsonValue::Number(exit_code as f64));
    let clean_line = format!("{}\n", redact_secrets(&to_json_compact(&JsonValue::Object(entry)), custom_key));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    if let Ok(mut f) = opts.open(&log_file) {
        #[cfg(unix)]
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        let _ = f.write_all(clean_line.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// Child execution (clean stdout/stderr separation + SIGTERM propagation)
// ---------------------------------------------------------------------------

fn run_child(cmd_args: &[String], child_env: &[(String, String)], is_interactive: bool) -> (i32, String, String) {
    let mut cmd = Command::new(&cmd_args[0]);
    cmd.args(&cmd_args[1..])
        .env_clear()
        .envs(child_env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    if is_interactive {
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[agy-safe] failed to spawn {}: {e}", cmd_args[0]);
                return (127, e.to_string(), String::new());
            }
        };
        ACTIVE_CHILD_PID.store(child.id() as i32, Ordering::SeqCst);
        let rc = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
        return (rc, String::new(), String::new());
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child: Child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[agy-safe] failed to spawn {}: {e}", cmd_args[0]);
            return (127, e.to_string(), String::new());
        }
    };
    ACTIVE_CHILD_PID.store(child.id() as i32, Ordering::SeqCst);
    const MAX_CAP: usize = 65_536;

    let out_h = child.stdout.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut cap = Vec::new();
            let mut stdout = std::io::stdout();
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = stdout.write_all(&buf[..n]);
                        let _ = stdout.flush();
                        if cap.len() < MAX_CAP {
                            let take = n.min(MAX_CAP - cap.len());
                            cap.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&cap).into_owned()
        })
    });
    let err_h = child.stderr.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut cap = Vec::new();
            let mut stderr = std::io::stderr();
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = stderr.write_all(&buf[..n]);
                        let _ = stderr.flush();
                        if cap.len() < MAX_CAP {
                            let take = n.min(MAX_CAP - cap.len());
                            cap.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&cap).into_owned()
        })
    });

    let rc = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
    ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
    let captured_out = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let captured_err = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
    (rc, captured_err, captured_out)
}

fn create_temp_log_0600() -> Option<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = env::temp_dir().join(format!("agy-sub-{}-{nanos}.log", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    if opts.open(&path).is_ok() {
        #[cfg(unix)]
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        Some(path)
    } else {
        None
    }
}

struct TempLogGuard {
    path: Option<PathBuf>,
    _cpath: Option<std::ffi::CString>,
}
impl TempLogGuard {
    fn new(path: Option<PathBuf>) -> Self {
        let cpath = path
            .as_ref()
            .and_then(|p| std::ffi::CString::new(p.to_string_lossy().as_bytes()).ok());
        if let Some(ref c) = cpath {
            TEMP_LOG_PTR.store(c.as_ptr() as usize, Ordering::SeqCst);
        }
        Self { path, _cpath: cpath }
    }
}
impl Drop for TempLogGuard {
    fn drop(&mut self) {
        TEMP_LOG_PTR.store(0, Ordering::SeqCst);
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

fn env_without_keys() -> Vec<(String, String)> {
    env::vars()
        .filter(|(k, _)| k != "GEMINI_API_KEY" && k != "GEMINI_BACKUP_API_KEY")
        .collect()
}

fn env_with_key(key: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = env::vars().filter(|(k, _)| k != "GEMINI_API_KEY").collect();
    out.push(("GEMINI_API_KEY".to_string(), key.to_string()));
    out
}

pub fn run_main(raw_args: Vec<String>) -> i32 {
    install_sigterm_handler();

    if raw_args.first().is_some_and(|a| a == "api-usage") {
        if raw_args.iter().any(|a| a != "api-usage" && a != "--json") {
            eprintln!("Usage: agy-safe api-usage [--json]");
            return 2;
        }
        let want_json = raw_args.iter().any(|a| a == "--json");
        let rep = match build_api_usage_report() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[agy-safe] {e}");
                return 1;
            }
        };
        if want_json {
            println!("{}", to_json_compact(&JsonValue::Object(rep)));
        } else {
            let fb = rep.get("fallback_attempts").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
            let key_txt = if rep.get("backup_key_configured").and_then(JsonValue::as_bool) == Some(true) { "ready (0600)" } else { "missing" };
            let loc = rep.get("local_24h_tokens").and_then(JsonValue::as_object);
            let get_u = |k: &str| loc.and_then(|m| m.get(k)).and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
            println!("Gemini API fallback attempts: {fb}");
            if let Some(latest) = rep.get("latest_fallback_at").and_then(JsonValue::as_str) {
                println!("Most recent fallback: {latest}");
            }
            println!("Backup key: {key_txt}");
            println!(
                "Local 24h tokens (all local sessions): in={} / cache={} / out={} ({} steps)",
                fmt_compact_tokens(get_u("input_tokens")),
                fmt_compact_tokens(get_u("cache_read_tokens")),
                fmt_compact_tokens(get_u("output_tokens")),
                get_u("steps"),
            );
            println!("Billing: {}", rep.get("billing_url").and_then(JsonValue::as_str).unwrap_or(BILLING_URL));
            println!("Spend:   {}", rep.get("spend_url").and_then(JsonValue::as_str).unwrap_or(SPEND_URL));
        }
        return 0;
    }

    if raw_args.iter().any(|a| a == "--selftest") {
        return run_selftest();
    }

    let mut clean_args = Vec::new();
    let mut explicit_api_mode = false;
    let mut is_managed = false;
    for a in &raw_args {
        if a == "--managed" {
            is_managed = true;
        } else if a == "--api-fallback-only" || a == "--agy-mode=api" {
            explicit_api_mode = true;
        } else if let Some(val) = a.strip_prefix("--agy-mode=") {
            if val.trim().eq_ignore_ascii_case("api") {
                explicit_api_mode = true;
            }
        } else {
            clean_args.push(a.clone());
        }
    }
    let agy_mode_env = env::var("AGY_MODE").unwrap_or_default().trim().to_ascii_lowercase();
    if agy_mode_env == "api" {
        explicit_api_mode = true;
    }

    let sub = find_subcommand(&clean_args).to_string();
    let agy_bin = resolve_agy_bin();

    if sub == "usage" {
        let sub_env = env_without_keys();
        let (sub_args, _) = merge_settings_arg(&clean_args, "");
        let mut pre = Vec::new();
        let mut post = Vec::new();
        let mut i = 0;
        while i < sub_args.len() {
            if sub_args[i] == "--settings" && i + 1 < sub_args.len() {
                pre.push(sub_args[i].clone());
                pre.push(sub_args[i + 1].clone());
                i += 2;
            } else if sub_args[i].starts_with("--settings=") {
                pre.push(sub_args[i].clone());
                i += 1;
            } else {
                post.push(sub_args[i].clone());
                i += 1;
            }
        }
        let want_json = post.iter().any(|a| a == "--json");
        let mut final_args = vec![agy_bin];
        final_args.extend(pre);
        final_args.extend(post);
        if want_json {
            let mut cmd = Command::new(&final_args[0]);
            cmd.args(&final_args[1..])
                .env_clear()
                .envs(sub_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let Ok(out) = cmd.output() else { return 1; };
            let _ = std::io::stderr().write_all(&out.stderr);
            let sout = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && !sout.trim().is_empty()
                && let Ok(JsonValue::Object(mut obj)) = json::parse(&sout)
            {
                if let Ok(rep) = build_api_usage_report() {
                    obj.insert("api_usage".to_string(), JsonValue::Object(rep));
                }
                println!("{}", to_json_compact(&JsonValue::Object(obj)));
                return 0;
            }
            let _ = std::io::stdout().write_all(&out.stdout);
            return out.status.code().unwrap_or(1);
        }
        let mut cmd = Command::new(&final_args[0]);
        cmd.args(&final_args[1..])
            .env_clear()
            .envs(sub_env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let rc = cmd.status().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        if rc == 0 && let Ok(rep) = build_api_usage_report() {
            println!();
            println!("{}", format_usage_telemetry_block(&rep));
        }
        return rc;
    }

    if PASSTHROUGH_SUBCOMMANDS.contains(&sub.as_str())
        || clean_args.iter().any(|a| matches!(a.as_str(), "--help" | "-h" | "--version"))
    {
        return Command::new(&agy_bin)
            .args(&clean_args)
            .status()
            .map(|s| s.code().unwrap_or(1))
            .unwrap_or(1);
    }

    clean_args = match apply_managed_permission_mode(&clean_args, is_managed) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[agy-safe] error: {e}");
            return 1;
        }
    };

    if env::var("GEMINI_API_KEY").is_ok_and(|v| !v.trim().is_empty()) {
        explicit_api_mode = true;
    }

    if explicit_api_mode {
        let key = load_backup_api_key(false);
        let api_env = if !key.is_empty() { env_with_key(&key) } else { env::vars().collect() };
        let (api_args, _) = merge_settings_arg(&clean_args, "gemini");
        let mut full = vec![agy_bin];
        full.extend(api_args);
        return run_child(&full, &api_env, true).0;
    }

    let sub_env = env_without_keys();
    let has_print = clean_args.iter().any(|a| matches!(a.as_str(), "-p" | "--print" | "--prompt") || a.starts_with("--prompt="));

    let preflight_env = env::var("AGY_PREFLIGHT_QUOTA").unwrap_or_default();
    let want_preflight = preflight_env.trim() != "0"
        && !has_print
        && (is_managed || preflight_env.trim() == "1")
        && (agy_mode_env.is_empty() || agy_mode_env == "auto");
    if want_preflight {
        let pf_key = load_backup_api_key(true);
        let min_pct = resolve_preflight_min_pct();
        let req_model = extract_requested_model(&clean_args);
        if !pf_key.is_empty() {
            let (exhausted, pool_label) = check_preflight_quota_exhausted(&agy_bin, &sub_env, &req_model, min_pct);
            if exhausted {
                let (api_args0, _) = merge_settings_arg(&clean_args, "gemini");
                let (api_args, model_map) = rewrite_model_for_api_mode(&api_args0);
                let api_env = env_with_key(&pf_key);
                log_fallback_event(&format!("preflight_quota_low ({pool_label} <= {min_pct}%)"), 0, &model_map, &pf_key);
                let mut msg = format!("[agy-safe] preflight quota check: {pool_label} subscription quota <= {min_pct}%; launching directly with Gemini API Key");
                if !model_map.is_empty() {
                    msg.push_str(&format!(" (model: {model_map})"));
                }
                eprintln!("{msg}");
                let mut full = vec![agy_bin];
                full.extend(api_args);
                return run_child(&full, &api_env, true).0;
            }
        }
    }

    let (mut sub_args, _) = merge_settings_arg(&clean_args, "");
    let has_log_file = sub_args.iter().any(|a| a == "--log-file" || a.starts_with("--log-file="));
    let temp_log = if !has_log_file { create_temp_log_0600() } else { None };
    if let Some(ref lp) = temp_log {
        sub_args.push("--log-file".to_string());
        sub_args.push(lp.to_string_lossy().into_owned());
    }
    let temp_guard = TempLogGuard::new(temp_log);
    let is_interactive = !has_print && is_tty(0) && is_tty(1);

    let t0 = Instant::now();
    let mut full1 = vec![agy_bin.clone()];
    full1.extend(sub_args);
    let (rc1, cap_err, cap_out) = run_child(&full1, &sub_env, is_interactive);
    let log_content = temp_guard
        .path
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();
    drop(temp_guard);
    let elapsed = t0.elapsed().as_secs_f64();

    if rc1 == 0 || rc1 == 130 || rc1 == 143 {
        return rc1;
    }

    let primary = format!("{cap_err}\n{log_content}");
    let diag = if !primary.trim().is_empty() { primary } else { cap_out };
    if !matches_quota_or_auth_error(&diag) {
        return rc1;
    }

    let reason_raw = diag
        .lines()
        .map(str::trim)
        .find(|ln| matches_quota_or_auth_error(ln))
        .unwrap_or("quota/auth error");
    let reason: String = redact_secrets(reason_raw, "").chars().take(240).collect();

    let backup_key = load_backup_api_key(false);
    if backup_key.is_empty() {
        eprintln!("[agy-safe] subscription quota/auth error detected ({reason}), but fallback skipped: no backup API key configured at ~/.config/pure/gemini-api.env");
        return rc1;
    }

    let (api_args0, _) = merge_settings_arg(&clean_args, "gemini");
    let (mut api_args, model_map) = rewrite_model_for_api_mode(&api_args0);
    if is_interactive {
        api_args = rewrite_interactive_args(&api_args, elapsed);
    }
    let api_env = env_with_key(&backup_key);
    log_fallback_event(&format!("Attempt 1 exit {rc1}: {reason}"), rc1, &model_map, &backup_key);
    let mut msg = format!("[agy-safe] subscription quota/auth failure ({reason}); falling back to Gemini API Key");
    if !model_map.is_empty() {
        msg.push_str(&format!(" (model: {model_map})"));
    }
    eprintln!("{msg}");
    let mut full2 = vec![agy_bin];
    full2.extend(api_args);
    let rc2 = run_child(&full2, &api_env, true).0;
    if rc2 != 0 {
        eprintln!("[agy-safe] API key fallback completed with exit code {rc2}");
    }
    rc2
}

// ---------------------------------------------------------------------------
// Hermetic --selftest
// ---------------------------------------------------------------------------

pub fn run_selftest() -> i32 {
    let Ok(exe) = env::current_exe() else { return 1; };
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let td = env::temp_dir().join(format!("agy-safe-rs-selftest-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&td);
    if fs::create_dir_all(&td).is_err() {
        return 1;
    }

    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&td);
        1
    };

    let fake_key = ["AIza", "SyFakeKey1234567890abcdefTest"].concat();
    let fake_aq = ["AQ", ".FakeTestKey1234567890abcdefTest"].concat();
    let key_file = td.join("gemini-api.env");
    let log_file = td.join("agy-fallback.log");
    fs::write(&key_file, format!("export GEMINI_API_KEY=\"{fake_key}\"\n")).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();

    let fake_agy = td.join("fake-agy.py");
    let fake_src = r#"#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
sc = os.environ.get("FAKE_AGY_SCENARIO", "success")
clog = os.environ.get("FAKE_AGY_CALL_LOG", "")
if clog:
    with open(clog, "a") as f:
        f.write(json.dumps({"args": args, "env_key": os.environ.get("GEMINI_API_KEY", "")}) + "\n")
if "usage" in args and os.environ.get("FAKE_AGY_USAGE_JSON"):
    print(os.environ["FAKE_AGY_USAGE_JSON"])
    sys.exit(0)
if sc == "success": sys.exit(0)
if sc == "fail_429_then_ok":
    if os.environ.get("GEMINI_API_KEY"): sys.exit(0)
    print("HTTP 429: RESOURCE_EXHAUSTED quota exceeded key " + "AIza" + "SyFakeKey1234567890abcdefTest", file=sys.stderr)
    sys.exit(1)
if sc == "fail_503_then_ok":
    if os.environ.get("GEMINI_API_KEY"): sys.exit(0)
    print("HTTP 503: SERVICE_UNAVAILABLE", file=sys.stderr)
    sys.exit(1)
if sc == "fail_bogus":
    print("Error: unknown flag --bogus", file=sys.stderr)
    sys.exit(2)
if sc == "fail_both":
    print("HTTP 429 quota exceeded" if not os.environ.get("GEMINI_API_KEY") else "HTTP 500 error", file=sys.stderr)
    sys.exit(1)
if sc == "stdout_fp":
    print("Analysis: server returned HTTP 429 and timeout")
    print("SyntaxError: invalid syntax", file=sys.stderr)
    sys.exit(1)
if sc == "bare_nums":
    print("Found 429 rows and 503 cols; timeout = 30", file=sys.stderr)
    sys.exit(1)
if sc == "sigint": sys.exit(130)
if sc == "sleep_sigterm":
    pid_f = os.environ.get("FAKE_AGY_PID_FILE", "")
    if pid_f:
        with open(pid_f, "w") as fp:
            fp.write(str(os.getpid()))
    time.sleep(30)
    sys.exit(0)
sys.exit(0)
"#;
    fs::write(&fake_agy, fake_src).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o755)).unwrap();

    let run_sub = |sc: &str, args: &[&str], extra: &[(&str, &str)]| -> (i32, String, String, Vec<JsonValue>) {
        let clog = td.join(format!("c-{}-{sc}.jsonl", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        let mut cmd = Command::new(&exe);
        cmd.args(args)
            .env_remove("GEMINI_API_KEY")
            .env_remove("GEMINI_BACKUP_API_KEY")
            .env_remove("AGY_MODE")
            .env_remove("AGY_PERMISSION_MODE")
            .env_remove("AGY_PREFLIGHT_QUOTA")
            .env_remove("FAKE_AGY_USAGE_JSON")
            .env("AGY_BIN", &fake_agy)
            .env("AGY_BACKUP_KEY_FILE", &key_file)
            .env("AGY_FALLBACK_LOG", &log_file)
            .env("AGY_BRAIN_DIR", td.join("no-brain"))
            .env("AGY_API_BILLING_URL_FILE", td.join("no-bill"))
            .env("AGY_API_SPEND_URL_FILE", td.join("no-spend"))
            .env("FAKE_AGY_SCENARIO", sc)
            .env("FAKE_AGY_CALL_LOG", &clog);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        let calls: Vec<JsonValue> = fs::read_to_string(&clog)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| json::parse(l).ok())
            .collect();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            calls,
        )
    };

    let mut passed = 0usize;
    macro_rules! ok { ($cond:expr, $m:expr) => { if !$cond { return fail($m); } passed += 1; }; }

    // 1. Sub success
    let (rc, _, _, c) = run_sub("success", &["--print", "hi"], &[]);
    ok!(rc == 0 && c.len() == 1, "sub success failed");
    // 2. 429 fallback + redaction
    let (rc, _, _, c) = run_sub("fail_429_then_ok", &["--print", "hi"], &[]);
    ok!(rc == 0 && c.len() == 2, "429 fallback failed");
    let lt = fs::read_to_string(&log_file).unwrap_or_default();
    ok!(!lt.contains(&fake_key) && !lt.contains(&fake_aq), "key leaked in log");
    // 3. Model remap
    let (rc, _, _, c) = run_sub("fail_429_then_ok", &["--model", "claude-opus-5-5-high", "--print", "hi"], &[]);
    ok!(rc == 0 && c.len() == 2 && c[1].as_object().unwrap().get("args").unwrap().as_array().unwrap().iter().any(|v| v.as_str() == Some("gemini-3.8-flash")), "model remap failed");
    // 4. Caller GEMINI_API_KEY direct mode
    let (rc, _, _, c) = run_sub("success", &["--print", "hi"], &[("GEMINI_API_KEY", &fake_key)]);
    ok!(rc == 0 && c.len() == 1, "direct api mode failed");
    // 5. usage forces subscription
    let (rc, _, _, c) = run_sub("success", &["usage", "--json"], &[("GEMINI_API_KEY", &fake_key)]);
    ok!(rc == 0 && c.len() == 1 && c[0].as_object().unwrap().get("env_key").and_then(JsonValue::as_str) == Some(""), "usage leaked key");
    // 6. Bogus flag no fallback
    let (rc, _, _, c) = run_sub("fail_bogus", &["--bogus"], &[]);
    ok!(rc == 2 && c.len() == 1, "bogus flag triggered fallback");
    // 7. No backup key exits 1
    let (rc, _, _, c) = run_sub("fail_429_then_ok", &["--print", "hi"], &[("AGY_BACKUP_KEY_FILE", "/nonexistent")]);
    ok!(rc == 1 && c.len() == 1, "no backup key retried");
    // 8. Both fail -> strictly 2 attempts
    let (rc, _, _, c) = run_sub("fail_both", &["--print", "hi"], &[]);
    ok!(rc == 1 && c.len() == 2, "infinite retry loop");
    // 9. SIGINT 130 no fallback
    let (rc, _, _, c) = run_sub("sigint", &["--print", "hi"], &[]);
    ok!(rc == 130 && c.len() == 1, "sigint triggered fallback");
    // 10. 503 fallback
    let (rc, _, _, c) = run_sub("fail_503_then_ok", &["--print", "hi"], &[]);
    ok!(rc == 0 && c.len() == 2, "503 fallback failed");
    // 11. stdout false positive no fallback
    let (rc, out, err, c) = run_sub("stdout_fp", &["--print", "hi"], &[]);
    ok!(rc == 1 && c.len() == 1 && out.contains("HTTP 429") && err.contains("SyntaxError"), "stdout false positive");
    // 12. bare numbers no fallback
    let (rc, _, _, c) = run_sub("bare_nums", &["--print", "hi"], &[]);
    ok!(rc == 1 && c.len() == 1, "bare numbers false positive");
    // 13. api-usage zero agy calls
    let (rc, out, _, c) = run_sub("success", &["api-usage", "--json"], &[]);
    ok!(rc == 0 && c.is_empty() && out.contains("backup_key_configured"), "api-usage failed");
    // 14. --managed invalid mode fails closed
    let (rc, _, _, c) = run_sub("success", &["--managed", "--print", "hi"], &[("AGY_PERMISSION_MODE", "bogus")]);
    ok!(rc == 1 && c.is_empty(), "invalid AGY_PERMISSION_MODE allowed");
    // 15. broad perms key refused
    #[cfg(unix)]
    {
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o640)).unwrap();
        let (rc, _, err, c) = run_sub("fail_429_then_ok", &["--print", "hi"], &[]);
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        ok!(rc == 1 && c.len() == 1 && err.contains("refusing backup key file"), "0640 key accepted");
    }
    // 16. flag-aware subcommand detection
    ok!(find_subcommand(&["-p".into(), "usage".into()]).is_empty(), "-p usage hijacked");
    ok!(find_subcommand(&["--settings".into(), "{}".into(), "usage".into()]) == "usage", "usage after --settings missed");
    // 17. URL validation
    ok!(is_valid_https_url("https://aistudio.google.com/usage") && !is_valid_https_url("javascript:alert(1)"), "url validation wrong");

    // 18. Model-aware preflight quota check
    let mixed_q = r#"{"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","remaining_fraction":0.03},{"id":"gemini-5h","remaining_fraction":0.8}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","remaining_fraction":0.50}]}]}}}"#;
    let pf_keep_log = td.join("pf-claude-keep.log");
    let (rc, _, _, c) = run_sub("success", &["--managed", "--model", "claude-opus-5-5-high", "--continue"], &[("AGY_MODE", "auto"), ("AGY_FALLBACK_LOG", pf_keep_log.to_str().unwrap()), ("FAKE_AGY_USAGE_JSON", mixed_q)]);
    let launches: Vec<_> = c.iter().filter(|v| !v.as_object().unwrap().get("args").unwrap().as_array().unwrap().iter().any(|a| a.as_str() == Some("usage"))).collect();
    ok!(rc == 0 && launches.len() == 1 && launches[0].as_object().unwrap().get("env_key").and_then(JsonValue::as_str) == Some("") && !pf_keep_log.exists(), "preflight hijacked Claude when Claude=50%");

    let low_3p_q = r#"{"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","remaining_fraction":0.80}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","remaining_fraction":0.03}]}]}}}"#;
    let pf_3p_log = td.join("pf-3p-sw.log");
    let (rc, _, _, c) = run_sub("success", &["--managed", "--model", "claude-opus-5-5-high", "--continue"], &[("AGY_MODE", "auto"), ("AGY_FALLBACK_LOG", pf_3p_log.to_str().unwrap()), ("FAKE_AGY_USAGE_JSON", low_3p_q)]);
    let launches: Vec<_> = c.iter().filter(|v| !v.as_object().unwrap().get("args").unwrap().as_array().unwrap().iter().any(|a| a.as_str() == Some("usage"))).collect();
    ok!(rc == 0 && launches.len() == 1 && launches[0].as_object().unwrap().get("env_key").and_then(JsonValue::as_str) == Some(fake_key.as_str()) && pf_3p_log.exists(), "preflight failed to switch Claude<=3%");

    let round_low_q = r#"{"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","remaining_fraction":0.034}]}]}}}"#;
    let pf_g_log = td.join("pf-g-round.log");
    let (rc, _, _, c) = run_sub("success", &["--managed", "--continue"], &[("AGY_MODE", "auto"), ("AGY_FALLBACK_LOG", pf_g_log.to_str().unwrap()), ("FAKE_AGY_USAGE_JSON", round_low_q)]);
    let launches: Vec<_> = c.iter().filter(|v| !v.as_object().unwrap().get("args").unwrap().as_array().unwrap().iter().any(|a| a.as_str() == Some("usage"))).collect();
    ok!(rc == 0 && launches.len() == 1 && launches[0].as_object().unwrap().get("env_key").and_then(JsonValue::as_str) == Some(fake_key.as_str()), "preflight failed to switch Gemini at 0.034");

    let healthy_q = r#"{"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","remaining_fraction":0.04}]}]}}}"#;
    let pf_h_log = td.join("pf-g-keep.log");
    let (rc, _, _, c) = run_sub("success", &["--managed", "--continue"], &[("AGY_MODE", "auto"), ("AGY_FALLBACK_LOG", pf_h_log.to_str().unwrap()), ("FAKE_AGY_USAGE_JSON", healthy_q)]);
    let launches: Vec<_> = c.iter().filter(|v| !v.as_object().unwrap().get("args").unwrap().as_array().unwrap().iter().any(|a| a.as_str() == Some("usage"))).collect();
    ok!(rc == 0 && launches.len() == 1 && launches[0].as_object().unwrap().get("env_key").and_then(JsonValue::as_str) == Some("") && !pf_h_log.exists(), "preflight switched Gemini at 0.04");

    // 19. api-billing-url & api-spend-url 0600 positive + 0640/symlink/javascript: negative
    let bill_ok = td.join("bill-ok");
    let spend_ok = td.join("spend-ok");
    let bill_url_v = "https://aistudio.google.com/usage?project=ok-proj";
    let spend_url_v = "https://aistudio.google.com/spend?project=ok-proj";
    fs::write(&bill_ok, format!("# note\n{bill_url_v}\n")).unwrap();
    fs::write(&spend_ok, format!("# note\n{spend_url_v}\n")).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&bill_ok, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&spend_ok, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (rc, out, _, _) = run_sub("success", &["api-usage", "--json"], &[("AGY_API_BILLING_URL_FILE", bill_ok.to_str().unwrap()), ("AGY_API_SPEND_URL_FILE", spend_ok.to_str().unwrap())]);
    let rep_ok = json::parse(&out).ok();
    ok!(rc == 0 && rep_ok.as_ref().and_then(JsonValue::as_object).is_some_and(|o| o.get("billing_url").and_then(JsonValue::as_str) == Some(bill_url_v) && o.get("spend_url").and_then(JsonValue::as_str) == Some(spend_url_v) && o.get("spend_url_configured").and_then(JsonValue::as_bool) == Some(true)), "billing/spend 0600 file load failed");

    #[cfg(unix)]
    {
        fs::set_permissions(&bill_ok, fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(&spend_ok, fs::Permissions::from_mode(0o640)).unwrap();
        let (_, out_perm, _, _) = run_sub("success", &["api-usage", "--json"], &[("AGY_API_BILLING_URL_FILE", bill_ok.to_str().unwrap()), ("AGY_API_SPEND_URL_FILE", spend_ok.to_str().unwrap())]);
        fs::set_permissions(&bill_ok, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&spend_ok, fs::Permissions::from_mode(0o600)).unwrap();
        let rp = json::parse(&out_perm).ok();
        ok!(rp.as_ref().and_then(JsonValue::as_object).is_some_and(|o| o.get("billing_url").and_then(JsonValue::as_str) == Some(BILLING_URL) && o.get("spend_url").and_then(JsonValue::as_str) == Some(SPEND_URL) && o.get("spend_url_configured").and_then(JsonValue::as_bool) == Some(false)), "0640 billing/spend URL accepted");

        let bill_sym = td.join("bill-sym");
        let spend_sym = td.join("spend-sym");
        let _ = std::os::unix::fs::symlink(&bill_ok, &bill_sym);
        let _ = std::os::unix::fs::symlink(&spend_ok, &spend_sym);
        let (_, out_sym, _, _) = run_sub("success", &["api-usage", "--json"], &[("AGY_API_BILLING_URL_FILE", bill_sym.to_str().unwrap()), ("AGY_API_SPEND_URL_FILE", spend_sym.to_str().unwrap())]);
        let rs = json::parse(&out_sym).ok();
        ok!(rs.as_ref().and_then(JsonValue::as_object).is_some_and(|o| o.get("billing_url").and_then(JsonValue::as_str) == Some(BILLING_URL) && o.get("spend_url").and_then(JsonValue::as_str) == Some(SPEND_URL)), "symlink billing/spend URL accepted");
    }
    let bad_js = td.join("bad-js");
    fs::write(&bad_js, "javascript:alert(1)\n").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&bad_js, fs::Permissions::from_mode(0o600)).unwrap();
    let (_, out_js, _, _) = run_sub("success", &["api-usage", "--json"], &[("AGY_API_BILLING_URL_FILE", bad_js.to_str().unwrap()), ("AGY_API_SPEND_URL_FILE", bad_js.to_str().unwrap())]);
    let rj = json::parse(&out_js).ok();
    ok!(rj.as_ref().and_then(JsonValue::as_object).is_some_and(|o| o.get("billing_url").and_then(JsonValue::as_str) == Some(BILLING_URL) && o.get("spend_url").and_then(JsonValue::as_str) == Some(SPEND_URL)), "javascript: URL accepted");

    // 20. SIGTERM terminates child (no orphan), removes temp --log-file, exits 143
    #[cfg(unix)]
    {
        let pid_f = td.join("sig-child.pid");
        let before_logs: BTreeSet<String> = fs::read_dir(env::temp_dir())
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("agy-sub-"))
            .collect();
        let mut child = Command::new(&exe)
            .args(["--print", "wait"])
            .env_remove("GEMINI_API_KEY")
            .env_remove("GEMINI_BACKUP_API_KEY")
            .env("AGY_BIN", &fake_agy)
            .env("AGY_BACKUP_KEY_FILE", &key_file)
            .env("AGY_FALLBACK_LOG", &log_file)
            .env("FAKE_AGY_SCENARIO", "sleep_sigterm")
            .env("FAKE_AGY_PID_FILE", &pid_f)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..40 {
            if pid_f.is_file() { break; }
            std::thread::sleep(Duration::from_millis(25));
        }
        let child_pid: i32 = fs::read_to_string(&pid_f).unwrap_or_default().trim().parse().unwrap_or(0);
        if child_pid <= 0 {
            let _ = child.kill();
            let _ = child.wait();
            return fail("sigterm child never started");
        }
        passed += 1;
        unsafe { let _ = kill(child.id() as c_int, SIGTERM); }
        let st = child.wait().unwrap();
        ok!(st.code() == Some(143), "sigterm did not exit 143");
        std::thread::sleep(Duration::from_millis(120));
        let alive = unsafe { kill(child_pid as c_int, 0) } == 0;
        if alive { unsafe { let _ = kill(child_pid as c_int, 9); } }
        ok!(!alive, "sigterm orphaned child process");
        let after_logs: BTreeSet<String> = fs::read_dir(env::temp_dir())
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("agy-sub-"))
            .collect();
        ok!(after_logs.difference(&before_logs).next().is_none(), "sigterm leaked temp log file");
    }

    let _ = fs::remove_dir_all(&td);
    println!("[agy-safe] SELFTEST PASS {passed}/{passed} checks passed.");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_matcher_precision() {
        assert!(matches_quota_or_auth_error("HTTP 429 Too Many Requests"));
        assert!(matches_quota_or_auth_error("status_code: 503"));
        assert!(matches_quota_or_auth_error("Connection timed out"));
        assert!(!matches_quota_or_auth_error("Found 429 rows and 503 cols; timeout = 5"));
    }

    #[test]
    fn settings_merge_and_managed() {
        let (m, had) = merge_settings_arg(&["--settings".into(), r#"{"theme":"mocha"}"#.into(), "--print".into(), "x".into()], "");
        assert!(had && m[0] == "--settings" && m[1].contains("mocha") && m[1].contains("\"modelProvider\":\"\""));
        assert!(apply_managed_permission_mode(&["--print".into(), "x".into()], true).unwrap()[0] == "--dangerously-skip-permissions");
    }
}
