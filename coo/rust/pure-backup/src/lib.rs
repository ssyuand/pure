//! Zero-corruption rotating backup & verified restore for Chief's conversation context.

pub use pure_common::json;
pub use pure_common::sha256;
pub mod sqlite;

use json::{JsonValue, push_json_f64, push_json_str};
use sha256::sha256_reader;
use sqlite::SqliteApi;
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_NB: c_int = 4;
#[cfg(unix)]
const LOCK_UN: c_int = 8;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

pub const DEFAULT_REMOTE_DIR: &str = "backups/chief-context/latest";
pub const RETAIN_RECENT_COUNT: usize = 8;
pub const RETAIN_DAILY_DAYS: i64 = 7;
pub const RSYNC_RC_VANISHED: i32 = 24;
pub const BRAIN_RSYNC_EXCLUDES: &[&str] = &["/.system_generated/messages/undelivered/"];
const REMOTE_TIMEOUT_S: f64 = 30.0;
const RSYNC_STDERR_MAX_CHARS: usize = 240;

pub fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn default_pinned_conv_path() -> PathBuf {
    home_dir().join(".local/state/assistant/chief-conversation-id")
}

pub fn default_antigravity_dir() -> PathBuf {
    home_dir().join(".gemini/antigravity-cli")
}

pub fn default_assistant_dir() -> PathBuf {
    home_dir().join(".local/state/assistant")
}

pub fn default_dest_dir() -> PathBuf {
    home_dir().join("backups/chief-context")
}

pub fn default_remote_config_path() -> PathBuf {
    home_dir().join(".config/pure/backup-remote")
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

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn utc_stamp(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn utc_iso(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub fn log(msg: &str) {
    println!("[{}] {msg}", utc_iso(now_epoch_secs()));
}

pub fn validate_conv_id(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 || s.contains("..") {
        return Err(format!("Invalid conversation ID: '{s}'"));
    }
    let b = s.as_bytes();
    if !b[0].is_ascii_alphanumeric() {
        return Err(format!("Invalid conversation ID: '{s}'"));
    }
    if !b[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(format!("Invalid conversation ID: '{s}'"));
    }
    Ok(s.to_string())
}

pub fn resolve_conv_id(cli_id: Option<&str>, pinned_path: &Path) -> Result<String, String> {
    if let Some(id) = cli_id {
        return validate_conv_id(id);
    }
    if let Ok(env_id) = env::var("CHIEF_CONV_ID")
        && !env_id.trim().is_empty()
    {
        return validate_conv_id(&env_id);
    }
    if pinned_path.is_file() {
        let raw = fs::read_to_string(pinned_path).unwrap_or_default();
        if !raw.trim().is_empty() {
            return validate_conv_id(&raw);
        }
    }
    Err(format!(
        "No conversation ID configured; pass --conv-id, set CHIEF_CONV_ID, or write {}",
        pinned_path.display()
    ))
}

fn norm_rel_posix(raw: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Remote path must be relative without '..': '{raw}'"));
            }
        }
    }
    if parts.is_empty() {
        return Err(format!("Invalid normalized remote path: '{raw}'"));
    }
    Ok(parts.join("/"))
}

pub fn parse_remote_spec(spec: &str) -> Result<(String, String), String> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Err("Remote backup destination cannot be empty".to_string());
    }
    if raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("Invalid control character in remote destination".to_string());
    }
    let (host_raw, path_raw) = match raw.split_once(':') {
        Some((h, p)) => (h, p),
        None => (raw, DEFAULT_REMOTE_DIR),
    };
    let host = host_raw.trim();
    let ok_host = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if host.is_empty() || host.starts_with('-') {
        return Err(format!("Invalid remote host target: '{host}'"));
    }
    let valid_host = match host.split_once('@') {
        Some((u, h)) => {
            !u.is_empty() && !h.is_empty() && !h.contains('@') && u.bytes().all(ok_host) && h.bytes().all(ok_host)
        }
        None => host.bytes().all(ok_host),
    };
    if !valid_host {
        return Err(format!("Invalid remote host target: '{host}'"));
    }
    let mut rp = path_raw.trim();
    if let Some(rest) = rp.strip_prefix("~/") {
        rp = rest;
    } else if rp == "~" {
        rp = "";
    }
    rp = rp.trim_end_matches('/');
    if rp.is_empty() {
        rp = DEFAULT_REMOTE_DIR;
    }
    if rp.starts_with('/') || rp.split('/').any(|seg| seg == "..") {
        return Err(format!("Remote path must be relative to remote home without '..': '{rp}'"));
    }
    let norm = norm_rel_posix(rp)?;
    if !norm
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(format!("Unsafe characters in remote path: '{norm}'"));
    }
    Ok((host.to_string(), norm))
}

pub fn load_remote_config_file(path: &Path) -> Result<Option<String>, String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink remote config: {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("Remote config is not a regular file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "Remote config {} must have mode 0600 (got 0o{mode:o})",
                path.display()
            ));
        }
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    for line in raw.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            return Ok(Some(t.to_string()));
        }
    }
    Ok(None)
}

pub fn resolve_remote_target(
    cli_remote: Option<&str>,
    config_path: &Path,
    enable_remote: bool,
) -> Result<Option<(String, String)>, String> {
    if !enable_remote {
        return Ok(None);
    }
    if let Some(r) = cli_remote {
        return Ok(Some(parse_remote_spec(r)?));
    }
    if let Ok(env_r) = env::var("CHIEF_BACKUP_REMOTE")
        && !env_r.trim().is_empty()
    {
        return Ok(Some(parse_remote_spec(&env_r)?));
    }
    match load_remote_config_file(config_path)? {
        Some(spec) => Ok(Some(parse_remote_spec(&spec)?)),
        None => Ok(None),
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| format!("failed creating {}: {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path).map_err(|e| format!("failed creating {}: {e}", path.display()))?;
    Ok(())
}

fn chmod_0600(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed chmod 0600 {}: {e}", path.display()))?;
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    sha256_reader(f).map_err(|e| format!("failed hashing {}: {e}", path.display()))
}

fn count_lines(path: &Path) -> u64 {
    let Ok(mut f) = File::open(path) else {
        return 0;
    };
    let mut buf = [0u8; 65536];
    let mut count = 0u64;
    while let Ok(n) = f.read(&mut buf) {
        if n == 0 {
            break;
        }
        count += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
    }
    count
}

fn dir_stats(path: &Path) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.filter_map(Result::ok) {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push(p);
            } else if meta.file_type().is_file() {
                files += 1;
                bytes += meta.len();
            }
        }
    }
    (files, bytes)
}

fn run_cmd_timeout(program: &str, args: &[String], timeout_s: f64) -> (i32, String, String) {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return (127, String::new(), e.to_string()),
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
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(1.0));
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
        return (124, String::new(), format!("timed out after {timeout_s:.0}s"));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    (status.and_then(|s| s.code()).unwrap_or(1), out_s, err_s)
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn is_b64_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_kv_stop_byte(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b'&' | b')')
}

fn is_webhook_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn starts_with_ascii_ci(bytes: &[u8], pat: &[u8]) -> bool {
    bytes.len() >= pat.len() && bytes[..pat.len()].eq_ignore_ascii_case(pat)
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
        if prev_ok && starts_with_ascii_ci(&bytes[i..], b"bearer") {
            let mut j = i + 6;
            if j < bytes.len() && bytes[j] == b' ' {
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let tok_start = j;
                while j < bytes.len() && is_b64_token_byte(bytes[j]) {
                    j += 1;
                }
                if j - tok_start >= 6 {
                    out.push_str(&input[i..tok_start]);
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn already_redacted_value(tail: &[u8]) -> bool {
    if tail.starts_with(b"[REDACTED]") {
        return true;
    }
    for scheme in [
        b"bearer ".as_slice(),
        b"basic ".as_slice(),
        b"digest ".as_slice(),
        b"token ".as_slice(),
        b"bot ".as_slice(),
        b"apikey ".as_slice(),
        b"aws4-hmac-sha256 ".as_slice(),
    ] {
        if starts_with_ascii_ci(tail, scheme) && tail[scheme.len()..].starts_with(b"[REDACTED]") {
            return true;
        }
    }
    false
}

fn consume_multiparam_auth_value(bytes: &[u8]) -> usize {
    let mut pos = 0;
    let mut any_pair = false;
    loop {
        let mut p = pos;
        let k_start = p;
        while p < bytes.len() && !matches!(bytes[p], b'=' | b' ' | b',' | b';') {
            p += 1;
        }
        if p == k_start || p >= bytes.len() || bytes[p] != b'=' {
            break;
        }
        p += 1; // skip '='
        if p >= bytes.len() {
            break;
        }
        if matches!(bytes[p], b'"' | b'\'') {
            let quote = bytes[p];
            p += 1;
            while p < bytes.len() && bytes[p] != quote {
                if bytes[p] == b'\\' && p + 1 < bytes.len() {
                    p += 2;
                } else {
                    p += 1;
                }
            }
            if p < bytes.len() {
                p += 1;
            }
        } else {
            let v_start = p;
            while p < bytes.len() && !matches!(bytes[p], b' ' | b',' | b';' | b'"' | b'\'' | b')') {
                p += 1;
            }
            if p == v_start {
                break;
            }
        }
        pos = p;
        any_pair = true;
        let mut sep = pos;
        if sep < bytes.len() && bytes[sep] == b',' {
            sep += 1;
            while sep < bytes.len() && bytes[sep] == b' ' {
                sep += 1;
            }
            pos = sep;
            continue;
        }
        break;
    }
    if any_pair {
        return pos;
    }
    let mut j = 0;
    while j < bytes.len() && !is_kv_stop_byte(bytes[j]) {
        j += 1;
    }
    j
}

fn consume_cookie_chain(bytes: &[u8]) -> usize {
    let mut pos = 0;
    while pos < bytes.len() && !is_kv_stop_byte(bytes[pos]) {
        pos += 1;
    }
    if pos == 0 {
        return 0;
    }
    loop {
        let mut p = pos;
        while p < bytes.len() && bytes[p] == b' ' {
            p += 1;
        }
        if p >= bytes.len() || bytes[p] != b';' {
            break;
        }
        p += 1;
        while p < bytes.len() && bytes[p] == b' ' {
            p += 1;
        }
        let name_start = p;
        while p < bytes.len() && bytes[p] != b'=' && !is_kv_stop_byte(bytes[p]) {
            p += 1;
        }
        if p == name_start || p >= bytes.len() || bytes[p] != b'=' {
            break;
        }
        p += 1; // skip '='
        let val_start = p;
        while p < bytes.len() && !is_kv_stop_byte(bytes[p]) {
            p += 1;
        }
        if p == val_start {
            break;
        }
        pos = p;
    }
    pos
}

fn match_auth_scheme_span(tail: &[u8]) -> Option<(usize, usize)> {
    const MULTIPARAM: &[&[u8]] = &[b"digest", b"aws4-hmac-sha256"];
    const SINGLE: &[&[u8]] = &[b"basic", b"bearer", b"token", b"bot", b"apikey"];
    for scheme in MULTIPARAM {
        if starts_with_ascii_ci(tail, scheme) {
            let mut j = scheme.len();
            if j < tail.len() && tail[j] == b' ' {
                while j < tail.len() && tail[j] == b' ' {
                    j += 1;
                }
                if j < tail.len() && !tail[j..].starts_with(b"[REDACTED]") {
                    let consumed = consume_multiparam_auth_value(&tail[j..]);
                    if consumed > 0 {
                        return Some((j, j + consumed));
                    }
                }
            }
        }
    }
    for scheme in SINGLE {
        if starts_with_ascii_ci(tail, scheme) {
            let mut j = scheme.len();
            if j < tail.len() && tail[j] == b' ' {
                while j < tail.len() && tail[j] == b' ' {
                    j += 1;
                }
                if j < tail.len() && !tail[j..].starts_with(b"[REDACTED]") {
                    let mut end = j;
                    while end < tail.len() && !is_kv_stop_byte(tail[end]) {
                        end += 1;
                    }
                    if end > j {
                        return Some((j, end));
                    }
                }
            }
        }
    }
    None
}

fn redact_kv_secrets(input: &str) -> String {
    const HEADER_KEYS: &[&[u8]] = &[b"authorization", b"set-cookie", b"x-api-key", b"cookie"];
    const VALUE_KEYS: &[&[u8]] = &[
        b"password",
        b"api-key",
        b"api_key",
        b"apikey",
        b"passwd",
        b"secret",
        b"token",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_strict = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'-');
        let prev_loose = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let mut matched = false;
        let groups: &[(bool, &[&[u8]])] =
            &[(prev_strict, HEADER_KEYS), (prev_loose, VALUE_KEYS)];
        for &(prev_ok, keys) in groups {
            if !prev_ok || matched {
                continue;
            }
            for key in keys {
                if starts_with_ascii_ci(&bytes[i..], key) {
                    let mut j = i + key.len();
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if j < bytes.len() && matches!(bytes[j], b':' | b'=') {
                        j += 1;
                        while j < bytes.len() && bytes[j] == b' ' {
                            j += 1;
                        }
                        if j < bytes.len() && !already_redacted_value(&bytes[j..]) {
                            if *key == b"authorization"
                                && let Some((s_end, v_end)) = match_auth_scheme_span(&bytes[j..])
                            {
                                out.push_str(&input[i..j + s_end]);
                                out.push_str("[REDACTED]");
                                i = j + v_end;
                                matched = true;
                                break;
                            }
                            let val_start = j;
                            let consumed = if *key == b"cookie" {
                                consume_cookie_chain(&bytes[j..])
                            } else {
                                let mut end = j;
                                while end < bytes.len() && !is_kv_stop_byte(bytes[end]) {
                                    end += 1;
                                }
                                end - j
                            };
                            if consumed > 0 {
                                out.push_str(&input[i..val_start]);
                                out.push_str("[REDACTED]");
                                i = val_start + consumed;
                                matched = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if matched {
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_discord_webhook(tail: &[u8]) -> Option<usize> {
    for prefix in [
        b"https://discord.com/api/webhooks/".as_slice(),
        b"https://discordapp.com/api/webhooks/".as_slice(),
    ] {
        if tail.starts_with(prefix) {
            let mut j = prefix.len();
            let id_start = j;
            while j < tail.len() && tail[j].is_ascii_digit() {
                j += 1;
            }
            if j > id_start && j < tail.len() && tail[j] == b'/' {
                j += 1;
                let tok_start = j;
                while j < tail.len() && is_webhook_char(tail[j]) {
                    j += 1;
                }
                if j > tok_start {
                    return Some(j);
                }
            }
        }
    }
    None
}

fn match_prefixed_token(tail: &[u8]) -> Option<usize> {
    type PrefixRule = (&'static [u8], usize, fn(u8) -> bool);
    let rules: &[PrefixRule] = &[
        (b"github_pat_", 20, |b| b.is_ascii_alphanumeric() || b == b'_'),
        (b"ghp_", 20, |b| b.is_ascii_alphanumeric()),
        (b"gho_", 20, |b| b.is_ascii_alphanumeric()),
        (b"ghu_", 20, |b| b.is_ascii_alphanumeric()),
        (b"ghs_", 20, |b| b.is_ascii_alphanumeric()),
        (b"ghr_", 20, |b| b.is_ascii_alphanumeric()),
        (b"sk-", 16, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        (b"xoxb-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        (b"xoxa-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        (b"xoxp-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        (b"xoxr-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        (b"xoxs-", 16, |b| b.is_ascii_alphanumeric() || b == b'-'),
        (b"AIza", 35, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        (b"AQ.", 20, |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
    ];
    for (prefix, min_body, valid) in rules {
        if tail.starts_with(prefix) {
            let mut j = prefix.len();
            while j < tail.len() && valid(tail[j]) {
                j += 1;
            }
            if j - prefix.len() >= *min_body {
                return Some(j);
            }
        }
    }
    None
}

fn redact_prefixed_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = match_discord_webhook(&bytes[i..]) {
            out.push_str("[REDACTED]");
            i += len;
            continue;
        }
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok && let Some(len) = match_prefixed_token(&bytes[i..]) {
            out.push_str("[REDACTED]");
            i += len;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_ipv4_octet(bytes: &[u8]) -> Option<(u8, usize)> {
    let mut j = 0;
    while j < bytes.len() && j < 3 && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == 0 || (j > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[..j] {
        val = val * 10 + (b - b'0') as u16;
    }
    if val <= 255 { Some((val as u8, j)) } else { None }
}

fn match_private_ipv4(tail: &[u8]) -> Option<usize> {
    let mut pos = 0;
    let mut octets = [0u8; 4];
    for (idx, slot) in octets.iter_mut().enumerate() {
        let (oct, used) = parse_ipv4_octet(&tail[pos..])?;
        *slot = oct;
        pos += used;
        if idx < 3 {
            if pos >= tail.len() || tail[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    let next_bad = tail.get(pos).is_some_and(|&b| {
        b.is_ascii_digit() || (b == b'.' && tail.get(pos + 1).is_some_and(u8::is_ascii_digit))
    });
    if next_bad {
        return None;
    }
    let [a, b, _, _] = octets;
    let is_priv = a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b));
    if is_priv { Some(pos) } else { None }
}

fn redact_private_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.');
        if prev_ok && bytes[i].is_ascii_digit() && let Some(len) = match_private_ipv4(&bytes[i..]) {
            out.push_str("[REDACTED]");
            i += len;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn summarize_rsync_stderr(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return String::new();
    }
    let step1 = redact_bearer_tokens(&collapsed);
    let step2 = redact_kv_secrets(&step1);
    let step3 = redact_prefixed_secrets(&step2);
    let redacted = redact_private_ipv4(&step3);
    if redacted.chars().count() > RSYNC_STDERR_MAX_CHARS {
        let mut s: String = redacted.chars().take(RSYNC_STDERR_MAX_CHARS - 3).collect();
        s.push_str("...");
        s
    } else {
        redacted
    }
}

fn rsync_tree(
    src_dir: &Path,
    dst_dir: &Path,
    link_dest: Option<&Path>,
    excludes: &[&str],
    allow_vanished: bool,
) -> Result<Option<String>, String> {
    ensure_private_dir(dst_dir)?;
    if !src_dir.is_dir() {
        return Ok(None);
    }
    let mut args = vec!["-a".to_string(), "--delete".to_string()];
    for pat in excludes {
        args.push("--exclude".to_string());
        args.push((*pat).to_string());
    }
    if let Some(ld) = link_dest
        && ld.is_dir()
        && let Ok(canon) = fs::canonicalize(ld)
    {
        args.push("--link-dest".to_string());
        args.push(canon.to_string_lossy().into_owned());
    }
    args.push(format!("{}/", src_dir.display()));
    args.push(format!("{}/", dst_dir.display()));
    let (rc, _, err) = run_cmd_timeout("rsync", &args, 120.0);
    let summary = summarize_rsync_stderr(&err);
    if rc == 0 {
        return Ok(None);
    }
    if allow_vanished && rc == RSYNC_RC_VANISHED {
        let warning = if summary.is_empty() {
            format!("rsync rc=24 (vanished source files) for {}", src_dir.display())
        } else {
            format!(
                "rsync rc=24 (vanished source files) for {}: {summary}",
                src_dir.display()
            )
        };
        log(&format!("WARN: {warning}"));
        return Ok(Some(warning));
    }
    Err(format!("rsync failed ({rc}) for {}: {summary}", src_dir.display()))
}

fn days_in_month(y: i64, m: i64) -> i64 {
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if leap { 29 } else { 28 },
        _ => 0,
    }
}

pub fn parse_snapshot_days_secs(name: &str) -> Option<(i64, i64)> {
    let b = name.as_bytes();
    if b.len() < 15 || !b[..15].is_ascii() || b[8] != b'-' {
        return None;
    }
    let digits = |slice: &[u8]| -> Option<i64> {
        if slice.is_empty() || !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut acc = 0i64;
        for &c in slice {
            acc = acc.checked_mul(10)?.checked_add((c - b'0') as i64)?;
        }
        Some(acc)
    };
    let y = digits(&b[0..4])?;
    let m = digits(&b[4..6])?;
    let d = digits(&b[6..8])?;
    let hh = digits(&b[9..11])?;
    let mm = digits(&b[11..13])?;
    let ss = digits(&b[13..15])?;
    if !(1..=12).contains(&m)
        || !(1..=days_in_month(y, m)).contains(&d)
        || !(0..=23).contains(&hh)
        || !(0..=59).contains(&mm)
        || !(0..=59).contains(&ss)
    {
        return None;
    }
    if b.len() > 15 {
        let tail = &b[15..];
        if tail[0] != b'-' || tail.len() < 2 || !tail[1..].iter().all(u8::is_ascii_digit) {
            return None;
        }
    }
    let days = days_from_civil(y, m, d);
    Some((days, days * 86_400 + hh * 3600 + mm * 60 + ss))
}

fn next_snapshot_name(snapshots_dir: &Path) -> String {
    let base = utc_stamp(now_epoch_secs());
    if !snapshots_dir.join(&base).exists() {
        return base;
    }
    let mut seq = 1u64;
    loop {
        let cand = format!("{base}-{seq}");
        if !snapshots_dir.join(&cand).exists() {
            return cand;
        }
        seq += 1;
    }
}

fn parse_retain_value<T>(raw: &str, source: &str, min_value: u64) -> Result<T, String>
where
    T: std::str::FromStr,
{
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid {source} value '{raw}': expected integer >= {min_value}"));
    }
    let as_u64 = s
        .parse::<u64>()
        .map_err(|_| format!("Invalid {source} value '{raw}': out of range"))?;
    if as_u64 < min_value {
        return Err(format!("Invalid {source} value '{raw}': expected integer >= {min_value}"));
    }
    s.parse::<T>()
        .map_err(|_| format!("Invalid {source} value '{raw}': out of range"))
}

pub fn resolve_retention(
    cli_recent: Option<&str>,
    cli_days: Option<&str>,
) -> Result<(usize, i64), String> {
    let recent = if let Some(v) = cli_recent {
        parse_retain_value::<usize>(v, "--retain-recent", 1)?
    } else if let Ok(v) = env::var("CHIEF_BACKUP_RETAIN_RECENT")
        && !v.trim().is_empty()
    {
        parse_retain_value::<usize>(&v, "CHIEF_BACKUP_RETAIN_RECENT", 1)?
    } else {
        RETAIN_RECENT_COUNT
    };
    let days = if let Some(v) = cli_days {
        parse_retain_value::<i64>(v, "--retain-days", 0)?
    } else if let Ok(v) = env::var("CHIEF_BACKUP_RETAIN_DAYS")
        && !v.trim().is_empty()
    {
        parse_retain_value::<i64>(&v, "CHIEF_BACKUP_RETAIN_DAYS", 0)?
    } else {
        RETAIN_DAILY_DAYS
    };
    Ok((recent, days))
}

pub fn apply_retention(
    snapshots_dir: &Path,
    protected: Option<&str>,
    retain_recent: usize,
    retain_days: i64,
) -> Vec<String> {
    let Ok(rd) = fs::read_dir(snapshots_dir) else {
        return Vec::new();
    };
    let mut entries: Vec<(i64, i64, String)> = Vec::new();
    for entry in rd.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !entry.path().is_dir() {
            continue;
        }
        if let Some((day, ts)) = parse_snapshot_days_secs(&name) {
            entries.push((ts, day, name));
        }
    }
    entries.sort_by(|a, b| (b.0, &b.2).cmp(&(a.0, &a.2)));
    let Some((_, newest_day, _)) = entries.first().cloned() else {
        return Vec::new();
    };

    let mut keep = BTreeSet::new();
    if let Some(p) = protected {
        keep.insert(p.to_string());
    }
    for (_, _, name) in entries.iter().take(retain_recent) {
        keep.insert(name.clone());
    }
    if retain_days > 0 {
        let cutoff_day = newest_day.saturating_sub(retain_days - 1);
        let mut seen_days = BTreeSet::new();
        for (_, day, name) in &entries {
            if *day >= cutoff_day && seen_days.insert(*day) {
                keep.insert(name.clone());
            }
        }
    }

    let mut removed = Vec::new();
    for (_, _, name) in entries {
        if !keep.contains(&name) {
            let _ = fs::remove_dir_all(snapshots_dir.join(&name));
            removed.push(name);
        }
    }
    removed
}

fn update_latest_symlink(dest_dir: &Path, snap_name: &str) -> Result<(), String> {
    let tmp = dest_dir.join(format!(".latest.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    std::os::unix::fs::symlink(format!("snapshots/{snap_name}"), &tmp)
        .map_err(|e| format!("failed creating latest symlink: {e}"))?;
    fs::rename(&tmp, dest_dir.join("latest"))
        .map_err(|e| format!("failed updating latest symlink: {e}"))?;
    Ok(())
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn sync_to_remote(latest_dir: &Path, remote_target: &str, remote_dir: &str) -> String {
    let started = Instant::now();
    let parts: Vec<&str> = remote_dir.split('/').collect();
    let mut parent_chmod = Vec::new();
    for i in 1..=parts.len() {
        parent_chmod.push(format!("~/{}", shell_quote(&parts[..i].join("/"))));
    }
    let mk_cmd = format!(
        "mkdir -p ~/{} && chmod 0700 {}",
        shell_quote(remote_dir),
        parent_chmod.join(" ")
    );
    let (mk_rc, _, mk_err) = run_cmd_timeout(
        "ssh",
        &[
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "ConnectTimeout=10".into(),
            remote_target.into(),
            mk_cmd,
        ],
        REMOTE_TIMEOUT_S,
    );
    let dur = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    if mk_rc != 0 {
        let mut out = String::from("{\"ok\":false,\"status\":\"ssh_mkdir_failed\",\"error\":");
        push_json_str(&mut out, mk_err.trim());
        out.push_str(",\"duration_sec\":");
        push_json_f64(&mut out, dur);
        out.push('}');
        return out;
    }

    let (rs_rc, _, rs_err) = run_cmd_timeout(
        "rsync",
        &[
            "-az".into(),
            "--delete".into(),
            "-e".into(),
            "ssh -o BatchMode=yes -o ConnectTimeout=10".into(),
            format!("{}/", latest_dir.display()),
            format!("{remote_target}:{remote_dir}/"),
        ],
        REMOTE_TIMEOUT_S,
    );
    let dur2 = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    if rs_rc != 0 {
        let mut out = String::from("{\"ok\":false,\"status\":\"rsync_failed\",\"error\":");
        push_json_str(&mut out, rs_err.trim());
        out.push_str(",\"duration_sec\":");
        push_json_f64(&mut out, dur2);
        out.push('}');
        return out;
    }
    let mut out = String::from("{\"ok\":true,\"status\":\"synced\",\"target\":");
    push_json_str(&mut out, &format!("{remote_target}:~/{remote_dir}/"));
    out.push_str(",\"duration_sec\":");
    push_json_f64(&mut out, dur2);
    out.push('}');
    out
}

struct LockGuard {
    file: File,
}

impl LockGuard {
    fn try_acquire(lock_path: &Path) -> Result<Self, String> {
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600)
            .custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
        let file = opts
            .open(lock_path)
            .map_err(|e| format!("failed opening lock {}: {e}", lock_path.display()))?;
        #[cfg(unix)]
        {
            let meta = file
                .metadata()
                .map_err(|e| format!("failed stating lock {}: {e}", lock_path.display()))?;
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular lockfile ({})",
                    lock_path.display()
                ));
            }
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                return Err(format!(
                    "Another backup is already running ({})",
                    lock_path.display()
                ));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

pub struct BackupSummary {
    pub snapshot_id: String,
    pub conv_id: String,
    pub conv_db_bytes: u64,
    pub sum_db_bytes: u64,
    pub brain_files: u64,
    pub brain_bytes: u64,
    pub transcript_lines: u64,
    pub pruned_count: usize,
    pub vanished_files: bool,
    pub warnings: Vec<String>,
    pub duration_sec: f64,
    pub remote_status: String,
    pub remote_ok: bool,
}

pub fn run_backup(
    conv_id: &str,
    dest_dir: &Path,
    antigravity_dir: &Path,
    assistant_dir: &Path,
    enable_remote: bool,
    cli_remote: Option<&str>,
    remote_config_path: &Path,
) -> Result<BackupSummary, String> {
    run_backup_with_retention(
        conv_id,
        dest_dir,
        antigravity_dir,
        assistant_dir,
        enable_remote,
        cli_remote,
        remote_config_path,
        RETAIN_RECENT_COUNT,
        RETAIN_DAILY_DAYS,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_backup_with_retention(
    conv_id: &str,
    dest_dir: &Path,
    antigravity_dir: &Path,
    assistant_dir: &Path,
    enable_remote: bool,
    cli_remote: Option<&str>,
    remote_config_path: &Path,
    retain_recent: usize,
    retain_days: i64,
) -> Result<BackupSummary, String> {
    let conv_id = validate_conv_id(conv_id)?;
    let remote_spec = resolve_remote_target(cli_remote, remote_config_path, enable_remote)?;
    let sq = SqliteApi::load()?;

    if let Some(parent) = dest_dir.parent() {
        ensure_private_dir(parent)?;
    }
    ensure_private_dir(dest_dir)?;
    let snapshots_dir = dest_dir.join("snapshots");
    ensure_private_dir(&snapshots_dir)?;

    let _lock = LockGuard::try_acquire(&dest_dir.join(".backup.lock"))?;
    let started = Instant::now();
    let snap_name = next_snapshot_name(&snapshots_dir);
    let staging = snapshots_dir.join(format!(".staging-{snap_name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    ensure_private_dir(&staging)?;

    let prev_snap = {
        let latest = dest_dir.join("latest");
        fs::canonicalize(&latest).ok().filter(|p| p.is_dir())
    };

    struct SnapshotBuildStats {
        conv_sz: u64,
        sum_sz: u64,
        brain_files: u64,
        brain_bytes: u64,
        tr_lines: u64,
        warnings: Vec<String>,
        dur: f64,
    }

    let build_res = (|| -> Result<SnapshotBuildStats, String> {
        let db_dst = staging.join("db");
        ensure_private_dir(&db_dst)?;
        let src_conv = antigravity_dir.join("conversations").join(format!("{conv_id}.db"));
        let dst_conv = db_dst.join(format!("{conv_id}.db"));
        sq.backup_online(&src_conv, &dst_conv)?;
        chmod_0600(&dst_conv)?;
        let conv_int = sq.integrity_check(&dst_conv)?;
        let conv_sz = fs::metadata(&dst_conv).map(|m| m.len()).unwrap_or(0);
        let conv_sha = sha256_file(&dst_conv)?;

        let src_sum = antigravity_dir.join("conversation_summaries.db");
        let dst_sum = db_dst.join("conversation_summaries.db");
        sq.backup_online(&src_sum, &dst_sum)?;
        chmod_0600(&dst_sum)?;
        let sum_int = sq.integrity_check(&dst_sum)?;
        let sum_sz = fs::metadata(&dst_sum).map(|m| m.len()).unwrap_or(0);
        let sum_sha = sha256_file(&dst_sum)?;

        let mut warnings = Vec::new();
        let prev_brain = prev_snap.as_ref().map(|p| p.join("brain").join(&conv_id));
        let dst_brain = staging.join("brain").join(&conv_id);
        if let Some(w) = rsync_tree(
            &antigravity_dir.join("brain").join(&conv_id),
            &dst_brain,
            prev_brain.as_deref(),
            BRAIN_RSYNC_EXCLUDES,
            true,
        )? {
            warnings.push(w);
        }

        let prev_asst = prev_snap.as_ref().map(|p| p.join("assistant"));
        let dst_asst = staging.join("assistant");
        if let Some(w) = rsync_tree(assistant_dir, &dst_asst, prev_asst.as_deref(), &[], true)? {
            warnings.push(w);
        }
        let vanished_files = !warnings.is_empty();

        let tr_lines = count_lines(&dst_brain.join(".system_generated/logs/transcript.jsonl"));
        let tr_full = count_lines(&dst_brain.join(".system_generated/logs/transcript_full.jsonl"));
        let (brain_files, brain_bytes) = dir_stats(&dst_brain);
        let (asst_files, asst_bytes) = dir_stats(&dst_asst);
        let dur = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        let now_s = now_epoch_secs();

        let mut manifest = String::from("{\n  \"snapshot_id\": ");
        push_json_str(&mut manifest, &snap_name);
        manifest.push_str(",\n  \"timestamp_utc\": ");
        push_json_str(&mut manifest, &utc_iso(now_s));
        manifest.push_str(",\n  \"conv_id\": ");
        push_json_str(&mut manifest, &conv_id);
        manifest.push_str(",\n  \"integrity_check\": \"ok\",\n  \"databases\": {\n    \"conversation\": {\"file\": ");
        push_json_str(&mut manifest, &format!("{conv_id}.db"));
        manifest.push_str(&format!(", \"size_bytes\": {conv_sz}, \"sha256\": "));
        push_json_str(&mut manifest, &conv_sha);
        manifest.push_str(", \"integrity_check\": ");
        push_json_str(&mut manifest, &conv_int);
        manifest.push_str("},\n    \"conversation_summaries\": {\"file\": \"conversation_summaries.db\", \"size_bytes\": ");
        manifest.push_str(&sum_sz.to_string());
        manifest.push_str(", \"sha256\": ");
        push_json_str(&mut manifest, &sum_sha);
        manifest.push_str(", \"integrity_check\": ");
        push_json_str(&mut manifest, &sum_int);
        manifest.push_str(&format!(
            "}}\n  }},\n  \"transcript_lines\": {tr_lines},\n  \"transcript_full_lines\": {tr_full},\n  \"brain\": {{\"files\": {brain_files}, \"bytes\": {brain_bytes}}},\n  \"assistant\": {{\"files\": {asst_files}, \"bytes\": {asst_bytes}}},\n  \"vanished_files\": {vanished_files},\n  \"warnings\": "
        ));
        push_json_str_array(&mut manifest, &warnings);
        manifest.push_str(",\n  \"duration_sec\": ");
        push_json_f64(&mut manifest, dur);
        manifest.push_str("\n}\n");

        let man_p = staging.join("manifest.json");
        fs::write(&man_p, manifest).map_err(|e| format!("failed writing manifest: {e}"))?;
        chmod_0600(&man_p)?;

        let final_dir = snapshots_dir.join(&snap_name);
        fs::rename(&staging, &final_dir)
            .map_err(|e| format!("failed finalizing snapshot: {e}"))?;
        ensure_private_dir(&final_dir)?;
        update_latest_symlink(dest_dir, &snap_name)?;
        Ok(SnapshotBuildStats {
            conv_sz,
            sum_sz,
            brain_files,
            brain_bytes,
            tr_lines,
            warnings,
            dur,
        })
    })();

    let SnapshotBuildStats {
        conv_sz,
        sum_sz,
        brain_files,
        brain_bytes,
        tr_lines,
        warnings,
        dur,
    } = match build_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    let vanished_files = !warnings.is_empty();

    let pruned = apply_retention(&snapshots_dir, Some(&snap_name), retain_recent, retain_days);

    let (remote_json, remote_status, remote_ok) = if !enable_remote {
        ("{\"ok\":true,\"status\":\"skipped_no_remote\"}".to_string(), "skipped_no_remote".to_string(), true)
    } else if let Some((rt, rd)) = remote_spec {
        let rj = sync_to_remote(&dest_dir.join("latest"), &rt, &rd);
        let ok = rj.contains("\"ok\":true");
        let st = json::parse(&rj)
            .ok()
            .and_then(|v| v.as_object()?.get("status")?.as_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".to_string());
        (rj, st, ok)
    } else {
        ("{\"ok\":true,\"status\":\"unconfigured\"}".to_string(), "unconfigured".to_string(), true)
    };

    let mut status_j = String::from("{\n  \"snapshot_id\": ");
    push_json_str(&mut status_j, &snap_name);
    status_j.push_str(",\n  \"conv_id\": ");
    push_json_str(&mut status_j, &conv_id);
    status_j.push_str(&format!(
        ",\n  \"local_ok\": true,\n  \"integrity_check\": \"ok\",\n  \"pruned_count\": {},\n  \"vanished_files\": {vanished_files},\n  \"warnings\": ",
        pruned.len()
    ));
    push_json_str_array(&mut status_j, &warnings);
    status_j.push_str(&format!(",\n  \"remote\": {remote_json},\n  \"updated_at\": "));
    push_json_str(&mut status_j, &utc_iso(now_epoch_secs()));
    status_j.push_str("\n}\n");
    let status_p = dest_dir.join("last_status.json");
    pure_common::fs::write_atomic_0600(&status_p, status_j.as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", status_p.display()))?;

    Ok(BackupSummary {
        snapshot_id: snap_name,
        conv_id,
        conv_db_bytes: conv_sz,
        sum_db_bytes: sum_sz,
        brain_files,
        brain_bytes,
        transcript_lines: tr_lines,
        pruned_count: pruned.len(),
        vanished_files,
        warnings,
        duration_sec: dur,
        remote_status,
        remote_ok,
    })
}

fn check_live_restore_blockers(conv_id: &str) -> Vec<String> {
    let mut reasons = Vec::new();
    let (rc, _, _) = run_cmd_timeout(
        "systemctl",
        &["is-active".into(), "--quiet".into(), "chief-core.service".into()],
        5.0,
    );
    if rc == 0 {
        reasons.push("chief-core.service is active".to_string());
    }
    let db_name = format!("{conv_id}.db");
    if let Ok(rd) = fs::read_dir("/proc") {
        for entry in rd.filter_map(Result::ok) {
            let pid = entry.file_name().to_string_lossy().into_owned();
            if !pid.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let pdir = entry.path();
            let Ok(raw_cmd) = fs::read(pdir.join("cmdline")) else {
                continue;
            };
            let cmd = String::from_utf8_lossy(&raw_cmd);
            if !cmd.contains("agy") && !cmd.contains("antigravity") {
                continue;
            }
            if cmd.contains(conv_id) {
                reasons.push(format!("active agy PID {pid} references {}", &conv_id[..conv_id.len().min(8)]));
                continue;
            }
            if let Ok(fds) = fs::read_dir(pdir.join("fd")) {
                for fd in fds.filter_map(Result::ok) {
                    if let Ok(link) = fs::read_link(fd.path()) {
                        let ls = link.to_string_lossy();
                        if ls.ends_with(&format!("/{db_name}")) || ls.ends_with(&format!("/{db_name}-wal")) {
                            reasons.push(format!("active PID {pid} holds open {db_name}"));
                            break;
                        }
                    }
                }
            }
        }
    }
    reasons
}

fn resolve_snapshot_dir(dest_dir: &Path, snap_ref: &str) -> Result<(String, PathBuf), String> {
    let r = snap_ref.trim();
    if r == "latest" {
        let latest = dest_dir.join("latest");
        let resolved = fs::canonicalize(&latest)
            .map_err(|_| format!("Latest snapshot symlink missing: {}", latest.display()))?;
        if !resolved.is_dir() {
            return Err(format!("Latest snapshot target is not a directory: {}", resolved.display()));
        }
        let name = resolved.file_name().and_then(|n| n.to_str()).unwrap_or("latest").to_string();
        return Ok((name, resolved));
    }
    if r.contains("..") || r.contains('/') || r.contains('\\') || parse_snapshot_days_secs(r).is_none() {
        return Err(format!("Invalid snapshot ID: '{snap_ref}'"));
    }
    let sd = dest_dir.join("snapshots").join(r);
    if !sd.is_dir() {
        return Err(format!("Snapshot not found: {}", sd.display()));
    }
    Ok((r.to_string(), sd))
}

fn pre_restore_backup_path(target: &Path, stamp: &str) -> PathBuf {
    let fname = target.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let cand = target.with_file_name(format!("{fname}.pre-restore"));
    if fs::symlink_metadata(&cand).is_err() {
        return cand;
    }
    let mut seq = 1u64;
    loop {
        let alt = target.with_file_name(format!("{fname}.pre-restore.{stamp}-{seq}"));
        if fs::symlink_metadata(&alt).is_err() {
            return alt;
        }
        seq += 1;
    }
}

pub fn run_restore(
    snapshot_ref: &str,
    dest_dir: &Path,
    target_root: Option<&Path>,
    dry_run: bool,
) -> Result<String, String> {
    let sq = SqliteApi::load()?;
    let (snap_id, snap_dir) = resolve_snapshot_dir(dest_dir, snapshot_ref)?;
    let db_dir = snap_dir.join("db");
    if !db_dir.is_dir() {
        return Err(format!("Snapshot db directory missing: {}", db_dir.display()));
    }
    let mut db_files: Vec<PathBuf> = fs::read_dir(&db_dir)
        .map_err(|e| format!("cannot read {}: {e}", db_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("db"))
        .collect();
    db_files.sort();
    if db_files.is_empty() {
        return Err(format!("Snapshot contains no .db files: {}", db_dir.display()));
    }

    let mut conv_id = String::new();
    let man_p = snap_dir.join("manifest.json");
    if man_p.is_file() {
        let raw = fs::read_to_string(&man_p).map_err(|e| format!("manifest read error: {e}"))?;
        let val = json::parse(&raw).map_err(|e| format!("Corrupt manifest.json: {}", e.message))?;
        if let Some(cid) = val.as_object().and_then(|o| o.get("conv_id")).and_then(JsonValue::as_str) {
            conv_id = validate_conv_id(cid)?;
        }
    }
    for db_f in &db_files {
        sq.integrity_check(db_f)?;
        if conv_id.is_empty()
            && db_f.file_name().and_then(|n| n.to_str()) != Some("conversation_summaries.db")
            && let Some(stem) = db_f.file_stem().and_then(|n| n.to_str())
        {
            conv_id = validate_conv_id(stem)?;
        }
    }
    if conv_id.is_empty() {
        return Err(format!("Cannot determine conversation ID for snapshot {snap_id}"));
    }

    let is_live = target_root.is_none();
    let root = target_root.map(PathBuf::from).unwrap_or_else(home_dir);
    let target_ag = root.join(".gemini/antigravity-cli");
    let target_asst = root.join(".local/state/assistant");
    let blockers = if is_live {
        check_live_restore_blockers(&conv_id)
    } else {
        Vec::new()
    };
    if is_live && !blockers.is_empty() && !dry_run {
        return Err(format!("Refusing live restore while active: {}", blockers.join("; ")));
    }

    if dry_run {
        let mut out = String::from("{\"ok\":true,\"dry_run\":true,\"snapshot_id\":");
        push_json_str(&mut out, &snap_id);
        out.push_str(",\"conv_id\":");
        push_json_str(&mut out, &conv_id);
        out.push_str(",\"live_blocked\":");
        out.push_str(if blockers.is_empty() { "false" } else { "true" });
        out.push('}');
        return Ok(out);
    }

    let stamp = utc_stamp(now_epoch_secs());
    for src_db in &db_files {
        let fname = src_db
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid database filename: {}", src_db.display()))?;
        let dst_db = if fname == "conversation_summaries.db" {
            target_ag.join(fname)
        } else {
            target_ag.join("conversations").join(fname)
        };
        if let Some(parent) = dst_db.parent() {
            ensure_private_dir(parent)?;
        }
        if fs::symlink_metadata(&dst_db).is_ok() {
            let bak = pre_restore_backup_path(&dst_db, &stamp);
            fs::rename(&dst_db, &bak).map_err(|e| format!("failed backing up {}: {e}", dst_db.display()))?;
        }
        let tmp = dst_db.with_file_name(format!(".{fname}.restore.{}", std::process::id()));
        fs::copy(src_db, &tmp).map_err(|e| format!("failed copying {}: {e}", src_db.display()))?;
        chmod_0600(&tmp)?;
        if let Ok(f) = File::open(&tmp) {
            let _ = f.sync_all();
        }
        fs::rename(&tmp, &dst_db).map_err(|e| format!("failed placing {}: {e}", dst_db.display()))?;
        for suf in ["-wal", "-shm"] {
            let sc = PathBuf::from(format!("{}{suf}", dst_db.display()));
            if fs::symlink_metadata(&sc).is_ok() {
                let bak = pre_restore_backup_path(&sc, &stamp);
                fs::rename(&sc, &bak)
                    .map_err(|e| format!("failed backing up {}: {e}", sc.display()))?;
            }
        }
        sq.integrity_check(&dst_db)?;
    }
    let src_brain = snap_dir.join("brain").join(&conv_id);
    if src_brain.is_dir() {
        let dst_brain = target_ag.join("brain").join(&conv_id);
        if let Some(parent) = dst_brain.parent() {
            ensure_private_dir(parent)?;
        }
        if fs::symlink_metadata(&dst_brain).is_ok() {
            let bak = pre_restore_backup_path(&dst_brain, &stamp);
            fs::rename(&dst_brain, &bak)
                .map_err(|e| format!("failed backing up {}: {e}", dst_brain.display()))?;
        }
        rsync_tree(&src_brain, &dst_brain, None, &[], false)?;
    }
    let src_asst = snap_dir.join("assistant");
    if src_asst.is_dir() {
        if let Some(parent) = target_asst.parent() {
            ensure_private_dir(parent)?;
        }
        if fs::symlink_metadata(&target_asst).is_ok() {
            let bak = pre_restore_backup_path(&target_asst, &stamp);
            fs::rename(&target_asst, &bak)
                .map_err(|e| format!("failed backing up {}: {e}", target_asst.display()))?;
        }
        rsync_tree(&src_asst, &target_asst, None, &[], false)?;
    }

    let mut out = String::from("{\"ok\":true,\"dry_run\":false,\"snapshot_id\":");
    push_json_str(&mut out, &snap_id);
    out.push_str(",\"conv_id\":");
    push_json_str(&mut out, &conv_id);
    out.push('}');
    Ok(out)
}

pub fn show_status_json(dest_dir: &Path) -> String {
    let snaps = fs::read_dir(dest_dir.join("snapshots"))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.path().is_dir() && parse_snapshot_days_secs(&e.file_name().to_string_lossy()).is_some())
                .count()
        })
        .unwrap_or(0);
    let last_status = fs::read_to_string(dest_dir.join("last_status.json"))
        .ok()
        .filter(|s| json::parse(s).is_ok())
        .unwrap_or_else(|| "null".to_string());
    let latest_manifest = fs::read_to_string(dest_dir.join("latest/manifest.json"))
        .ok()
        .filter(|s| json::parse(s).is_ok())
        .unwrap_or_else(|| "null".to_string());
    let lm = latest_manifest.trim();
    format!(
        "{{\"dest\":{},\"snapshot_count\":{snaps},\"last_status\":{},\"manifest\":{lm},\"latest_manifest\":{lm}}}",
        {
            let mut s = String::new();
            push_json_str(&mut s, &dest_dir.to_string_lossy());
            s
        },
        last_status.trim(),
    )
}

pub fn run_selftest() -> i32 {
    let dir = env::temp_dir().join(format!("pure-backup-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&dir);
        1
    };

    let sq = match SqliteApi::load() {
        Ok(s) => s,
        Err(e) => return fail(&format!("libsqlite3 load failed: {e}")),
    };

    let ag = dir.join("ag");
    let asst = dir.join("assistant");
    let dest = dir.join("backups");
    let conv_id = "test-conv-1234";
    fs::create_dir_all(ag.join("conversations")).unwrap();
    fs::create_dir_all(ag.join("brain").join(conv_id).join(".system_generated/logs")).unwrap();
    fs::create_dir_all(&asst).unwrap();
    fs::write(ag.join("brain").join(conv_id).join(".system_generated/logs/transcript.jsonl"), "{}\n{}\n").unwrap();
    fs::write(asst.join("MEMORY.md"), "memory").unwrap();

    if let Err(e) = sq.exec_sql(
        &ag.join("conversations").join(format!("{conv_id}.db")),
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t(v) VALUES('hello');",
    ) {
        return fail(&e);
    }
    if let Err(e) = sq.exec_sql(
        &ag.join("conversation_summaries.db"),
        "PRAGMA journal_mode=WAL; CREATE TABLE s(k TEXT, v TEXT); INSERT INTO s VALUES('a','b');",
    ) {
        return fail(&e);
    }

    // 1. Positive backup
    let no_cfg = dir.join("no-remote-cfg");
    let sum = match run_backup(conv_id, &dest, &ag, &asst, true, None, &no_cfg) {
        Ok(s) => s,
        Err(e) => return fail(&format!("backup failed: {e}")),
    };
    if sum.transcript_lines != 2 || sum.remote_status != "unconfigured" {
        return fail("backup summary mismatch");
    }

    // 2. Positive restore dry-run & offline restore w/ .pre-restore
    let alt_root = dir.join("restore-root");
    let old_db = alt_root.join(".gemini/antigravity-cli/conversations").join(format!("{conv_id}.db"));
    fs::create_dir_all(old_db.parent().unwrap()).unwrap();
    fs::write(&old_db, b"old-content").unwrap();
    if run_restore("latest", &dest, Some(&alt_root), true).is_err() {
        return fail("restore dry-run failed");
    }
    if let Err(e) = run_restore("latest", &dest, Some(&alt_root), false) {
        return fail(&format!("offline restore failed: {e}"));
    }
    if !old_db.with_file_name(format!("{conv_id}.db.pre-restore")).exists() {
        return fail("missing .pre-restore backup");
    }

    // 3. Negative: 0640 & symlink remote cfg rejected
    let bad_cfg = dir.join("bad-remote");
    fs::write(&bad_cfg, "user@host:~/bak\n").unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&bad_cfg, fs::Permissions::from_mode(0o640)).unwrap();
        if load_remote_config_file(&bad_cfg).is_ok() {
            return fail("0640 remote config accepted");
        }
        fs::set_permissions(&bad_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        if load_remote_config_file(&bad_cfg).is_err() {
            return fail("0600 remote config rejected");
        }
        let sym_cfg = dir.join("sym-remote");
        let _ = std::os::unix::fs::symlink(&bad_cfg, &sym_cfg);
        if load_remote_config_file(&sym_cfg).is_ok() {
            return fail("symlink remote config accepted");
        }
    }

    // 4. Negative: invalid conv_id / path traversal / remote spec
    if validate_conv_id("../evil").is_ok()
        || parse_remote_spec("user@host:/abs/path").is_ok()
        || parse_remote_spec("user@host:../escape").is_ok()
        || resolve_snapshot_dir(&dest, "../escape").is_ok()
    {
        return fail("validation failed to reject unsafe input");
    }

    // 5. Negative: corrupt snapshot DB rejected on restore
    let snap_db = dest.join("latest/db").join(format!("{conv_id}.db"));
    fs::write(&snap_db, b"corrupt-bytes-not-sqlite").unwrap();
    if run_restore("latest", &dest, Some(&dir.join("never")), false).is_ok() {
        return fail("corrupt snapshot restore was allowed");
    }

    // 6. Negative: lock contention
    let _held = LockGuard::try_acquire(&dest.join(".backup.lock")).unwrap();
    if LockGuard::try_acquire(&dest.join(".backup.lock")).is_ok() {
        return fail("lock contention was not blocked");
    }

    let _ = fs::remove_dir_all(&dir);
    println!("SELFTEST PASS: positive (WAL online backup, integrity_check, unconfigured remote skip, 0600 cfg, restore dry-run & offline restore w/ .pre-restore) + negative (0640/symlink cfg, traversal, corrupt restore, lock contention)");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_checks() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn retention_keeps_recent_and_daily_plus_protected() {
        let dir = env::temp_dir().join(format!("pure-bak-ret-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in [
            "20261227-100000",
            "20261227-090000",
            "20261226-100000",
            "20261201-100000",
        ] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let removed = apply_retention(&dir, Some("20261201-100000"), 1, 2);
        // Recent=1 keeps 20261227-100000; daily=2 keeps 20261227-100000 & 20261226-100000; protected keeps 20261201-100000.
        assert_eq!(removed, vec!["20261227-090000"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let args = vec!["-c".to_string(), "cat".to_string()];
            let (_, out, _) = run_cmd_timeout("sh", &args, 1.5);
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
