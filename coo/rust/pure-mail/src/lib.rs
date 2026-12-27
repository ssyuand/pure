//! Minimal cross-project plain-text JSONL mailbox (`project-mail.py` parity).
//! Stores per-project mailboxes under `~/.local/share/chief/mail/<project>/inbox.jsonl`
//! with `0700` dirs, `0600` files, symlink rejection (`O_NOFOLLOW`), blocking `flock(2)`,
//! and atomic temp-file replacement.

pub use pure_common::json;

use json::{JsonValue, push_json_str};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

pub const DEFAULT_SENDER: &str = "unknown";
pub const ENV_BASE_DIR: &str = "PROJECT_MAIL_DIR";

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_UN: c_int = 8;
#[cfg(unix)]
const O_NOFOLLOW: c_int = 0o400000;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

#[derive(Debug, Clone)]
pub struct MailRecord {
    pub id: String,
    pub ts: String,
    pub from: String,
    pub to: String,
    pub body: String,
    pub status: String,
    pub thread_id: Option<String>,
    pub reply_to: Option<String>,
    pub read_at: Option<String>,
    pub extra: BTreeMap<String, JsonValue>,
}

impl MailRecord {
    pub fn effective_thread_id(&self) -> &str {
        self.thread_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.id)
    }

    pub fn to_json_compact(&self) -> String {
        let mut out = String::with_capacity(192);
        out.push('{');
        let mut first = true;
        let mut kv_str = |k: &str, v: &str| {
            if !first {
                out.push(',');
            }
            first = false;
            push_json_str(&mut out, k);
            out.push(':');
            push_json_str(&mut out, v);
        };
        kv_str("id", &self.id);
        kv_str("ts", &self.ts);
        kv_str("from", &self.from);
        kv_str("to", &self.to);
        kv_str("body", &self.body);
        kv_str("status", &self.status);
        if let Some(tid) = &self.thread_id {
            kv_str("thread_id", tid);
        }
        if let Some(rt) = &self.reply_to {
            kv_str("reply_to", rt);
        }
        if let Some(ra) = &self.read_at {
            kv_str("read_at", ra);
        }
        for (k, v) in &self.extra {
            out.push(',');
            push_json_str(&mut out, k);
            out.push(':');
            push_json_value(&mut out, v);
        }
        out.push('}');
        out
    }

    pub fn to_json_pretty(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("  {\n");
        let mut fields: Vec<String> = Vec::with_capacity(9 + self.extra.len());
        let push_s = |k: &str, v: &str| {
            let mut s = String::new();
            s.push_str("    ");
            push_json_str(&mut s, k);
            s.push_str(": ");
            push_json_str(&mut s, v);
            s
        };
        fields.push(push_s("id", &self.id));
        fields.push(push_s("ts", &self.ts));
        fields.push(push_s("from", &self.from));
        fields.push(push_s("to", &self.to));
        fields.push(push_s("body", &self.body));
        fields.push(push_s("status", &self.status));
        if let Some(tid) = &self.thread_id {
            fields.push(push_s("thread_id", tid));
        }
        if let Some(rt) = &self.reply_to {
            fields.push(push_s("reply_to", rt));
        }
        if let Some(ra) = &self.read_at {
            fields.push(push_s("read_at", ra));
        }
        for (k, v) in &self.extra {
            let mut s = String::new();
            s.push_str("    ");
            push_json_str(&mut s, k);
            s.push_str(": ");
            push_json_value(&mut s, v);
            fields.push(s);
        }
        out.push_str(&fields.join(",\n"));
        out.push_str("\n  }");
        out
    }

    pub fn format_plain(&self) -> String {
        let mut extra = String::new();
        if let Some(ra) = &self.read_at
            && !ra.is_empty()
        {
            extra.push_str(" read_at=");
            extra.push_str(ra);
        }
        extra.push_str(" thread=");
        extra.push_str(self.effective_thread_id());
        if let Some(rt) = &self.reply_to
            && !rt.is_empty()
        {
            extra.push_str(" reply_to=");
            extra.push_str(rt);
        }
        let header = format!(
            "[{}] {}  {}  from={}{}",
            self.status, self.id, self.ts, self.from, extra
        );
        let body_lines = self
            .body
            .split('\n')
            .map(|l| format!("  {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        format!("{header}\n{body_lines}")
    }
}

fn push_json_value(out: &mut String, val: &JsonValue) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => json::push_json_f64(out, *n),
        JsonValue::String(s) => push_json_str(out, s),
        JsonValue::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_value(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(out, k);
                out.push(':');
                push_json_value(out, v);
            }
            out.push('}');
        }
    }
}

pub fn default_base_dir() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".local/share/chief/mail")
}

pub fn get_base_dir() -> PathBuf {
    if let Ok(ov) = env::var(ENV_BASE_DIR)
        && !ov.is_empty()
    {
        if let Some(rest) = ov.strip_prefix("~/")
            && let Ok(home) = env::var("HOME")
        {
            return PathBuf::from(home).join(rest);
        }
        return PathBuf::from(ov);
    }
    default_base_dir()
}

pub fn is_valid_slug_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

pub fn validate_slug(value: &str, label: &str) -> Result<String, String> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || !value.bytes().all(is_valid_slug_char)
    {
        return Err(format!(
            "invalid {label} slug '{value}': must match [A-Za-z0-9._-]+ and not be '.' or '..'"
        ));
    }
    Ok(value.to_string())
}

fn sanitize_slug(raw: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii() && is_valid_slug_char(ch as u8) {
            cleaned.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            cleaned.push('-');
            prev_dash = true;
        }
    }
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn detect_sender(cwd: Option<&Path>) -> String {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "--show-toplevel"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        let top = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !top.is_empty()
            && let Some(name) = Path::new(&top).file_name().and_then(|n| n.to_str())
            && let Some(slug) = sanitize_slug(name)
        {
            return slug;
        }
    }
    let cur = match cwd {
        Some(d) => Ok(d.to_path_buf()),
        None => env::current_dir(),
    };
    if let Ok(d) = cur
        && let Some(name) = d.file_name().and_then(|n| n.to_str())
        && let Some(slug) = sanitize_slug(name)
    {
        return slug;
    }
    DEFAULT_SENDER.to_string()
}

pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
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

pub fn format_utc_iso(epoch_s: i64) -> String {
    let days = epoch_s.div_euclid(86_400);
    let sod = epoch_s.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub fn format_utc_stamp(epoch_s: i64) -> String {
    let days = epoch_s.div_euclid(86_400);
    let sod = epoch_s.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Parses ISO-8601 timestamp (subset: `YYYY-MM-DDTHH:MM:SS[...][Z|±HH:MM]`) into UTC epoch secs.
pub fn parse_iso_epoch(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let base = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    let mut rest = &s[19..];
    if rest.starts_with('.') {
        let frac_end = rest[1..]
            .bytes()
            .take_while(|c| c.is_ascii_digit())
            .count();
        rest = &rest[1 + frac_end..];
    }
    if rest.is_empty() || rest == "Z" || rest == "z" {
        return Some(base);
    }
    let sign = match rest.as_bytes()[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let tz = &rest[1..];
    let (oh, om) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
        (tz[0..2].parse::<i64>().ok()?, tz[3..5].parse::<i64>().ok()?)
    } else if tz.len() == 4 {
        (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
    } else {
        return None;
    };
    Some(base - sign * (oh * 3600 + om * 60))
}

fn random_hex_8() -> String {
    let mut buf = [0u8; 4];
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        return format!("{:02x}{:02x}{:02x}{:02x}", buf[0], buf[1], buf[2], buf[3]);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mixed = (nanos as u64) ^ (u64::from(std::process::id()).wrapping_mul(0x9e37_79b9));
    format!("{:08x}", mixed as u32)
}

pub fn make_msg_id() -> String {
    format!("{}-{}", format_utc_stamp(now_epoch_secs()), random_hex_8())
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), String> {
    if is_symlink_path(path) {
        return Err(format!("refusing symlink for {label}: {}", path.display()));
    }
    Ok(())
}

fn ensure_private_dir(path: &Path, chmod_parent_chief: bool) -> Result<(), String> {
    reject_symlink(path, "directory")?;
    if chmod_parent_chief
        && let Some(chief_dir) = path.parent()
    {
        reject_symlink(chief_dir, "chief directory")?;
        #[cfg(unix)]
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(chief_dir)
            .map_err(|e| format!("failed creating {}: {e}", chief_dir.display()))?;
        #[cfg(not(unix))]
        fs::create_dir_all(chief_dir)
            .map_err(|e| format!("failed creating {}: {e}", chief_dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(chief_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod {}: {e}", chief_dir.display()))?;
    }
    #[cfg(unix)]
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("failed creating {}: {e}", path.display()))?;
    #[cfg(not(unix))]
    fs::create_dir_all(path).map_err(|e| format!("failed creating {}: {e}", path.display()))?;
    if !path.is_dir() {
        return Err(format!("not a directory: {}", path.display()));
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed chmod {}: {e}", path.display()))?;
    Ok(())
}

fn project_paths(base_dir: &Path, project: &str) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let slug = validate_slug(project, "project")?;
    reject_symlink(base_dir, "base directory")?;
    let proj_dir = base_dir.join(&slug);
    reject_symlink(&proj_dir, "project directory")?;
    if base_dir.exists() {
        let resolved_base = fs::canonicalize(base_dir)
            .map_err(|e| format!("cannot resolve {}: {e}", base_dir.display()))?;
        if proj_dir.exists() {
            let resolved_proj = fs::canonicalize(&proj_dir)
                .map_err(|e| format!("cannot resolve {}: {e}", proj_dir.display()))?;
            if resolved_proj.parent() != Some(resolved_base.as_path()) {
                return Err(format!("path escapes base directory: '{slug}'"));
            }
        }
    }
    let inbox_path = proj_dir.join("inbox.jsonl");
    let lock_path = proj_dir.join(".lock");
    reject_symlink(&inbox_path, "inbox file")?;
    reject_symlink(&lock_path, "lock file")?;
    Ok((proj_dir, inbox_path, lock_path))
}

struct ProjectLock {
    file: File,
}

impl ProjectLock {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        reject_symlink(lock_path, "lock file")?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(O_NOFOLLOW);
        }
        let file = opts
            .open(lock_path)
            .map_err(|e| format!("cannot open lock {}: {e}", lock_path.display()))?;
        #[cfg(unix)]
        {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            let fd = file.as_raw_fd();
            loop {
                let rc = unsafe { flock(fd, LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("flock failed on {}: {err}", lock_path.display()));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

fn validate_record(val: JsonValue, inbox_path: &Path, line_no: usize) -> Result<MailRecord, String> {
    let JsonValue::Object(mut map) = val else {
        return Err(format!(
            "corrupted mailbox {}:{line_no}: expected JSON object",
            inbox_path.display()
        ));
    };
    let take_str = |m: &mut BTreeMap<String, JsonValue>, key: &str| -> Result<String, String> {
        match m.remove(key) {
            Some(JsonValue::String(s)) => Ok(s),
            Some(_) => Err(format!(
                "corrupted mailbox {}:{line_no}: field '{key}' must be string",
                inbox_path.display()
            )),
            None => Err(format!(
                "corrupted mailbox {}:{line_no}: missing field '{key}'",
                inbox_path.display()
            )),
        }
    };
    let id = take_str(&mut map, "id")?;
    if id.is_empty() {
        return Err(format!(
            "corrupted mailbox {}:{line_no}: empty 'id'",
            inbox_path.display()
        ));
    }
    let ts = take_str(&mut map, "ts")?;
    let from = take_str(&mut map, "from")?;
    let to = take_str(&mut map, "to")?;
    let body = take_str(&mut map, "body")?;
    let status = take_str(&mut map, "status")?;
    if status != "unread" && status != "read" {
        return Err(format!(
            "corrupted mailbox {}:{line_no}: invalid status '{status}'",
            inbox_path.display()
        ));
    }
    let take_opt = |m: &mut BTreeMap<String, JsonValue>, key: &str| -> Result<Option<String>, String> {
        match m.remove(key) {
            None => Ok(None),
            Some(JsonValue::String(s)) if !s.is_empty() => Ok(Some(s)),
            Some(_) => Err(format!(
                "corrupted mailbox {}:{line_no}: field '{key}' must be non-empty string",
                inbox_path.display()
            )),
        }
    };
    let thread_id = take_opt(&mut map, "thread_id")?;
    let reply_to = take_opt(&mut map, "reply_to")?;
    let read_at = match map.remove("read_at") {
        None => None,
        Some(JsonValue::String(s)) => Some(s),
        Some(_) => {
            return Err(format!(
                "corrupted mailbox {}:{line_no}: field 'read_at' must be string",
                inbox_path.display()
            ));
        }
    };
    Ok(MailRecord {
        id,
        ts,
        from,
        to,
        body,
        status,
        thread_id,
        reply_to,
        read_at,
        extra: map,
    })
}

pub fn read_messages(inbox_path: &Path) -> Result<Vec<MailRecord>, String> {
    reject_symlink(inbox_path, "inbox file")?;
    if !inbox_path.exists() {
        return Ok(Vec::new());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW);
    let mut f = opts
        .open(inbox_path)
        .map_err(|e| format!("cannot open mailbox {}: {e}", inbox_path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat mailbox {}: {e}", inbox_path.display()))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", inbox_path.display()));
    }
    let mut raw = String::new();
    f.read_to_string(&mut raw)
        .map_err(|e| format!("cannot read mailbox {}: {e}", inbox_path.display()))?;

    let mut lines: Vec<&str> = raw.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut records = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        let lineno = idx + 1;
        if line.trim().is_empty() {
            return Err(format!(
                "corrupted mailbox {}:{lineno}: unexpected blank line",
                inbox_path.display()
            ));
        }
        let val = json::parse(line).map_err(|e| {
            format!(
                "corrupted mailbox {}:{lineno}: {}",
                inbox_path.display(),
                e.message
            )
        })?;
        records.push(validate_record(val, inbox_path, lineno)?);
    }
    Ok(records)
}

fn atomic_write_jsonl(proj_dir: &Path, inbox_path: &Path, records: &[MailRecord]) -> Result<(), String> {
    reject_symlink(inbox_path, "inbox file")?;
    let mut payload = String::new();
    for rec in records {
        payload.push_str(&rec.to_json_compact());
        payload.push('\n');
    }
    let tmp_name = format!(".inbox.{}.{}.tmp", std::process::id(), random_hex_8());
    let tmp_path = proj_dir.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("cannot create temp file {}: {e}", tmp_path.display()))?;
    let write_res = (|| -> io::Result<()> {
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(payload.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing mailbox temp file: {err}"));
    }
    if let Err(err) = fs::rename(&tmp_path, inbox_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed replacing {}: {err}", inbox_path.display()));
    }
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(inbox_path, fs::Permissions::from_mode(0o600));
        if let Ok(dir_f) = File::open(proj_dir) {
            let _ = dir_f.sync_all();
        }
    }
    Ok(())
}

fn find_message_thread_id(base_dir: &Path, msg_id: &str, skip_project: &str) -> Result<Option<String>, String> {
    reject_symlink(base_dir, "base directory")?;
    if !base_dir.exists() || !base_dir.is_dir() {
        return Ok(None);
    }
    let mut entries: Vec<_> = fs::read_dir(base_dir)
        .map_err(|e| format!("cannot list {}: {e}", base_dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == skip_project {
            continue;
        }
        let p = entry.path();
        if is_symlink_path(&p) || !p.is_dir() {
            continue;
        }
        if validate_slug(&name, "project").is_err() {
            continue;
        }
        let inbox_path = p.join("inbox.jsonl");
        if is_symlink_path(&inbox_path) || !inbox_path.exists() {
            continue;
        }
        if let Ok(records) = read_messages(&inbox_path) {
            for rec in records {
                if rec.id == msg_id {
                    return Ok(Some(rec.effective_thread_id().to_string()));
                }
            }
        }
    }
    Ok(None)
}

pub fn cmd_send(
    base_dir: &Path,
    to: &str,
    body: &str,
    sender: Option<&str>,
    reply_to: Option<&str>,
) -> Result<MailRecord, String> {
    let to_slug = validate_slug(to, "project")?;
    let from_slug = match sender {
        Some(s) => validate_slug(s, "sender")?,
        None => detect_sender(None),
    };
    if body.trim().is_empty() {
        return Err("message body must not be empty".to_string());
    }
    let clean_body = pure_fsm::redact_secrets(body.trim_end_matches(['\r', '\n']));
    if let Some(rt) = reply_to
        && rt.trim().is_empty()
    {
        return Err("reply_to msg_id must not be empty".to_string());
    }

    let (proj_dir, inbox_path, lock_path) = project_paths(base_dir, &to_slug)?;
    let mut inherited_thread_id: Option<String> = None;
    if let Some(rt) = reply_to {
        if proj_dir.exists() && inbox_path.exists() {
            for rec in read_messages(&inbox_path)? {
                if rec.id == rt {
                    inherited_thread_id = Some(rec.effective_thread_id().to_string());
                    break;
                }
            }
        }
        if inherited_thread_id.is_none() {
            inherited_thread_id = find_message_thread_id(base_dir, rt, &to_slug)?;
        }
        if inherited_thread_id.is_none() && !(proj_dir.exists() && inbox_path.exists()) {
            return Err(format!("reply_to message '{rt}' not found"));
        }
    }

    let is_default = base_dir == default_base_dir();
    ensure_private_dir(base_dir, is_default)?;
    ensure_private_dir(&proj_dir, false)?;

    let msg_id = make_msg_id();
    let _lock = ProjectLock::acquire(&lock_path)?;
    let mut records = read_messages(&inbox_path)?;
    if let Some(rt) = reply_to
        && inherited_thread_id.is_none()
    {
        for rec in &records {
            if rec.id == rt {
                inherited_thread_id = Some(rec.effective_thread_id().to_string());
                break;
            }
        }
        if inherited_thread_id.is_none() {
            return Err(format!("reply_to message '{rt}' not found"));
        }
    }
    let thread_id = inherited_thread_id.unwrap_or_else(|| msg_id.clone());
    let record = MailRecord {
        id: msg_id,
        ts: format_utc_iso(now_epoch_secs()),
        from: from_slug,
        to: to_slug,
        body: clean_body,
        status: "unread".to_string(),
        thread_id: Some(thread_id),
        reply_to: reply_to.map(str::to_string),
        read_at: None,
        extra: BTreeMap::new(),
    };
    records.push(record.clone());
    atomic_write_jsonl(&proj_dir, &inbox_path, &records)?;
    Ok(record)
}

pub fn cmd_inbox(base_dir: &Path, project: &str, show_all: bool) -> Result<Vec<MailRecord>, String> {
    let (_proj_dir, inbox_path, _lock_path) = project_paths(base_dir, project)?;
    let records = read_messages(&inbox_path)?;
    if show_all {
        Ok(records)
    } else {
        Ok(records.into_iter().filter(|r| r.status == "unread").collect())
    }
}

pub fn cmd_thread(base_dir: &Path, project: &str, thread_id: &str) -> Result<Vec<MailRecord>, String> {
    if thread_id.trim().is_empty() {
        return Err("thread_id must not be empty".to_string());
    }
    let (_proj_dir, inbox_path, _lock_path) = project_paths(base_dir, project)?;
    let mut matched: Vec<MailRecord> = read_messages(&inbox_path)?
        .into_iter()
        .filter(|r| r.effective_thread_id() == thread_id)
        .collect();
    matched.sort_by(|a, b| {
        let ta = parse_iso_epoch(&a.ts).unwrap_or(i64::MIN);
        let tb = parse_iso_epoch(&b.ts).unwrap_or(i64::MIN);
        (ta, a.ts.as_str(), a.id.as_str()).cmp(&(tb, b.ts.as_str(), b.id.as_str()))
    });
    Ok(matched)
}

pub fn cmd_ack(base_dir: &Path, project: &str, msg_id: &str) -> Result<(MailRecord, bool), String> {
    let slug = validate_slug(project, "project")?;
    if msg_id.trim().is_empty() {
        return Err("msg_id must not be empty".to_string());
    }
    let (proj_dir, inbox_path, lock_path) = project_paths(base_dir, &slug)?;
    if !proj_dir.exists() || !inbox_path.exists() {
        return Err(format!("message '{msg_id}' not found in project '{slug}'"));
    }
    let _lock = ProjectLock::acquire(&lock_path)?;
    let mut records = read_messages(&inbox_path)?;
    let Some(pos) = records.iter().position(|r| r.id == msg_id) else {
        return Err(format!("message '{msg_id}' not found in project '{slug}'"));
    };
    if records[pos].status == "read" {
        return Ok((records[pos].clone(), false));
    }
    records[pos].status = "read".to_string();
    records[pos].read_at = Some(format_utc_iso(now_epoch_secs()));
    let ret = records[pos].clone();
    atomic_write_jsonl(&proj_dir, &inbox_path, &records)?;
    Ok((ret, true))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSummary {
    pub project: String,
    pub unread: usize,
    pub total: usize,
}

pub fn cmd_list(base_dir: &Path) -> Result<Vec<ProjectSummary>, String> {
    reject_symlink(base_dir, "base directory")?;
    if !base_dir.exists() {
        return Ok(Vec::new());
    }
    if !base_dir.is_dir() {
        return Err(format!("not a directory: {}", base_dir.display()));
    }
    let mut entries: Vec<_> = fs::read_dir(base_dir)
        .map_err(|e| format!("cannot list {}: {e}", base_dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    let mut summary = Vec::new();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = entry.path();
        reject_symlink(&p, "project directory")?;
        if !p.is_dir() {
            continue;
        }
        validate_slug(&name, "project")?;
        let inbox_path = p.join("inbox.jsonl");
        if !inbox_path.exists() && !is_symlink_path(&inbox_path) {
            continue;
        }
        let records = read_messages(&inbox_path)?;
        let unread = records.iter().filter(|r| r.status == "unread").count();
        summary.push(ProjectSummary {
            project: name,
            unread,
            total: records.len(),
        });
    }
    Ok(summary)
}

#[derive(Debug, Clone)]
pub struct PruneRow {
    pub project: String,
    pub pruned: usize,
    pub kept: usize,
}

#[derive(Debug, Clone)]
pub struct PruneSummary {
    pub dry_run: bool,
    pub days: i64,
    pub total_pruned: usize,
    pub total_kept: usize,
    pub projects: Vec<PruneRow>,
}

pub fn cmd_prune(
    base_dir: &Path,
    days: i64,
    project: Option<&str>,
    dry_run: bool,
    now_epoch: Option<i64>,
) -> Result<PruneSummary, String> {
    if days < 0 {
        return Err("--days must be >= 0".to_string());
    }
    let cutoff = now_epoch.unwrap_or_else(now_epoch_secs) - days * 86_400;
    reject_symlink(base_dir, "base directory")?;

    let proj_names: Vec<String> = if let Some(p) = project {
        let slug = validate_slug(p, "project")?;
        if base_dir.exists() {
            vec![slug]
        } else {
            Vec::new()
        }
    } else if !base_dir.exists() {
        Vec::new()
    } else {
        if !base_dir.is_dir() {
            return Err(format!("not a directory: {}", base_dir.display()));
        }
        let mut entries: Vec<_> = fs::read_dir(base_dir)
            .map_err(|e| format!("cannot list {}: {e}", base_dir.display()))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        let mut names = Vec::new();
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let p = entry.path();
            reject_symlink(&p, "project directory")?;
            if !p.is_dir() {
                continue;
            }
            validate_slug(&name, "project")?;
            names.push(name);
        }
        names
    };

    let partition = |records: Vec<MailRecord>| -> (Vec<MailRecord>, usize) {
        let mut kept = Vec::new();
        let mut pruned = 0usize;
        for rec in records {
            if rec.status == "read" {
                let raw_ts = rec
                    .read_at
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&rec.ts);
                if let Some(ep) = parse_iso_epoch(raw_ts)
                    && ep < cutoff
                {
                    pruned += 1;
                    continue;
                }
            }
            kept.push(rec);
        }
        (kept, pruned)
    };

    let mut rows = Vec::new();
    let mut total_pruned = 0usize;
    let mut total_kept = 0usize;
    for name in proj_names {
        let (proj_dir, inbox_path, lock_path) = project_paths(base_dir, &name)?;
        if !inbox_path.exists() && !is_symlink_path(&inbox_path) {
            continue;
        }
        let (kept, pruned) = if dry_run {
            partition(read_messages(&inbox_path)?)
        } else {
            let _lock = ProjectLock::acquire(&lock_path)?;
            let (kept, pruned) = partition(read_messages(&inbox_path)?);
            if pruned > 0 {
                atomic_write_jsonl(&proj_dir, &inbox_path, &kept)?;
            }
            (kept, pruned)
        };
        total_pruned += pruned;
        total_kept += kept.len();
        rows.push(PruneRow {
            project: name,
            pruned,
            kept: kept.len(),
        });
    }

    Ok(PruneSummary {
        dry_run,
        days,
        total_pruned,
        total_kept,
        projects: rows,
    })
}

pub fn run_selftest() -> i32 {
    let dir = env::temp_dir().join(format!("pure-mail-st-{}-{}", std::process::id(), random_hex_8()));
    let _ = fs::remove_dir_all(&dir);
    let base = dir.join("mail");
    let mut passed = 0usize;
    let mut failed = 0usize;

    let mut check = |name: &str, ok: bool, detail: &str| {
        if ok {
            passed += 1;
        } else {
            failed += 1;
            eprintln!("[FAIL] {name}: {detail}");
        }
    };

    // 1. Empty list / inbox
    check("empty_list", cmd_list(&base).map(|v| v.is_empty()).unwrap_or(false), "");
    check("empty_inbox", cmd_inbox(&base, "pure", false).map(|v| v.is_empty()).unwrap_or(false), "");

    // 2. Send + perms 0700/0600 + unread/ack/idempotency
    let r1 = cmd_send(&base, "pure", "check watchdog diff", Some("hermes"), None);
    let r1_ok = r1.is_ok();
    check("send1_ok", r1_ok, "");
    let r1 = r1.unwrap();
    #[cfg(unix)]
    {
        let mode = |p: &Path| fs::metadata(p).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        check("perm_base_0700", mode(&base) == 0o700, &format!("{:o}", mode(&base)));
        check("perm_proj_0700", mode(&base.join("pure")) == 0o700, "");
        check("perm_inbox_0600", mode(&base.join("pure/inbox.jsonl")) == 0o600, "");
        check("perm_lock_0600", mode(&base.join("pure/.lock")) == 0o600, "");
    }
    let r2 = cmd_send(&base, "pure", "line one\nline two\u{2028}tail\n", Some("interview-prep"), None).unwrap();
    let r3 = cmd_send(&base, "hermes", "deploy ready", Some("pure"), Some(&r1.id)).unwrap();
    check("cross_project_reply_thread", r3.thread_id.as_deref() == Some(r1.id.as_str()), "");

    let inbox_pure = cmd_inbox(&base, "pure", false).unwrap();
    check("inbox_unread_2", inbox_pure.len() == 2, "");
    check("stdin_body_trimmed", r2.body == "line one\nline two\u{2028}tail", &r2.body);

    let (ack1, ch1) = cmd_ack(&base, "pure", &r1.id).unwrap();
    check("ack1_changed", ch1 && ack1.status == "read", "");
    let (ack1_dup, ch1_dup) = cmd_ack(&base, "pure", &r1.id).unwrap();
    check("ack1_idempotent", !ch1_dup && ack1_dup.read_at == ack1.read_at, "");

    let list_res = cmd_list(&base).unwrap();
    check(
        "list_counts",
        list_res.len() == 2
            && list_res[0] == (ProjectSummary { project: "hermes".into(), unread: 1, total: 1 })
            && list_res[1] == (ProjectSummary { project: "pure".into(), unread: 1, total: 2 }),
        &format!("{list_res:?}"),
    );

    // 3. Thread query
    let r4 = cmd_send(&base, "pure", "follow up", Some("pure"), Some(&r1.id)).unwrap();
    let th = cmd_thread(&base, "pure", &r1.id).unwrap();
    check("thread_len_2", th.len() == 2 && th.iter().any(|m| m.id == r1.id) && th.iter().any(|m| m.id == r4.id), "");

    // 4. Prune dry-run + real (future now_epoch prunes old read message only)
    let future = now_epoch_secs() + 20 * 86_400;
    let p_dry = cmd_prune(&base, 14, None, true, Some(future)).unwrap();
    check("prune_dry_run", p_dry.total_pruned == 1 && cmd_inbox(&base, "pure", true).unwrap().len() == 3, "");
    let p_real = cmd_prune(&base, 14, None, false, Some(future)).unwrap();
    check("prune_real", p_real.total_pruned == 1 && cmd_inbox(&base, "pure", true).unwrap().len() == 2, "");

    // 5. Negative: path traversal & invalid slugs
    for bad in ["../evil", "a/b", ".", "..", "foo\\bar", "bad slug", ""] {
        check("bad_slug_rejected", cmd_send(&base, bad, "hi", Some("a"), None).is_err(), bad);
    }

    // 6. Negative: unknown reply_to leaves no side effects
    check("unknown_reply_rejected", cmd_send(&base, "ghost", "hi", Some("a"), Some("nope-123")).is_err(), "");
    check("unknown_reply_no_dir", !base.join("ghost").exists(), "");

    // 7. Negative: symlink rejection
    #[cfg(unix)]
    {
        let evil = dir.join("evil-target");
        let _ = fs::create_dir_all(&evil);
        let sym_proj = base.join("symproj");
        let _ = std::os::unix::fs::symlink(&evil, &sym_proj);
        check("symlink_proj_rejected", cmd_send(&base, "symproj", "hi", Some("a"), None).is_err(), "");
        let _ = fs::remove_file(&sym_proj);
    }

    // 8. Negative: corrupted JSONL fails cleanly
    let bad_dir = base.join("corrupt");
    let _ = fs::create_dir_all(&bad_dir);
    let _ = fs::write(bad_dir.join("inbox.jsonl"), "{not-json}\n");
    check("corrupt_jsonl_rejected", cmd_inbox(&base, "corrupt", true).is_err(), "");

    let _ = fs::remove_dir_all(&dir);
    if failed > 0 {
        eprintln!("SELFTEST_FAIL passed={passed} failed={failed}");
        1
    } else {
        println!("SELFTEST_OK passed={passed} failed=0");
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_checks() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn iso_roundtrip_and_timezone_offset() {
        let ep = 1_798_385_579;
        let iso = format_utc_iso(ep);
        assert_eq!(parse_iso_epoch(&iso), Some(ep));
        assert_eq!(parse_iso_epoch("2026-12-27T23:32:59+08:00"), Some(ep));
    }

    #[test]
    fn cmd_send_redacts_secrets_before_persistence() {
        let dir = env::temp_dir().join(format!(
            "pure-mail-redact-{}-{}",
            std::process::id(),
            random_hex_8()
        ));
        let _ = fs::remove_dir_all(&dir);
        let base = dir.join("mail");
        let fake_sk = ["sk", "-proj-0123456789abcdefghij"].concat();
        let fake_gh = ["ghp", "_", &"a1B2".repeat(9)].concat();
        let body = format!("debug key={fake_sk} gh={fake_gh} normal");

        let rec = cmd_send(&base, "pure", &body, Some("hermes"), None).unwrap();
        assert!(!rec.body.contains(&fake_sk), "returned body leaked sk key");
        assert!(!rec.body.contains(&fake_gh), "returned body leaked gh token");
        assert!(rec.body.contains("[REDACTED"), "expected redaction marker in {}", rec.body);

        let raw = fs::read_to_string(base.join("pure/inbox.jsonl")).unwrap();
        assert!(!raw.contains(&fake_sk), "persisted jsonl leaked sk key");
        assert!(!raw.contains(&fake_gh), "persisted jsonl leaked gh token");
        assert!(raw.contains("[REDACTED"), "expected redaction marker in jsonl");

        // Benign body remains untouched.
        let benign = "status green, 12 tests passed";
        let rec_ok = cmd_send(&base, "pure", benign, Some("hermes"), None).unwrap();
        assert_eq!(rec_ok.body, benign);

        let _ = fs::remove_dir_all(&dir);
    }
}
