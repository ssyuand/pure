//! Single-instance auto-resume wrapper for Chief (`chief-guard` parity).

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_NB: c_int = 4;
#[cfg(unix)]
const LOCK_UN: c_int = 8;
#[cfg(unix)]
const SIGINT: c_int = 2;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
}

static STAY_IN_SHELL: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigint(_sig: i32) {
    STAY_IN_SHELL.store(true, Ordering::SeqCst);
}

pub const DEFAULT_BOOT_PROMPT: &str = "Read ~/.local/share/chief/handoff-snapshot.md, non-done items in ~/.local/share/chief/tasks.jsonl, and the active repo AGENTS.md, then check fleet status if needed. Greet me concisely in Traditional Chinese with 1-line status and top pending items from tasks.jsonl. Stay ready to orchestrate.";

/// Default top-tier Chief of Staff model pinned on every launch and resume.
pub const DEFAULT_CHIEF_MODEL: &str = "gemini-4-neon-xhigh";

/// Maximum raw UTF-8 bytes allowed when reading the Chief model config file.
pub const MODEL_CONFIG_MAX_BYTES: usize = 256;

fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

/// Validates a model slug (trimmed length `2..=64`, ASCII alphanumeric first byte
/// to prevent option injection, ASCII alphanumeric / `-` / `_` / `.` only).
pub fn is_valid_model_id(model: &str) -> bool {
    let s = model.trim();
    let bytes = s.as_bytes();
    (2..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug, PartialEq, Eq)]
enum ConfigModelRead {
    Valid(String),
    AbsentOrEmpty,
    Rejected(&'static str),
}

fn read_configured_model_status(path: &Path) -> ConfigModelRead {
    use std::io::Read;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return ConfigModelRead::AbsentOrEmpty,
        Err(_) => return ConfigModelRead::Rejected("unreadable or symlink"),
    };
    let Ok(meta) = file.metadata() else {
        return ConfigModelRead::Rejected("metadata error");
    };
    if !meta.file_type().is_file() {
        return ConfigModelRead::Rejected("not a regular file");
    }
    let mut buf = Vec::new();
    if file
        .take((MODEL_CONFIG_MAX_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return ConfigModelRead::Rejected("read error");
    }
    if buf.len() > MODEL_CONFIG_MAX_BYTES {
        return ConfigModelRead::Rejected("exceeds 256-byte limit");
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return ConfigModelRead::Rejected("invalid UTF-8");
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return if is_valid_model_id(trimmed) {
            ConfigModelRead::Valid(trimmed.to_string())
        } else {
            ConfigModelRead::Rejected("invalid model id")
        };
    }
    ConfigModelRead::AbsentOrEmpty
}

/// Reads and validates the first non-blank, non-comment (`#`) line of the Chief model
/// config file using `O_NOFOLLOW | O_NONBLOCK`, regular-file verification, and a `256`-byte cap.
pub fn read_configured_model(path: &Path) -> Option<String> {
    match read_configured_model_status(path) {
        ConfigModelRead::Valid(m) => Some(m),
        ConfigModelRead::AbsentOrEmpty | ConfigModelRead::Rejected(_) => None,
    }
}

fn resolve_chief_model_inner(
    cli_model: Option<&str>,
    env_guard_model: Option<&str>,
    env_chief_model: Option<&str>,
    config_path: &Path,
    warn: bool,
) -> String {
    for (label, cand) in [
        ("--model", cli_model),
        ("CHIEF_GUARD_MODEL", env_guard_model),
        ("CHIEF_MODEL", env_chief_model),
    ] {
        if let Some(raw) = cand {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if is_valid_model_id(trimmed) {
                return trimmed.to_string();
            }
            if warn {
                eprintln!(
                    "[chief-guard] warning: ignoring invalid {label} value {trimmed:?}; falling back."
                );
            }
        }
    }
    match read_configured_model_status(config_path) {
        ConfigModelRead::Valid(m) => m,
        ConfigModelRead::AbsentOrEmpty => DEFAULT_CHIEF_MODEL.to_string(),
        ConfigModelRead::Rejected(reason) => {
            if warn {
                eprintln!(
                    "[chief-guard] warning: ignoring model config {} ({reason}); falling back to {DEFAULT_CHIEF_MODEL}.",
                    config_path.display()
                );
            }
            DEFAULT_CHIEF_MODEL.to_string()
        }
    }
}

/// Resolves the Chief model ID in precedence order:
/// `cli_model` -> `CHIEF_GUARD_MODEL` -> `CHIEF_MODEL` -> `config_path` -> `DEFAULT_CHIEF_MODEL`.
/// Empty or invalid candidates are safely skipped so resolution always yields a valid slug.
pub fn resolve_chief_model(
    cli_model: Option<&str>,
    env_guard_model: Option<&str>,
    env_chief_model: Option<&str>,
    config_path: &Path,
) -> String {
    resolve_chief_model_inner(
        cli_model,
        env_guard_model,
        env_chief_model,
        config_path,
        false,
    )
}

pub fn is_valid_conv_id(cid: &str) -> bool {
    let s = cid.trim();
    (8..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Maximum raw UTF-8 bytes allowed when reading the pinned conversation ID file.
pub const PINNED_CONV_ID_MAX_BYTES: usize = 256;

/// Reads and validates the first line of the pinned `chief-conversation-id` file
/// using `O_NOFOLLOW | O_NONBLOCK`, regular-file verification, and a `256`-byte cap.
pub fn read_pinned_conv_id(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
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
    let first = raw.lines().next()?.trim();
    is_valid_conv_id(first).then(|| first.to_string())
}

pub fn parse_backoff_schedule(raw: &str) -> Vec<u64> {
    let vals: Vec<u64> = raw
        .split_whitespace()
        .filter_map(|t| t.parse::<u64>().ok())
        .collect();
    if vals.is_empty() { vec![3] } else { vals }
}

pub fn backoff_wait_secs(schedule: &[u64], rapid_exits: u64) -> u64 {
    if schedule.is_empty() {
        return 3;
    }
    let idx = rapid_exits.saturating_sub(1) as usize;
    schedule.get(idx).copied().unwrap_or(*schedule.last().unwrap())
}

pub fn build_child_args(
    agy_cmd: &str,
    first_run: bool,
    continue_mode: bool,
    boot_prompt: &str,
    pinned_conv_id: Option<&str>,
    model: &str,
) -> Vec<String> {
    let is_safe = Path::new(agy_cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "agy-safe")
        .unwrap_or(false);
    let resolved_model = if is_valid_model_id(model) {
        model.trim()
    } else {
        DEFAULT_CHIEF_MODEL
    };
    let mut args = Vec::new();
    if is_safe {
        args.push("--managed".to_string());
    } else {
        args.push("--dangerously-skip-permissions".to_string());
    }
    args.push("--model".to_string());
    args.push(resolved_model.to_string());
    if first_run && !continue_mode {
        args.push("-i".to_string());
        args.push(boot_prompt.to_string());
    } else if let Some(cid) = pinned_conv_id {
        args.push("--conversation".to_string());
        args.push(cid.to_string());
    } else {
        args.push("--continue".to_string());
    }
    args
}

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))))]
const O_NONBLOCK: i32 = 0o4000;

pub struct GuardLock {
    file: File,
}

impl GuardLock {
    pub fn try_acquire(lock_path: &Path) -> io::Result<Option<Self>> {
        if let Some(parent) = lock_path.parent() {
            #[cfg(unix)]
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            #[cfg(not(unix))]
            fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(O_NOFOLLOW | O_NONBLOCK);
        let file = opts.open(lock_path)?;
        #[cfg(unix)]
        {
            if !file.metadata()?.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing non-regular lockfile",
                ));
            }
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                return Err(err);
            }
        }
        Ok(Some(Self { file }))
    }
}

impl Drop for GuardLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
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

fn utc_iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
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

pub fn append_error_log_0600(log_path: &Path, msg: &str) {
    if let Some(parent) = log_path.parent() {
        #[cfg(unix)]
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent);
        #[cfg(not(unix))]
        let _ = fs::create_dir_all(parent);
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    if let Ok(mut f) = opts.open(log_path) {
        let _ = writeln!(f, "{} {msg}", utc_iso_now());
        #[cfg(unix)]
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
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
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_agy_cmd() -> Option<String> {
    if let Ok(ov) = env::var("CHIEF_GUARD_AGY_CMD")
        && !ov.trim().is_empty()
    {
        return Some(ov);
    }
    let home = home_dir();
    if let Ok(pv) = env::var("PATH") {
        for bin in ["agy-safe", "agy"] {
            for dir in pv.split(':') {
                let c = Path::new(dir).join(bin);
                if is_executable(&c) {
                    return Some(c.to_string_lossy().into_owned());
                }
            }
        }
    }
    for cand in [
        home.join(".local/bin/agy-safe"),
        home.join(".config/debian/agy-safe"),
        home.join(".local/bin/agy"),
        PathBuf::from("/usr/local/bin/agy"),
    ] {
        if is_executable(&cand) {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn exit_or_shell(code: i32, no_shell: bool) -> i32 {
    if no_shell {
        return code;
    }
    #[cfg(unix)]
    {
        let _ = Command::new("bash").arg("-l").exec();
    }
    code
}

pub fn run_guard(continue_mode: bool, boot_prompt: &str, cli_model: Option<&str>) -> i32 {
    let home = home_dir();
    let work_dir = env::var("CHIEF_GUARD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join("hermes"));
    let work_dir = if work_dir.is_dir() { work_dir } else { home.clone() };
    let state_dir = env::var("CHIEF_GUARD_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(".local/state/assistant"));
    let lock_file = state_dir.join("chief-guard.lock");
    let stop_file = state_dir.join("chief-guard.stop");
    let conv_file = env::var("CHIEF_GUARD_CONV_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| state_dir.join("chief-conversation-id"));
    let model_file = env::var("CHIEF_GUARD_MODEL_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config/pure/chief-model"));
    let err_log = env::var("CHIEF_GUARD_ERROR_LOG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(".local/state/tmux-ai/errors.log"));
    let no_shell = env::var("CHIEF_GUARD_NO_SHELL").as_deref() == Ok("1");
    let rapid_threshold = env::var("CHIEF_GUARD_RAPID_THRESHOLD")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(5);
    let max_rapid = env::var("CHIEF_GUARD_MAX_RAPID_EXITS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(6);
    let schedule = parse_backoff_schedule(
        &env::var("CHIEF_GUARD_BACKOFF_SCHEDULE").unwrap_or_else(|_| "3 6 15 30 60".to_string()),
    );
    let immortal = env::var("CHIEF_GUARD_IMMORTAL").as_deref() == Ok("1");
    let cooldown_secs = env::var("CHIEF_GUARD_COOLDOWN_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);

    let _lock = match GuardLock::try_acquire(&lock_file) {
        Ok(Some(l)) => l,
        Ok(None) => {
            eprintln!("\n[chief-guard] Another Chief guardian is already active ({}).", lock_file.display());
            return exit_or_shell(1, no_shell);
        }
        Err(e) => {
            eprintln!("\n[chief-guard] Failed acquiring lock {}: {e}", lock_file.display());
            return exit_or_shell(1, no_shell);
        }
    };

    let Some(agy_cmd) = find_agy_cmd() else {
        eprintln!("\n[chief-guard] agy/agy-safe not found in PATH. Dropping to shell.");
        return exit_or_shell(1, no_shell);
    };

    let _ = env::set_current_dir(&work_dir);
    let mut first_run = true;
    let mut rapid_exits: u64 = 0;

    loop {
        let start = Instant::now();
        let pinned = read_pinned_conv_id(&conv_file);
        let env_guard_model = env::var("CHIEF_GUARD_MODEL").ok();
        let env_chief_model = env::var("CHIEF_MODEL").ok();
        let resolved_model = resolve_chief_model_inner(
            cli_model,
            env_guard_model.as_deref(),
            env_chief_model.as_deref(),
            &model_file,
            true,
        );
        let child_args = build_child_args(
            &agy_cmd,
            first_run,
            continue_mode,
            boot_prompt,
            pinned.as_deref(),
            &resolved_model,
        );
        let mut cmd = Command::new(&agy_cmd);
        cmd.args(&child_args);
        if Path::new(&agy_cmd).file_name().and_then(|n| n.to_str()) == Some("agy-safe") {
            let quota_val = env::var("AGY_PREFLIGHT_QUOTA").unwrap_or_else(|_| "1".to_string());
            cmd.env("AGY_PREFLIGHT_QUOTA", quota_val);
        }
        let rc = cmd.status().ok().and_then(|s| s.code()).unwrap_or(1);
        first_run = false;
        let elapsed = start.elapsed().as_secs();

        if stop_file.exists() {
            let _ = fs::remove_file(&stop_file);
            eprintln!("\n[chief-guard] Intentional stop sentinel detected. Dropping to shell.");
            return exit_or_shell(0, no_shell);
        }

        if elapsed < rapid_threshold {
            rapid_exits += 1;
        } else {
            rapid_exits = 0;
        }

        if rapid_exits >= max_rapid {
            if immortal {
                let msg = format!(
                    "[chief-guard] Circuit breaker cooldown: Chief exited rapidly {rapid_exits}x consecutively (threshold <{rapid_threshold}s, last rc={rc}). Cooling down {cooldown_secs}s before retrying."
                );
                eprintln!("\n{msg}");
                append_error_log_0600(&err_log, &msg);
                for _ in 0..cooldown_secs {
                    if stop_file.exists() {
                        let _ = fs::remove_file(&stop_file);
                        return exit_or_shell(0, no_shell);
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                rapid_exits = 0;
                continue;
            }
            let msg = format!(
                "[chief-guard] Circuit breaker tripped: Chief exited rapidly {rapid_exits}x consecutively (threshold <{rapid_threshold}s, last rc={rc}). Stopping auto-resume loop."
            );
            eprintln!("\n{msg}");
            append_error_log_0600(&err_log, &msg);
            return exit_or_shell(1, no_shell);
        }

        let wait_secs = backoff_wait_secs(&schedule, rapid_exits);
        if rapid_exits > 1 {
            eprintln!("\n[chief-guard] Consecutive rapid exits detected ({rapid_exits}x) — exponential backoff: pausing {wait_secs}s before retry.");
        }
        STAY_IN_SHELL.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        let prev_handler = unsafe { signal(SIGINT, handle_sigint as *const () as usize) };
        eprintln!("\n[chief-guard] Chief exited (rc={rc}) — auto-resuming in {wait_secs}s, press Ctrl+B Ctrl+C to stay in shell...");
        for _ in 0..wait_secs {
            if STAY_IN_SHELL.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        #[cfg(unix)]
        unsafe {
            signal(SIGINT, prev_handler);
        }
        if STAY_IN_SHELL.load(Ordering::SeqCst) {
            eprintln!("\n[chief-guard] Auto-resume cancelled. Dropping to shell.");
            return exit_or_shell(0, no_shell);
        }
    }
}

pub fn run_selftest() -> i32 {
    let dir = env::temp_dir().join(format!("pure-guard-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&dir);
        1
    };

    // 1. Single-instance lock contention
    let lock_p = dir.join("chief-guard.lock");
    let l1 = GuardLock::try_acquire(&lock_p).unwrap();
    if l1.is_none() {
        return fail("first lock acquire failed");
    }
    if GuardLock::try_acquire(&lock_p).unwrap().is_some() {
        return fail("second lock acquire should have failed");
    }
    drop(l1);
    if GuardLock::try_acquire(&lock_p).unwrap().is_none() {
        return fail("re-acquire after drop failed");
    }

    // 2. Pinned conv ID validation
    if !is_valid_conv_id("fd9b16a7-d71c-42ac-b419-2d18bb4309f3")
        || is_valid_conv_id("short")
        || is_valid_conv_id("bad/../../id")
    {
        return fail("conv ID validation wrong");
    }

    // 3. Backoff schedule
    let sched = parse_backoff_schedule("3 6 15 30 60");
    if backoff_wait_secs(&sched, 0) != 3
        || backoff_wait_secs(&sched, 1) != 3
        || backoff_wait_secs(&sched, 2) != 6
        || backoff_wait_secs(&sched, 9) != 60
    {
        return fail("backoff calculation wrong");
    }

    // 4. Child args for agy-safe vs agy (including --model pinning)
    let a_safe = build_child_args(
        "/x/agy-safe",
        false,
        true,
        "p",
        Some("fd9b16a7-d71c-42ac-b419-2d18bb4309f3"),
        DEFAULT_CHIEF_MODEL,
    );
    if a_safe
        != vec![
            "--managed",
            "--model",
            DEFAULT_CHIEF_MODEL,
            "--conversation",
            "fd9b16a7-d71c-42ac-b419-2d18bb4309f3",
        ]
    {
        return fail("agy-safe args wrong");
    }
    let a_raw = build_child_args("/x/agy", true, false, "hi", None, "--invalid");
    if a_raw
        != vec![
            "--dangerously-skip-permissions",
            "--model",
            DEFAULT_CHIEF_MODEL,
            "-i",
            "hi",
        ]
    {
        return fail("raw agy args wrong");
    }

    // 5. Error log 0600
    let elog = dir.join("errors.log");
    append_error_log_0600(&elog, "circuit breaker test");
    #[cfg(unix)]
    if fs::metadata(&elog).unwrap().permissions().mode() & 0o777 != 0o600 {
        return fail("errors.log mode != 0600");
    }

    // 6. Model ID validation & resolution
    let mcfg = dir.join("chief-model");
    fs::write(&mcfg, "# chief model\ngemini-4-neon-high\n").unwrap();
    if !is_valid_model_id(DEFAULT_CHIEF_MODEL)
        || is_valid_model_id("--flag")
        || is_valid_model_id("a")
        || resolve_chief_model(None, None, None, &mcfg) != "gemini-4-neon-high"
        || resolve_chief_model(None, Some("--bad"), None, &dir.join("missing"))
            != DEFAULT_CHIEF_MODEL
    {
        return fail("model validation/resolution wrong");
    }

    let _ = fs::remove_dir_all(&dir);
    println!("SELFTEST_OK checks=6");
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
    fn default_boot_prompt_uses_handoff_snapshot_and_tasks_jsonl() {
        assert!(DEFAULT_BOOT_PROMPT.contains("handoff-snapshot.md"));
        assert!(DEFAULT_BOOT_PROMPT.contains("tasks.jsonl"));
        for stale in ["MEMORY.md", "TASKS.md", "HANDOFF.md", "tmux-ai-engine.py"] {
            assert!(
                !DEFAULT_BOOT_PROMPT.contains(stale),
                "stale boot reference left in DEFAULT_BOOT_PROMPT: {stale}"
            );
        }
    }

    #[test]
    fn config_model_read_status_distinguishes_absent_empty_and_rejected() {
        let dir = env::temp_dir().join(format!("pure-guard-ut-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert_eq!(
            read_configured_model_status(&dir.join("absent")),
            ConfigModelRead::AbsentOrEmpty
        );

        let empty = dir.join("empty");
        fs::write(&empty, "\n# comment only\n").unwrap();
        assert_eq!(
            read_configured_model_status(&empty),
            ConfigModelRead::AbsentOrEmpty
        );

        let bad = dir.join("bad");
        fs::write(&bad, "--inject\n").unwrap();
        assert_eq!(
            read_configured_model_status(&bad),
            ConfigModelRead::Rejected("invalid model id")
        );

        let ok = dir.join("ok");
        fs::write(&ok, "  gemini-4-neon-xhigh  \r\n").unwrap();
        assert_eq!(
            read_configured_model_status(&ok),
            ConfigModelRead::Valid("gemini-4-neon-xhigh".to_string())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
