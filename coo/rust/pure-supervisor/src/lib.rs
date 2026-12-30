//! Shared zero-dependency helpers for `chief-watchdog` and `chief-core` (zero inline Python).

pub use pure_common::fs::{FlockGuard, ensure_private_dir_owned, resolve_lock_path, resolve_real_path, write_atomic_0600_owned};
pub use pure_common::json;

use json::JsonValue;
use std::cmp::Reverse;
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn now_unix_i64() -> i64 {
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

pub fn utc_now_iso() -> String {
    let secs = now_unix_i64();
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Builds the argument list passed to `env` when executing a command as `user_name`.
/// Places `--` immediately after `-u` options (BEFORE `NAME=VALUE` assignments, because GNU `env`
/// stops option parsing at the first assignment) and rejects empty or option-/assignment-like `cmd[0]`.
pub fn build_run_as_user_env_args(
    user_name: &str,
    user_home: &str,
    user_uid: u32,
    cmd: &[&str],
) -> Result<Vec<String>, &'static str> {
    if cmd.is_empty() || cmd[0].is_empty() || cmd[0].starts_with('-') || cmd[0].contains('=') {
        return Err("refusing unsafe cmd[0] in run_as_user");
    }
    let mut args = vec![
        "-u".to_string(),
        "TMUX".to_string(),
        "-u".to_string(),
        "TMUX_PANE".to_string(),
        "--".to_string(),
        format!("HOME={user_home}"),
        format!("USER={user_name}"),
        "TMUX_TMPDIR=/tmp".to_string(),
        format!("XDG_RUNTIME_DIR=/run/user/{user_uid}"),
        format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{user_uid}/bus"),
    ];
    for tok in cmd {
        args.push((*tok).to_string());
    }
    Ok(args)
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
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.3));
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
        return (124, String::new(), format!("timeout after {timeout_s:.1}s"));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    (status.and_then(|s| s.code()).unwrap_or(-1), out_s, err_s)
}

/// Runs a detached command (e.g. `tmux new-session -d`) with TMUX env stripped,
/// all stdio redirected to null, and a hard wall-clock timeout.
pub fn run_cmd_timeout_detached(program: &str, args: &[&str], timeout_s: f64) -> i32 {
    let mut child = match Command::new(program)
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                1
            };
        }
    };
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.3));
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.code().unwrap_or(-1),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return 124;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return -1,
        }
    }
}

/// Checks whether Chief's tmux pane text is safe for auto-arm prompt injection.
/// Returns `Ok(())` or `Err("not_ready" | "busy" | "user_typing")`.
pub fn pane_safe_for_auto_arm(ready_pattern: &str, pane_text: &str) -> Result<(), &'static str> {
    if pane_text.trim().is_empty() {
        return Err("not_ready");
    }
    if pane_text.to_ascii_lowercase().contains("esc to cancel") {
        return Err("busy");
    }
    if ready_pattern.is_empty() || !pane_text.contains(ready_pattern) {
        return Err("not_ready");
    }
    let lines: Vec<&str> = pane_text.lines().collect();
    let border_idxs: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(idx, ln)| {
            let t = ln.trim();
            let box_chars = t.chars().filter(|&c| c == '─').count();
            if box_chars >= 10 && t.chars().all(|c| c == '─' || c == ' ') {
                Some(idx)
            } else {
                None
            }
        })
        .collect();
    if border_idxs.len() >= 2 {
        let b_start = border_idxs[border_idxs.len() - 2];
        let b_end = border_idxs[border_idxs.len() - 1];
        let placeholders = [
            "type your message",
            "ask anything",
            "send a message",
            "enter a message",
        ];
        for ln in &lines[b_start + 1..b_end] {
            let t = ln.trim();
            if t.is_empty() {
                continue;
            }
            let body = t
                .strip_prefix('>')
                .or_else(|| t.strip_prefix('❯'))
                .unwrap_or(t)
                .trim();
            if body.is_empty() {
                continue;
            }
            let low = body.to_ascii_lowercase();
            let low = low.trim_end_matches(['.', '…']);
            if placeholders.iter().any(|&ph| low == ph || low.starts_with(ph)) {
                continue;
            }
            return Err("user_typing");
        }
    }
    Ok(())
}

fn read_child_pids(proc_root: &Path, pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let task_dir = proc_root.join(pid.to_string()).join("task");
    let Ok(rd) = fs::read_dir(task_dir) else {
        return out;
    };
    for entry in rd.filter_map(Result::ok) {
        let ch_p = entry.path().join("children");
        if let Ok(raw) = fs::read_to_string(ch_p) {
            for tok in raw.split_whitespace() {
                if let Ok(cp) = tok.parse::<u32>() {
                    out.push(cp);
                }
            }
        }
    }
    out
}

fn read_cmdline_argv(proc_root: &Path, pid: u32) -> Vec<String> {
    let Ok(raw) = fs::read(proc_root.join(pid.to_string()).join("cmdline")) else {
        return Vec::new();
    };
    raw.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn token_in_text(text: &str, token: &str) -> bool {
    let bytes = text.as_bytes();
    let tb = token.as_bytes();
    if tb.is_empty() || tb.len() > bytes.len() {
        return false;
    }
    let mut pos = 0;
    while let Some(rel) = text[pos..].find(token) {
        let start = pos + rel;
        let end = start + tb.len();
        let left_ok = start == 0 || bytes[start - 1] == b'/' || bytes[start - 1].is_ascii_whitespace();
        let right_ok = end == bytes.len() || bytes[end].is_ascii_whitespace();
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Checks whether `root_pid` or any descendant matches any token in `tokens` (`comm` or `cmdline`).
pub fn pane_tree_matches_any(proc_root: &Path, root_pid: u32, tokens: &[&str]) -> bool {
    let mut stack = vec![root_pid];
    let mut seen = BTreeSet::new();
    while let Some(pid) = stack.pop() {
        if !seen.insert(pid) {
            continue;
        }
        let comm = fs::read_to_string(proc_root.join(pid.to_string()).join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let cmdline = read_cmdline_argv(proc_root, pid).join(" ");
        if tokens
            .iter()
            .any(|t| token_in_text(&comm, t) || token_in_text(&cmdline, t))
        {
            return true;
        }
        for child in read_child_pids(proc_root, pid) {
            if !seen.contains(&child) {
                stack.push(child);
            }
        }
    }
    false
}

fn read_stat_starttime(proc_root: &Path, pid: u32) -> u64 {
    let Ok(s) = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")) else {
        return 0;
    };
    let Some(rp) = s.rfind(')') else {
        return 0;
    };
    s.get(rp + 1..)
        .and_then(|rest| rest.split_whitespace().nth(19))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

fn split_cmdline_raw(raw: &[u8]) -> Vec<&[u8]> {
    let mut argv: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    while argv.last().is_some_and(|a| a.is_empty()) {
        argv.pop();
    }
    argv
}

fn arg_basename_bytes(arg: &[u8]) -> &[u8] {
    match arg.iter().rposition(|&b| b == b'/') {
        Some(i) => &arg[i + 1..],
        None => arg,
    }
}

fn is_shell_c_wrapper(raw_argv: &[&[u8]]) -> bool {
    let Some(a0) = raw_argv.first() else {
        return false;
    };
    let base0 = arg_basename_bytes(a0);
    if !matches!(base0, b"bash" | b"sh" | b"zsh") {
        return false;
    }
    let mut skip_next = false;
    for &arg in &raw_argv[1..] {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == b"--" || arg == b"-" || arg.is_empty() {
            break;
        }
        let prefix = arg[0];
        if prefix != b'-' && prefix != b'+' {
            // Reached the script/command operand; later `-c` belongs to the script, not the shell.
            break;
        }
        let opts = &arg[1..];
        for (idx, &b) in opts.iter().enumerate() {
            if b == b'o' {
                if idx + 1 == opts.len() {
                    skip_next = true;
                }
                break;
            }
            if prefix == b'-' && b == b'c' {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when raw NUL-split `agy` arguments (after the executable token)
/// represent a non-interactive CLI subcommand or flag. Stops scanning at `--`.
fn is_non_interactive_agy_args(args: &[&[u8]]) -> bool {
    let mut skip_next = false;
    let mut seen_positional = false;
    for &arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == b"--" {
            break;
        }
        if matches!(arg, b"--print" | b"--prompt" | b"--help" | b"--version")
            || arg.starts_with(b"--print=")
            || arg.starts_with(b"--prompt=")
        {
            return true;
        }
        if matches!(
            arg,
            b"--conversation"
                | b"--model"
                | b"--cwd"
                | b"--add-dir"
                | b"--permission-mode"
                | b"--mode"
                | b"--agent"
                | b"--max-turns"
                | b"--timeout"
                | b"--format"
                | b"--output-format"
                | b"--input-format"
                | b"--mcp-config"
                | b"--system-prompt"
                | b"--append-system-prompt"
                | b"--allowed-tools"
                | b"--disallowed-tools"
                | b"--settings"
                | b"--setting-sources"
                | b"--session-id"
                | b"--resume"
                | b"--effort"
                | b"--project"
                | b"--log-file"
                | b"--prompt-interactive"
                | b"--json-schema"
                | b"--hub-port"
                | b"--print-timeout"
        ) {
            skip_next = true;
            continue;
        }
        if arg.len() > 1 && arg[0] == b'-' && arg[1] != b'-' {
            let short = &arg[1..];
            for (idx, &b) in short.iter().enumerate() {
                if b == b'=' {
                    break;
                }
                if matches!(b, b'p' | b'h' | b'v' | b'V') {
                    return true;
                }
                if matches!(b, b'm' | b'r' | b'C' | b'i') {
                    if idx + 1 == short.len() {
                        skip_next = true;
                    }
                    break;
                }
            }
            continue;
        }
        if !seen_positional && !arg.is_empty() && !arg.starts_with(b"-") {
            seen_positional = true;
            if matches!(
                arg,
                b"usage"
                    | b"help"
                    | b"version"
                    | b"mcp"
                    | b"remote-control"
                    | b"plugin"
                    | b"server"
                    | b"acp"
            ) {
                return true;
            }
        }
    }
    false
}

fn match_target_arg_start(raw_argv: &[&[u8]], target_name: &[u8]) -> Option<usize> {
    if is_shell_c_wrapper(raw_argv) {
        return None;
    }
    let a0 = raw_argv.first()?;
    let base0 = arg_basename_bytes(a0);
    if base0 == target_name {
        return Some(1);
    }
    if base0 != b"agy-safe"
        && let Some(a1) = raw_argv.get(1)
        && arg_basename_bytes(a1) == target_name
    {
        return Some(2);
    }
    None
}

/// Finds the shallowest interactive descendant PID matching leaf executable basename `target_name`
/// (e.g. `"agy"`), breaking same-depth ties by newest `starttime`. Skips `agy-safe`, `bash/sh/zsh -c`
/// wrappers, non-interactive `agy` CLI subcommands/flags, and descendants below a matching agent.
pub fn find_leaf_agent_pid(proc_root: &Path, root_pid: u32, target_name: &str) -> Option<u32> {
    let target_bytes = target_name.as_bytes();
    let mut queue = VecDeque::from([(root_pid, 0usize)]);
    let mut seen = BTreeSet::new();
    let mut best: Option<(usize, Reverse<u64>, Reverse<u32>)> = None;
    while let Some((pid, depth)) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        if pid != root_pid
            && let Ok(raw) = fs::read(proc_root.join(pid.to_string()).join("cmdline"))
        {
            let raw_argv = split_cmdline_raw(&raw);
            if let Some(arg_start) = match_target_arg_start(&raw_argv, target_bytes) {
                if target_bytes == b"agy" && is_non_interactive_agy_args(&raw_argv[arg_start..]) {
                    continue;
                }
                let start = read_stat_starttime(proc_root, pid);
                let key = (depth, Reverse(start), Reverse(pid));
                if best.is_none_or(|bk| key < bk) {
                    best = Some(key);
                }
                continue;
            }
        }
        for child in read_child_pids(proc_root, pid) {
            if !seen.contains(&child) {
                queue.push_back((child, depth + 1));
            }
        }
    }
    best.map(|(_, _, Reverse(p))| p)
}

/// Validates a pinned/active conversation ID (mirrors `pure-guard::is_valid_conv_id`).
fn is_valid_conv_id(cid: &str) -> bool {
    let s = cid.trim();
    (8..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Maximum raw UTF-8 bytes allowed when reading the pinned conversation ID file.
pub const PINNED_CONV_ID_MAX_BYTES: usize = 256;

/// Reads and validates the first line of the pinned `chief-conversation-id` file
/// using `O_NOFOLLOW | O_NONBLOCK`, regular-file verification, size cap (`256` bytes),
/// and full ancestor/hardlink/owner checks when `owner` is `Some((uid, gid))`.
pub fn read_pinned_conv_id_owned(
    path: &Path,
    owner: Option<(u32, u32)>,
) -> Result<Option<String>, String> {
    let raw_opt = if owner.is_some() {
        pure_common::fs::read_file_nofollow_owned(path, owner, PINNED_CONV_ID_MAX_BYTES)?
    } else {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
        }
        let file = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "refusing unsafe pinned conv id {}: {e}",
                    path.display()
                ));
            }
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("fstat {} failed: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("refusing non-regular file: {}", path.display()));
        }
        let mut buf = Vec::new();
        file.take((PINNED_CONV_ID_MAX_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
        if buf.len() > PINNED_CONV_ID_MAX_BYTES {
            return Err(format!(
                "file exceeds max size ({PINNED_CONV_ID_MAX_BYTES} bytes): {}",
                path.display()
            ));
        }
        Some(
            String::from_utf8(buf)
                .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))?,
        )
    };
    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    let Some(first) = raw.lines().next() else {
        return Ok(None);
    };
    let trimmed = first.trim();
    Ok(is_valid_conv_id(trimmed).then(|| trimmed.to_string()))
}

/// Reads and validates the first line of the pinned `chief-conversation-id` file.
pub fn read_pinned_conv_id(path: &Path) -> Option<String> {
    read_pinned_conv_id_owned(path, None).ok().flatten()
}

/// Returns a UTF-8-safe short prefix (at most 8 chars) for logging conversation IDs.
pub fn short_conv_id(cid: &str) -> &str {
    let end = cid.char_indices().nth(8).map_or(cid.len(), |(i, _)| i);
    &cid[..end]
}

/// Parses NUL-separated `/proc/<pid>/cmdline` bytes for `--conversation <id>` or `--conversation=<id>`.
pub fn parse_conv_id_from_cmdline(raw: &[u8]) -> Option<String> {
    let argv: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i];
        if arg == b"--" {
            break;
        }
        if arg == b"--conversation" {
            let val = argv.get(i + 1)?;
            let s = std::str::from_utf8(val).ok()?.trim();
            return is_valid_conv_id(s).then(|| s.to_string());
        }
        if let Some(rest) = arg.strip_prefix(b"--conversation=") {
            let s = std::str::from_utf8(rest).ok()?.trim();
            return is_valid_conv_id(s).then(|| s.to_string());
        }
        i += 1;
    }
    None
}

/// Returns `Some((true, arg_start))` for `agy`, `Some((false, arg_start))` for `agy-safe`,
/// or `None` for non-agent/shell wrappers.
fn agy_argv_kind_with_arg_start(raw_argv: &[&[u8]]) -> Option<(bool, usize)> {
    if is_shell_c_wrapper(raw_argv) {
        return None;
    }
    let a0 = raw_argv.first()?;
    let base0 = arg_basename_bytes(a0);
    if base0 == b"agy" {
        return Some((true, 1));
    }
    if base0 == b"agy-safe" {
        return Some((false, 1));
    }
    if let Some(a1) = raw_argv.get(1) {
        let base1 = arg_basename_bytes(a1);
        if base1 == b"agy" {
            return Some((true, 2));
        }
        if base1 == b"agy-safe" {
            return Some((false, 2));
        }
    }
    None
}

/// Walks descendants of `pane_pid` under `proc_root` to find the shallowest interactive `agy`
/// (falling back to `agy-safe`) carrying a valid `--conversation` ID. Ignores non-interactive
/// `agy` CLI subcommands/flags, descendants below an interactive `agy`, and cyclic child links.
pub fn leaf_agent_conv_id(proc_root: &Path, pane_pid: u32) -> Option<String> {
    let mut queue = VecDeque::from([(pane_pid, 0usize)]);
    let mut seen = BTreeSet::new();
    let mut best_key: Option<(bool, Reverse<usize>, u64, u32)> = None;
    let mut best_cid: Option<String> = None;
    while let Some((pid, depth)) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        if let Ok(raw) = fs::read(proc_root.join(pid.to_string()).join("cmdline")) {
            let raw_argv = split_cmdline_raw(&raw);
            if let Some((is_agy, arg_start)) = agy_argv_kind_with_arg_start(&raw_argv) {
                if is_agy && is_non_interactive_agy_args(&raw_argv[arg_start..]) {
                    continue;
                }
                if let Some(cid) = parse_conv_id_from_cmdline(&raw) {
                    let start = read_stat_starttime(proc_root, pid);
                    let key = (is_agy, Reverse(depth), start, pid);
                    if best_key.is_none_or(|bk| key > bk) {
                        best_key = Some(key);
                        best_cid = Some(cid);
                    }
                }
                if is_agy {
                    continue;
                }
            }
        }
        for child in read_child_pids(proc_root, pid) {
            if !seen.contains(&child) {
                queue.push_back((child, depth + 1));
            }
        }
    }
    best_cid
}

/// Returns `true` only when both pinned and active conversation IDs are present and differ.
pub fn should_skip_auto_arm_for_conv_mismatch(
    pinned: Option<&str>,
    active: Option<&str>,
) -> bool {
    matches!((pinned, active), (Some(p), Some(a)) if p != a)
}

/// Checks whether a `wait-event` process is running (optionally filtered by UID).
pub fn wait_event_running(proc_root: &Path, uid_filter: Option<u32>, patterns: &[&str]) -> bool {
    let self_pid = std::process::id();
    let Ok(rd) = fs::read_dir(proc_root) else {
        return false;
    };
    for entry in rd.filter_map(Result::ok) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        #[cfg(unix)]
        if let Some(want_uid) = uid_filter {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            if meta.uid() != want_uid {
                continue;
            }
        }
        let argv = read_cmdline_argv(proc_root, pid);
        if argv.is_empty() {
            continue;
        }
        let base0 = Path::new(&argv[0]).file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(base0, "bash" | "sh" | "zsh") && argv.iter().any(|a| a == "-c") {
            continue;
        }
        let joined = argv.join(" ");
        if patterns.iter().any(|p| joined.contains(p)) {
            return true;
        }
    }
    false
}

fn parse_cooldown_ts(raw: &str) -> i64 {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().unwrap_or(0)
}

pub fn read_cooldown_ts(path: &Path) -> i64 {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = pure_common::fs::O_NONBLOCK;
        if pure_common::fs::current_euid() == 0 {
            flags |= pure_common::fs::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    let Ok(file) = opts.open(path) else {
        return 0;
    };
    let Ok(meta) = file.metadata() else {
        return 0;
    };
    if !meta.file_type().is_file() {
        return 0;
    }
    let mut buf = Vec::new();
    if file.take(4097).read_to_end(&mut buf).is_err() || buf.len() > 4096 {
        return 0;
    }
    let Ok(raw) = std::str::from_utf8(&buf) else {
        return 0;
    };
    parse_cooldown_ts(raw)
}

pub fn should_chown_cooldown(euid: u32, target_uid: u32) -> bool {
    euid == 0 && target_uid != 0
}

fn resolve_cooldown_target(path: &Path, owner: Option<(u32, u32)>) -> Result<std::path::PathBuf, String> {
    if owner.is_some() {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(format!("refusing symlink cooldown path: {}", path.display()));
        }
        return Ok(path.to_path_buf());
    }
    Ok(resolve_real_path(path))
}

pub fn try_write_cooldown_ts_atomic_0600(
    path: &Path,
    ts: i64,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    let real = resolve_cooldown_target(path, owner)?;
    if let Some(parent) = real.parent() && !parent.as_os_str().is_empty() {
        ensure_private_dir_owned(parent, owner)?;
    }
    let _guard = if owner.is_some() {
        FlockGuard::acquire_nofollow_owned(&real, true, owner)?
    } else {
        FlockGuard::acquire(&resolve_lock_path(&real), true)?
    };
    write_atomic_0600_owned(&real, format!("{ts}\n").as_bytes(), owner)
}

pub fn try_claim_auto_arm_cooldown(
    path: &Path,
    now: i64,
    cd_sec: i64,
    owner: Option<(u32, u32)>,
) -> Result<bool, String> {
    let real = resolve_cooldown_target(path, owner)?;
    if let Some(parent) = real.parent() && !parent.as_os_str().is_empty() {
        ensure_private_dir_owned(parent, owner)?;
    }
    let _guard = if owner.is_some() {
        FlockGuard::acquire_nofollow_owned(&real, true, owner)?
    } else {
        FlockGuard::acquire(&resolve_lock_path(&real), true)?
    };
    let last = if owner.is_some() {
        pure_common::fs::read_file_nofollow_owned(&real, owner, 4096)?
            .map(|raw| parse_cooldown_ts(&raw))
            .unwrap_or(0)
    } else {
        read_cooldown_ts(&real)
    };
    if last <= now && now.saturating_sub(last) < cd_sec {
        return Ok(false);
    }
    write_atomic_0600_owned(&real, format!("{now}\n").as_bytes(), owner)?;
    Ok(true)
}

pub fn write_cooldown_ts_atomic_0600(path: &Path, ts: i64) {
    if let Err(e) = try_write_cooldown_ts_atomic_0600(path, ts, None) {
        eprintln!("[pure-supervisor] WARNING: failed writing cooldown {}: {e}", path.display());
    }
}

pub fn evaluate_discord_health_warnings(raw_json: &str, ack_max_age_s: f64, inbox_max_lag_s: f64) -> Vec<String> {
    let mut warns = Vec::new();
    let val = match json::parse(raw_json) {
        Ok(v) => v,
        Err(e) => {
            warns.push(format!("WARNING: chief-discord health JSON invalid ({})", e.message));
            return warns;
        }
    };
    let Some(obj) = val.as_object() else {
        warns.push("WARNING: chief-discord health JSON not an object".to_string());
        return warns;
    };
    if let Some(ack_age) = obj.get("ack_age_s").and_then(JsonValue::as_f64)
        && ack_age > ack_max_age_s
    {
        warns.push(format!(
            "WARNING: chief-discord ack_age_s={ack_age:.1}s exceeds threshold {ack_max_age_s:.0}s"
        ));
    }
    if let Some(inbox) = obj.get("inbox").and_then(JsonValue::as_object) {
        let unread = inbox.get("unread_count").and_then(JsonValue::as_f64).unwrap_or(0.0) as u64;
        if unread > 0
            && let Some(lag) = inbox.get("oldest_unread_age_s").and_then(JsonValue::as_f64)
            && lag > inbox_max_lag_s
        {
            warns.push(format!(
                "WARNING: chief-discord inbox lag={lag:.1}s ({unread} unread) exceeds threshold {inbox_max_lag_s:.0}s"
            ));
        }
    }
    if !obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false) {
        let reasons: Vec<String> = obj
            .get("reasons")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .take(5)
                    .filter_map(JsonValue::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let summary = if reasons.is_empty() {
            "unspecified".to_string()
        } else {
            reasons.join("; ")
        };
        warns.push(format!("WARNING: chief-discord health FAIL ({summary})"));
    }
    warns
}

pub fn run_shared_selftest() -> i32 {
    // 1. pane_safe_for_auto_arm positive + negatives
    let ok_pane = "Ready\n───────────────\n❯ Type your message...\n───────────────\n? for shortcuts\n";
    if pane_safe_for_auto_arm("for shortcuts", ok_pane).is_err() {
        eprintln!("FAIL: ok_pane rejected");
        return 1;
    }
    if pane_safe_for_auto_arm("for shortcuts", "Working\nesc to cancel\n? for shortcuts") != Err("busy") {
        eprintln!("FAIL: busy pane not caught");
        return 1;
    }
    if pane_safe_for_auto_arm("for shortcuts", "Agent running\nesc to cancel   Gemini Helium · high · 1 subagent · /agents\n") != Err("busy") {
        eprintln!("FAIL: busy pane without shortcuts footer not caught as busy");
        return 1;
    }
    let typing = "Ready\n───────────────\n❯ hello draft\n───────────────\n? for shortcuts\n";
    if pane_safe_for_auto_arm("for shortcuts", typing) != Err("user_typing") {
        eprintln!("FAIL: user_typing not caught");
        return 1;
    }
    if pane_safe_for_auto_arm("for shortcuts", "booting...") != Err("not_ready") {
        eprintln!("FAIL: not_ready not caught");
        return 1;
    }

    // 2. health warnings positive + negative
    let good_h = r#"{"ok":true,"ack_age_s":1.2,"inbox":{"unread_count":0,"oldest_unread_age_s":null}}"#;
    if !evaluate_discord_health_warnings(good_h, 90.0, 180.0).is_empty() {
        eprintln!("FAIL: good health warned");
        return 1;
    }
    let bad_h = r#"{"ok":false,"ack_age_s":120.5,"inbox":{"unread_count":2,"oldest_unread_age_s":250.0},"reasons":["hb_stale"]}"#;
    let warns = evaluate_discord_health_warnings(bad_h, 90.0, 180.0);
    if warns.len() != 3 {
        eprintln!("FAIL: expected 3 warnings, got {warns:?}");
        return 1;
    }

    // 3. token boundary match
    if !token_in_text("/home/user/.local/bin/agy --continue", "agy")
        || token_in_text("agy-safe --managed", "agy")
    {
        eprintln!("FAIL: token boundary wrong");
        return 1;
    }

    println!("SELFTEST_OK checks=3");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_selftest_passes() {
        assert_eq!(run_shared_selftest(), 0);
    }

    #[test]
    fn run_cmd_timeout_does_not_block_on_grandchild_pipes() {
        let start = Instant::now();
        let (rc, _, _) = run_cmd_timeout("sh", &["-c", "sleep 4 & sleep 10"], 0.5);
        assert_eq!(rc, 124);
        assert!(
            start.elapsed() < Duration::from_millis(2200),
            "run_cmd_timeout blocked on grandchild pipes: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if std::env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out, _) = run_cmd_timeout("sh", &["-c", "cat"], 1.5);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = std::env::current_exe().unwrap();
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
    fn is_shell_c_wrapper_parses_options_before_operands() {
        assert!(is_shell_c_wrapper(&[b"/bin/bash", b"-c", b"echo hi"]));
        assert!(is_shell_c_wrapper(&[b"/bin/bash", b"-lc", b"echo hi"]));
        assert!(is_shell_c_wrapper(&[b"/bin/sh", b"-ec", b"echo hi"]));
        assert!(is_shell_c_wrapper(&[
            b"/bin/zsh",
            b"-o",
            b"pipefail",
            b"-c",
            b"echo hi"
        ]));
        assert!(is_shell_c_wrapper(&[
            b"/bin/bash",
            b"+o",
            b"errexit",
            b"-c",
            b"echo hi"
        ]));

        assert!(!is_shell_c_wrapper(&[
            b"/bin/bash",
            b"/usr/local/bin/agy",
            b"-c"
        ]));
        assert!(!is_shell_c_wrapper(&[
            b"/bin/bash",
            b"-o",
            b"errexit",
            b"/usr/local/bin/agy",
            b"-c"
        ]));
        assert!(!is_shell_c_wrapper(&[
            b"/bin/bash",
            b"--",
            b"/usr/local/bin/agy",
            b"-c"
        ]));
        assert!(!is_shell_c_wrapper(&[b"/bin/bash", b"-o", b"c", b"script"]));
        assert!(!is_shell_c_wrapper(&[b"/bin/bash", b"+c", b"script"]));
        assert!(!is_shell_c_wrapper(&[b"/bin/bash", b"-oc", b"script"]));
    }
}
