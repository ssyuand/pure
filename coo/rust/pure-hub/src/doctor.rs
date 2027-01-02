//! Native Rust system doctor replacing `doctor_run` and `doctor_fix` from `tmux-hub`.

use crate::{
    C_BLUE, C_BOLD, C_DIM, C_GREEN, C_RED, C_RESET, C_SKY, C_YELLOW, display_width, home_dir,
    is_executable, is_native_bin, pad_dw, read_key_safe, run_cmd, self_exe_path, which,
};
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Pass,
    Warn,
    Fail,
}

struct Check {
    group: &'static str,
    level: Level,
    label: String,
    detail: String,
}

const RULES_BUDGET_BYTES: u64 = 20_480;

fn check_rules_byte_budget(rules_dir: &Path, budget_bytes: u64) -> (Level, String) {
    let Ok(entries) = fs::read_dir(rules_dir) else {
        return (Level::Warn, format!("unreadable ({})", rules_dir.display()));
    };
    let mut files: Vec<(String, u64)> = Vec::new();
    let mut total: u64 = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".md") {
            continue;
        }
        // fs::metadata follows symlinks so linked rule files count their loaded size.
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let sz = meta.len();
        total = total.saturating_add(sz);
        files.push((name.to_string(), sz));
    }
    let total_kb = total as f64 / 1024.0;
    if total <= budget_bytes {
        let budget_kb = budget_bytes as f64 / 1024.0;
        return (
            Level::Pass,
            format!(
                "{total} B ({total_kb:.1} KB <= {budget_kb:.0} KB, {} files)",
                files.len()
            ),
        );
    }
    files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top3: Vec<String> = files
        .iter()
        .take(3)
        .map(|(name, sz)| format!("{name} ({sz} B)"))
        .collect();
    (
        Level::Warn,
        format!(
            "{total} B ({total_kb:.1} KB > 20 KB); top: {}",
            top3.join(", ")
        ),
    )
}

fn select_tmux_clients<'a>(default_out: &'a str, chief_out: &'a str) -> (&'a str, &'static str) {
    if !default_out.trim().is_empty() {
        (default_out, "")
    } else if !chief_out.trim().is_empty() {
        (chief_out, " (-L chief)")
    } else {
        ("", "")
    }
}

const MAX_SYNC_DIFF_DEPTH: usize = 64;

fn read_chunk_retry(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn files_bytes_equal(a: &Path, b: &Path) -> bool {
    let (Ok(mut fa), Ok(mut fb)) = (fs::File::open(a), fs::File::open(b)) else {
        return false;
    };
    let (Ok(ma), Ok(mb)) = (fa.metadata(), fb.metadata()) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() || ma.len() != mb.len() {
        return false;
    }
    let mut ba = [0u8; 16 * 1024];
    let mut bb = [0u8; 16 * 1024];
    loop {
        let Ok(na) = read_chunk_retry(&mut fa, &mut ba) else {
            return false;
        };
        if na == 0 {
            return matches!(read_chunk_retry(&mut fb, &mut bb[..1]), Ok(0));
        }
        if fb.read_exact(&mut bb[..na]).is_err() {
            return false;
        }
        if ba[..na] != bb[..na] {
            return false;
        }
    }
}

fn collect_dir_entries(dir: &Path) -> Option<Vec<OsString>> {
    let entries = fs::read_dir(dir).ok()?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if name == "__pycache__" {
            continue;
        }
        names.push(name);
    }
    names.sort();
    Some(names)
}

fn has_dir_cycle(ancestors: &[PathBuf], candidate: &Path) -> bool {
    ancestors.iter().any(|anc| anc.starts_with(candidate))
}

/// Native zero-dependency replacement for `diff -rq --exclude=__pycache__ <a_path> <b_path>`.
/// Dereferences symlinks like `diff -rq` (so linked configs match their repo target) while
/// failing closed (`false`) on missing entries, dangling symlinks, symlink/directory loops,
/// type mismatches, or unreadable paths.
fn paths_match(a: &Path, b: &Path) -> bool {
    let mut ancestors_a = Vec::new();
    let mut ancestors_b = Vec::new();
    paths_match_inner(a, b, 0, &mut ancestors_a, &mut ancestors_b)
}

fn paths_match_inner(
    a: &Path,
    b: &Path,
    depth: usize,
    ancestors_a: &mut Vec<PathBuf>,
    ancestors_b: &mut Vec<PathBuf>,
) -> bool {
    if depth > MAX_SYNC_DIFF_DEPTH {
        return false;
    }
    let (Ok(meta_a), Ok(meta_b)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    if meta_a.is_file() && meta_b.is_file() {
        if meta_a.len() != meta_b.len() {
            return false;
        }
        return files_bytes_equal(a, b);
    }
    if meta_a.is_dir() && meta_b.is_dir() {
        let (Ok(canon_a), Ok(canon_b)) = (fs::canonicalize(a), fs::canonicalize(b)) else {
            return false;
        };
        if has_dir_cycle(ancestors_a, &canon_a) || has_dir_cycle(ancestors_b, &canon_b) {
            return false;
        }
        ancestors_a.push(canon_a);
        ancestors_b.push(canon_b);
        let eq = match (collect_dir_entries(a), collect_dir_entries(b)) {
            (Some(names_a), Some(names_b)) if names_a == names_b => names_a.iter().all(|name| {
                paths_match_inner(
                    &a.join(name),
                    &b.join(name),
                    depth + 1,
                    ancestors_a,
                    ancestors_b,
                )
            }),
            _ => false,
        };
        ancestors_a.pop();
        ancestors_b.pop();
        return eq;
    }
    false
}

fn resolve_pure_sync_dest(name: &str, local_deb: &Path, user_systemd: &Path) -> Option<PathBuf> {
    if name == ".backups"
        || name == "gitconfig"
        || name == "__pycache__"
        || name.starts_with("backup-")
        || name.ends_with(".system.service")
        || name.ends_with(".system.timer")
        || name.ends_with("_selftest.py")
        || name == "chief-watchdog"
    {
        return None;
    }
    if name.ends_with(".service") || name.ends_with(".timer") || name.ends_with(".path") {
        Some(user_systemd.join(name))
    } else {
        Some(local_deb.join(name))
    }
}

fn push(results: &mut Vec<Check>, group: &'static str, level: Level, label: impl Into<String>, detail: impl Into<String>) {
    results.push(Check {
        group,
        level,
        label: label.into(),
        detail: detail.into(),
    });
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn should_scan_for_orange(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let low = name.to_ascii_lowercase();
    !(low.ends_with(".md")
        || low.ends_with(".pyc")
        || low.contains("selftest")
        || low.contains("_test.")
        || low.starts_with("test_"))
}

fn resolve_pure_repo(home: &Path) -> PathBuf {
    if let Ok(ov) = std::env::var("PURE_REPO")
        && !ov.trim().is_empty()
    {
        return PathBuf::from(ov.trim());
    }
    let home_pure = home.join("pure");
    if home_pure.is_dir() {
        return home_pure;
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(home_pure)
}

fn scan_dir_for_orange(dir: &Path, orange_hex: &str, prefix: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return hits;
    };
    let mut paths: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "__pycache__" || name.starts_with(".backup") || name.starts_with("backup-") {
            continue;
        }
        if !path.is_file() || !should_scan_for_orange(&path) {
            continue;
        }
        if let Ok(txt) = fs::read_to_string(&path)
            && txt.to_ascii_lowercase().contains(orange_hex)
        {
            hits.push(format!("{prefix}{name}"));
        }
    }
    hits
}

/// Builds a `tmux` command pinned to the default workspace server.
/// Why: `pure-hub --doctor` and `--fix` are often invoked from inside an isolated tmux
/// server (e.g., `tmux -L chief` using `chief-tmux.conf`); inheriting `TMUX` or
/// `TMUX_PANE` would inspect, probe, or `source-file ~/.tmux.conf` into the wrong server.
/// Preserves `TMUX_TMPDIR` so both host defaults and isolated test servers resolve cleanly.
fn workspace_tmux_command() -> Command {
    let mut cmd = Command::new("tmux");
    cmd.env_remove("TMUX").env_remove("TMUX_PANE");
    cmd
}

fn run_workspace_tmux(args: &[&str]) -> (i32, String, String) {
    match workspace_tmux_command()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => (
            o.status.code().unwrap_or(1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => {
            let rc = if e.kind() == io::ErrorKind::NotFound {
                127
            } else {
                1
            };
            (rc, String::new(), e.to_string())
        }
    }
}

/// Returns a per-process probe session name matching the `^__` hook-exclusion pattern in `tmux.conf`.
fn probe_session_name(pid: u32) -> String {
    format!("__doctor_probe_{pid}")
}

fn next_tmux_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' && quote == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == quote {
                return Some((&s[..=i], &s[i + 1..]));
            }
            i += 1;
        }
        return None;
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((&s[..end], &s[end..]))
}

/// Extracts the bound key token from a `tmux list-keys` line
/// (`bind-key [-r] [-N <note>] -T <table> [-N <note>] <key> ...`).
/// Why: substring `.contains("MouseDown1Status")` matched `MouseDown1StatusLeft`,
/// silently hiding a missing `MouseDown1Status` binding.
fn parse_bound_key_token(line: &str) -> Option<&str> {
    let (head, mut rest) = next_tmux_token(line)?;
    if head != "bind-key" {
        return None;
    }
    let mut saw_table = false;
    while let Some((tok, next_rest)) = next_tmux_token(rest) {
        rest = next_rest;
        match tok {
            "-r" => continue,
            "-N" => {
                let (_, after_note) = next_tmux_token(rest)?;
                rest = after_note;
            }
            "-T" => {
                let (_, after_table) = next_tmux_token(rest)?;
                rest = after_table;
                saw_table = true;
            }
            _ if saw_table => return Some(tok),
            _ => return None,
        }
    }
    None
}

fn missing_mouse_bindings(keys_root: &str) -> Vec<&'static str> {
    const NEEDED: [&str; 6] = [
        "WheelUpPane",
        "MouseDown1Pane",
        "MouseDrag1Pane",
        "MouseDown1Status",
        "MouseDown1StatusLeft",
        "MouseDown1StatusRight",
    ];
    let bound: std::collections::HashSet<&str> = keys_root
        .lines()
        .filter_map(parse_bound_key_token)
        .collect();
    NEEDED.into_iter().filter(|k| !bound.contains(k)).collect()
}

fn count_non_mouse_root_hotkeys(keys_root: &str) -> usize {
    keys_root
        .lines()
        .filter_map(parse_bound_key_token)
        .filter(|key| !key.contains("Mouse") && !key.contains("Wheel") && !key.contains("Click"))
        .count()
}

#[cfg(unix)]
fn pty_wheel_probe(probe_name: &str) -> Result<String, String> {
    use crate::unix_poll::{POLLIN, PollFd, poll};
    use std::ffi::{CStr, c_char, c_int, c_ulong};
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::process::CommandExt;

    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: c_ulong = 0x5414;
    #[cfg(target_os = "linux")]
    const TIOCSCTTY: c_ulong = 0x540E;
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: c_ulong = 0x8008_7467;
    #[cfg(target_os = "macos")]
    const TIOCSCTTY: c_ulong = 0x2000_7461;

    const O_RDWR: c_int = 2;
    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;
    #[cfg(target_os = "linux")]
    const O_NOCTTY: c_int = 0x100;
    #[cfg(target_os = "linux")]
    const O_CLOEXEC: c_int = 0x80000;
    #[cfg(target_os = "macos")]
    const O_NOCTTY: c_int = 0x20000;
    #[cfg(target_os = "macos")]
    const O_CLOEXEC: c_int = 0x100_0000;

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    unsafe extern "C" {
        fn posix_openpt(flags: c_int) -> c_int;
        fn grantpt(fd: c_int) -> c_int;
        fn unlockpt(fd: c_int) -> c_int;
        fn ptsname(fd: c_int) -> *const c_char;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
        fn setsid() -> c_int;
        fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
        fn read(fd: c_int, buf: *mut std::ffi::c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const std::ffi::c_void, count: usize) -> isize;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = probe_name;
        return Err("unsupported OS".to_string());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let write_all_fd = |fd: RawFd, mut buf: &[u8]| -> io::Result<()> {
            while !buf.is_empty() {
                let n = unsafe { write(fd, buf.as_ptr().cast(), buf.len()) };
                if n > 0 {
                    buf = &buf[n as usize..];
                } else if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short write to pty",
                    ));
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            }
            Ok(())
        };

        // Do not pass O_CLOEXEC to posix_openpt (macOS XNU rejects it with EINVAL);
        // set FD_CLOEXEC immediately after so sibling doctor threads spawning subprocesses
        // never inherit the master fd.
        let master_raw: RawFd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
        if master_raw < 0 {
            return Err("posix_openpt failed".to_string());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let master_fd = master.as_raw_fd();
        if unsafe { fcntl(master_fd, F_SETFD, FD_CLOEXEC) } < 0 {
            return Err("fcntl FD_CLOEXEC failed".to_string());
        }
        if unsafe { grantpt(master_fd) } != 0 || unsafe { unlockpt(master_fd) } != 0 {
            return Err("grantpt/unlockpt failed".to_string());
        }
        let name_ptr = unsafe { ptsname(master_fd) };
        if name_ptr.is_null() {
            return Err("ptsname null".to_string());
        }
        let slave_name = unsafe { CStr::from_ptr(name_ptr) }.to_owned();
        let slave = unsafe { open(slave_name.as_ptr(), O_RDWR | O_NOCTTY | O_CLOEXEC) };
        if slave < 0 {
            return Err("open slave pty failed".to_string());
        }
        let ws = Winsize { ws_row: 20, ws_col: 120, ws_xpixel: 0, ws_ypixel: 0 };
        unsafe { ioctl(master_fd, TIOCSWINSZ, &ws) };

        let slave_in = unsafe { std::fs::File::from_raw_fd(slave) };
        let slave_out = slave_in
            .try_clone()
            .map_err(|e| format!("clone slave: {e}"))?;
        let slave_err = slave_in
            .try_clone()
            .map_err(|e| format!("clone slave err: {e}"))?;

        let exact_probe = format!("={probe_name}");
        let mut child = {
            let mut cmd = workspace_tmux_command();
            cmd.env("TERM", "xterm-256color")
                .args(["attach-session", "-t", &exact_probe])
                .stdin(Stdio::from(slave_in))
                .stdout(Stdio::from(slave_out))
                .stderr(Stdio::from(slave_err));
            unsafe {
                cmd.pre_exec(move || {
                    let _ = setsid();
                    let _ = ioctl(0, TIOCSCTTY, 0 as c_int);
                    let _ = dup2(0, 1);
                    let _ = dup2(0, 2);
                    Ok(())
                });
            }
            // Drop `cmd` immediately after spawn so the parent closes its CLOEXEC copies of
            // the slave PTY fds and receives POLLHUP/EOF as soon as `tmux attach-session` exits.
            cmd.spawn().map_err(|e| format!("spawn tmux attach: {e}"))?
        };

        // Quiesce drain: wait for initial PTY output, then exit once silent for `idle_ms`
        // (hard-capped at `max_ms` so slow CI runners or silent test stubs never hang/miss).
        let drain_quiesce = |max_ms: u64, idle_ms: u64| {
            let hard_end = Instant::now() + Duration::from_millis(max_ms);
            let idle_dur = Duration::from_millis(idle_ms);
            let mut seen_bytes = false;
            let mut last_rx = Instant::now();
            let mut buf = [0u8; 4096];
            loop {
                let now = Instant::now();
                if now >= hard_end {
                    break;
                }
                let target_end = if seen_bytes {
                    let idle_end = last_rx + idle_dur;
                    if now >= idle_end {
                        break;
                    }
                    hard_end.min(idle_end)
                } else {
                    hard_end
                };
                let rem_ms = target_end
                    .saturating_duration_since(now)
                    .as_millis()
                    .clamp(1, 25) as c_int;
                let mut pfd = PollFd { fd: master_fd, events: POLLIN, revents: 0 };
                let rc = unsafe { poll(&mut pfd, 1, rem_ms) };
                if rc > 0 {
                    if (pfd.revents & POLLIN) != 0 {
                        let n = unsafe { read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n > 0 {
                            seen_bytes = true;
                            last_rx = Instant::now();
                        } else if n < 0
                            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                        {
                            continue;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                } else if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
        };

        // Wait up to `wait_ms` for the first ready PTY chunk, then drain any remaining queued
        // bytes non-blockingly so tmux never blocks writing to the PTY.
        let drain_ready = |wait_ms: u64| {
            let end = Instant::now() + Duration::from_millis(wait_ms);
            let mut buf = [0u8; 4096];
            let mut first = true;
            loop {
                let now = Instant::now();
                if now >= end {
                    break;
                }
                let timeout = if first {
                    end.saturating_duration_since(now)
                        .as_millis()
                        .clamp(1, wait_ms as u128) as c_int
                } else {
                    0
                };
                let mut pfd = PollFd { fd: master_fd, events: POLLIN, revents: 0 };
                let rc = unsafe { poll(&mut pfd, 1, timeout) };
                if rc > 0 {
                    if (pfd.revents & POLLIN) != 0 {
                        let n = unsafe { read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n > 0 {
                            first = false;
                        } else if n < 0
                            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                        {
                            continue;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                } else if rc < 0
                    && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                {
                    continue;
                } else {
                    break;
                }
            }
        };

        // Drain initial attach + scrollback render output; break once PTY quiesces for 60ms.
        drain_quiesce(500, 60);
        // Send SGR wheel-up event and poll copy-mode state with a generous 400ms CI ceiling.
        let wheel = b"\x1b[<64;20;10M";
        let probe_res = match write_all_fd(master_fd, wheel) {
            Ok(()) => {
                let target_pane = format!("={probe_name}:.");
                let wheel_start = Instant::now();
                let wheel_end = wheel_start + Duration::from_millis(400);
                let mut wheel_resent = false;
                let pm = loop {
                    drain_ready(15);
                    let (_, out, _) = run_workspace_tmux(&[
                        "display-message",
                        "-t",
                        &target_pane,
                        "-p",
                        "#{pane_in_mode}|#{scroll_position}",
                    ]);
                    let cur = out.trim().to_string();
                    // Wait for non-zero scroll position so we never sample between `copy-mode -e`
                    // and `send-keys -X -N 3 scroll-up` while still preserving a full 400ms ceiling.
                    if let Some(pos) = cur.strip_prefix("1|")
                        && !pos.is_empty()
                        && pos != "0"
                    {
                        break cur;
                    }
                    if Instant::now() >= wheel_end {
                        break cur;
                    }
                    // Slow CI resilience: if tmux still reports `0|` past 150ms, resend wheel once.
                    // Never resend when `1|` is seen so we cannot double-scroll `1|3 -> 1|6`.
                    if !wheel_resent
                        && cur.starts_with("0|")
                        && wheel_start.elapsed() >= Duration::from_millis(150)
                    {
                        let _ = write_all_fd(master_fd, wheel);
                        wheel_resent = true;
                    }
                };
                Ok(pm)
            }
            Err(e) => Err(format!("write wheel: {e}")),
        };
        // Clean exit copy-mode + detach, with hard timeout so doctor can never hang.
        let quit = b"q\x02d";
        let _ = write_all_fd(master_fd, quit);
        drain_quiesce(80, 12);
        if matches!(child.try_wait(), Ok(None)) {
            let _ = run_workspace_tmux(&["detach-client", "-s", &exact_probe]);
        }
        drop(master);
        let wait_end = Instant::now() + Duration::from_millis(500);
        while Instant::now() < wait_end {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            let _ = child.wait();
        }
        probe_res
    }
}

pub fn doctor_fix() {
    let home = home_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in [
            ".config/debian/tmux-hub",
            ".config/debian/tmux-ai-engine.py",
            ".config/debian/tmux-mcp.py",
            ".config/debian/chief-core",
            ".config/debian/chief-portal",
            ".local/bin/chief",
            ".local/bin/chief-watch",
            ".local/bin/pure-hub",
        ] {
            let p = home.join(rel);
            if let Ok(meta) = fs::metadata(&p) {
                let mut perms = meta.permissions();
                perms.set_mode(perms.mode() | 0o111);
                let _ = fs::set_permissions(&p, perms);
            }
        }
    }
    if which("tmux").is_some() && run_workspace_tmux(&["info"]).0 == 0 {
        let conf = home.join(".tmux.conf").to_string_lossy().into_owned();
        let _ = run_workspace_tmux(&["source-file", &conf]);
        let _ = run_workspace_tmux(&["set", "-g", "mouse", "off", ";", "set", "-g", "mouse", "on"]);
        let (_, clients, _) = run_workspace_tmux(&["list-clients", "-F", "#{client_name}"]);
        for cname in clients.lines() {
            let c = cname.trim();
            if !c.is_empty() {
                let _ = run_workspace_tmux(&["refresh-client", "-S", "-t", c]);
            }
        }
    }
}

fn check_native_or_bash(results: &mut Vec<Check>, group: &'static str, label: &str, path: &Path, ok_native: &str, ok_script: &str) {
    if is_executable(path) {
        if is_native_bin(path) {
            push(results, group, Level::Pass, label, ok_native);
        } else {
            let ps = path.to_string_lossy().into_owned();
            let (rc, out, err) = run_cmd("bash", &["-n", &ps]);
            if rc == 0 {
                push(results, group, Level::Pass, label, ok_script);
            } else {
                let msg = if !err.trim().is_empty() { err } else { out };
                push(results, group, Level::Fail, label, truncate_chars(msg.trim(), 42));
            }
        }
    } else {
        push(results, group, Level::Fail, label, "missing or not executable");
    }
}

fn check_native_or_py_timer(
    results: &mut Vec<Check>,
    group: &'static str,
    label: &str,
    bin: &Path,
    svc: &Path,
    tmr: &Path,
    timer_name: &str,
) {
    let is_macos = cfg!(target_os = "macos");
    let have_units = is_macos || (svc.is_file() && tmr.is_file());
    if !is_executable(bin) || !have_units {
        push(results, group, Level::Fail, label, "missing binary or unit file(s)");
        return;
    }
    let native = is_native_bin(bin);
    if !native {
        let bs = bin.to_string_lossy().into_owned();
        let code = format!("import ast; ast.parse(open({bs:?}, encoding='utf-8').read())");
        let (rc, _, err) = run_cmd("python3", &["-c", &code]);
        if rc != 0 {
            push(results, group, Level::Fail, label, format!("syntax error: {}", truncate_chars(err.trim(), 36)));
            return;
        }
    }
    if is_macos {
        push(
            results,
            group,
            Level::Pass,
            label,
            if native { "executable (native, no systemd)" } else { "executable + syntax ok (no systemd)" },
        );
    } else if which("systemctl").is_some() {
        let (rc, out, _) = run_cmd("systemctl", &["--user", "is-enabled", timer_name]);
        if rc == 0 && out.trim() == "enabled" {
            push(
                results,
                group,
                Level::Pass,
                label,
                if native { "executable (native) + timer enabled" } else { "executable + timer enabled" },
            );
        } else {
            let st = out.trim();
            let det = if st.is_empty() { format!("timer=rc={rc}") } else { format!("timer={st}") };
            push(results, group, Level::Fail, label, det);
        }
    } else {
        push(results, group, Level::Warn, label, "executable + units (no systemctl)");
    }
}

/// Scans all `/proc/<pid>/exe` symlinks under `bin_dir` (e.g. `~/.local/bin/`) for unlinked binaries.
/// Why: a fixed allowlist missed live deleted binaries such as `agy` or `pure-watch`.
fn check_running_exe_deleted(proc_dir: &Path, bin_dir: &Path) -> (Level, String) {
    let Ok(entries) = fs::read_dir(proc_dir) else {
        return (Level::Warn, format!("unreadable ({})", proc_dir.display()));
    };
    let prefix = bin_dir.to_string_lossy();
    let prefix_slash = if prefix.ends_with('/') {
        prefix.into_owned()
    } else {
        format!("{prefix}/")
    };
    let mut stale = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else {
            continue;
        };
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(target) = fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let t_str = target.to_string_lossy();
        let Some(stripped) = t_str.strip_suffix(" (deleted)") else {
            continue;
        };
        if stripped.starts_with(&prefix_slash)
            && let Some(base) = Path::new(stripped).file_name().and_then(|s| s.to_str())
        {
            stale.push(format!("{base}(pid={pid})"));
        }
    }
    stale.sort();
    if stale.is_empty() {
        (Level::Pass, "no running deleted binaries".to_string())
    } else {
        (
            Level::Warn,
            format!("restart needed (deleted exe): {}", stale.join(", ")),
        )
    }
}

struct TmuxRoSnapshot {
    mouse: String,
    tf_init: String,
    tf_all: String,
    default_clients: String,
    chief_clients: String,
    keys_root: String,
    pos: String,
    fmt0: String,
    fmt0_exp: String,
    rc_cp: i32,
    cp_keys: String,
}

fn collect_tools_and_scripts(home: &Path, self_path: &Path) -> Vec<Check> {
    let mut results = Vec::new();
    // 1. Core tools
    let tools: &[(&str, &[&str], bool)] = &[
        ("tmux", &["tmux"], true),
        ("python3", &["python3"], true),
        ("fzf", &["fzf"], true),
        ("fd", &["fd", "fdfind"], false),
        ("bat", &["bat", "batcat"], false),
        ("rg", &["rg"], false),
        ("htop", &["htop"], false),
        ("nvim", &["nvim"], false),
    ];
    for (label, alts, req) in tools {
        if let Some(found) = alts.iter().find(|a| which(a).is_some()) {
            if *label == "tmux" {
                let (_, out, _) = run_workspace_tmux(&["-V"]);
                let ver = out.trim();
                push(&mut results, "Tools", Level::Pass, "tmux core", if ver.is_empty() { "installed" } else { ver });
            } else {
                push(&mut results, "Tools", Level::Pass, *label, *found);
            }
        } else {
            push(&mut results, "Tools", if *req { Level::Fail } else { Level::Warn }, *label, "not found");
        }
    }

    // 2. Scripts & binary
    check_native_or_bash(&mut results, "Scripts", "tmux-hub syntax", self_path, "executable (native)", "bash -n ok");
    let cw = home.join(".local/bin/chief-watch");
    push(
        &mut results,
        "Scripts",
        if is_executable(&cw) { Level::Pass } else { Level::Warn },
        "chief-watch",
        if is_executable(&cw) { "executable" } else { "missing +x" },
    );
    results
}

fn collect_tmux_ro_snapshot() -> TmuxRoSnapshot {
    std::thread::scope(|s| {
        let h_mouse = s.spawn(|| {
            run_workspace_tmux(&["show-options", "-gqv", "mouse"])
                .1
                .trim()
                .to_string()
        });
        let h_tf = s.spawn(|| {
            let tf_init = run_workspace_tmux(&["show-options", "-gqv", "@sys_tf_init"])
                .1
                .trim()
                .to_string();
            let tf_all = run_workspace_tmux(&["show-options", "-gs", "terminal-features"]).1;
            (tf_init, tf_all)
        });
        let h_clients = s.spawn(|| {
            let client_fmt = "#{client_name}|#{client_termname}|#{client_termfeatures}|#{client_flags}";
            let default_clients = run_workspace_tmux(&["list-clients", "-F", client_fmt]).1;
            let chief_clients = if default_clients.trim().is_empty() {
                run_workspace_tmux(&["-L", "chief", "list-clients", "-F", client_fmt]).1
            } else {
                String::new()
            };
            (default_clients, chief_clients)
        });
        let h_keys = s.spawn(|| run_workspace_tmux(&["list-keys", "-T", "root"]).1);
        let h_pos_fmt0 = s.spawn(|| {
            let pos = run_workspace_tmux(&["show-options", "-gqv", "status-position"])
                .1
                .trim()
                .to_string();
            let fmt0 = run_workspace_tmux(&["show-options", "-gqv", "status-format[0]"]).1;
            (pos, fmt0)
        });
        let h_fmt0_exp = s.spawn(|| {
            run_workspace_tmux(&["display-message", "-p", "#{T:status-format[0]}"]).1
        });
        let h_cp = s.spawn(|| {
            let (rc, out, _) = run_workspace_tmux(&["list-keys", "-T", "chief-popup"]);
            (rc, out)
        });

        let (tf_init, tf_all) = h_tf.join().expect("tmux terminal-features query panicked");
        let (default_clients, chief_clients) =
            h_clients.join().expect("tmux list-clients query panicked");
        let (pos, fmt0) = h_pos_fmt0.join().expect("tmux bar options query panicked");
        let (rc_cp, cp_keys) = h_cp.join().expect("tmux chief-popup query panicked");
        TmuxRoSnapshot {
            mouse: h_mouse.join().expect("tmux mouse query panicked"),
            tf_init,
            tf_all,
            default_clients,
            chief_clients,
            keys_root: h_keys.join().expect("tmux root keys query panicked"),
            pos,
            fmt0,
            fmt0_exp: h_fmt0_exp.join().expect("tmux status-format expand query panicked"),
            rc_cp,
            cp_keys,
        }
    })
}

fn run_pty_wheel_check() -> Check {
    let probe = probe_session_name(std::process::id());
    let exact_probe = format!("={probe}");
    let existing = run_workspace_tmux(&["list-sessions", "-F", "#{session_name}"]).1;
    if existing.lines().any(|l| l == probe) {
        let _ = run_workspace_tmux(&["kill-session", "-t", &exact_probe]);
    }
    if run_workspace_tmux(&[
        "new-session",
        "-d",
        "-s",
        &probe,
        "i=1; while [ $i -le 40 ]; do echo $i; i=$((i+1)); done; sleep 15",
    ])
    .0 == 0
    {
        let check = match pty_wheel_probe(&probe) {
            Ok(pm) => {
                let ok = pm.starts_with("1|");
                Check {
                    group: "Mouse",
                    level: if ok { Level::Pass } else { Level::Fail },
                    label: "PTY wheel probe".to_string(),
                    detail: if ok {
                        format!("copy-mode ({pm})")
                    } else {
                        format!("failed ({pm})")
                    },
                }
            }
            Err(e) => Check {
                group: "Mouse",
                level: Level::Fail,
                label: "PTY wheel probe".to_string(),
                detail: truncate_chars(&e, 40),
            },
        };
        let _ = run_workspace_tmux(&["kill-session", "-t", &exact_probe]);
        check
    } else {
        Check {
            group: "Mouse",
            level: Level::Fail,
            label: "PTY wheel probe".to_string(),
            detail: "failed to create probe session".to_string(),
        }
    }
}

fn collect_tmux_checks(home: &Path, self_path: &Path) -> Vec<Check> {
    let mut results = Vec::new();
    // 3. Live workspace tmux server, mouse, bindings & PTY probe (isolated from inherited TMUX/-L chief)
    if run_workspace_tmux(&["info"]).0 != 0 {
        push(&mut results, "Mouse", Level::Warn, "tmux server", "offline");
        return results;
    }

    // Phase 1: run read-only workspace tmux queries + orange scan concurrently, strictly before
    // `pty_wheel_probe` attaches a temporary client (and fires `client-attached`).
    let (ro, orange_hits) = std::thread::scope(|s| {
        let h_orange = s.spawn(|| {
            let orange_hex = ["#fab", "387"].concat();
            let pure_repo = resolve_pure_repo(home);
            let mut hits = scan_dir_for_orange(&home.join(".config/debian"), &orange_hex, "");
            hits.extend(scan_dir_for_orange(
                &pure_repo.join("coo/debian"),
                &orange_hex,
                "pure/coo/debian/",
            ));
            hits
        });
        let ro = collect_tmux_ro_snapshot();
        (ro, h_orange.join().expect("orange scan thread panicked"))
    });

    // Phase 2: measure `--status` latency alongside `run_pty_wheel_check()` after the initial
    // read-only tmux burst settles so latency stays uncontended without adding wall time.
    let ((rc_st, ms), wheel_check) = std::thread::scope(|s| {
        let h_status = s.spawn(|| {
            let t0 = Instant::now();
            let (rc_st, _, _) = run_cmd(
                &self_path.to_string_lossy(),
                &["--status", &home.to_string_lossy(), "190"],
            );
            (rc_st, t0.elapsed().as_millis())
        });
        let wheel_check = run_pty_wheel_check();
        (
            h_status.join().expect("status latency thread panicked"),
            wheel_check,
        )
    });

    push(
        &mut results,
        "Mouse",
        if ro.mouse == "on" { Level::Pass } else { Level::Fail },
        "global mouse",
        format!("mouse={}", if ro.mouse.is_empty() { "off" } else { &ro.mouse }),
    );

    let tf_cnt = ro.tf_all.lines().filter(|l| !l.trim().is_empty()).count();
    push(
        &mut results,
        "Mouse",
        if tf_cnt <= 14 { Level::Pass } else { Level::Warn },
        "terminal-features",
        format!("{tf_cnt} rules (guard={})", if ro.tf_init.is_empty() { "0" } else { &ro.tf_init }),
    );

    let (clients, client_src) = select_tmux_clients(&ro.default_clients, &ro.chief_clients);
    if !clients.trim().is_empty() {
        for ln in clients.lines() {
            let parts: Vec<&str> = ln.split('|').collect();
            if parts.len() >= 3 {
                let has_m = parts[2].split(',').any(|f| f == "mouse");
                push(
                    &mut results,
                    "Mouse",
                    if has_m { Level::Pass } else { Level::Fail },
                    format!("client {}{client_src}", parts[0]),
                    format!("{} ({})", parts[1], if has_m { "mouse" } else { "no-mouse" }),
                );
            }
        }
    } else {
        push(&mut results, "Mouse", Level::Warn, "clients", "no attached client");
    }

    let missing = missing_mouse_bindings(&ro.keys_root);
    push(
        &mut results,
        "Mouse",
        if missing.is_empty() { Level::Pass } else { Level::Fail },
        "mouse bindings",
        if missing.is_empty() {
            "all 6 core bindings ok".to_string()
        } else {
            format!("missing: {}", missing.join(", "))
        },
    );

    push(
        &mut results,
        "Bar",
        if ro.pos == "top" { Level::Pass } else { Level::Fail },
        "status-position",
        format!("status-position={}", if ro.pos.is_empty() { "unset" } else { &ro.pos }),
    );

    let no_tab_x = !ro.fmt0.contains('×') && !ro.fmt0.contains("close_");
    let cleaned_exp = strip_tmux_styles(&ro.fmt0_exp);
    let no_fmt_leak = !cleaned_exp.contains("bg=#");
    push(
        &mut results,
        "Bar",
        if no_tab_x && no_fmt_leak { Level::Pass } else { Level::Fail },
        "minimal tab format",
        if no_tab_x && no_fmt_leak { "no tab X, clean expand" } else { "format leak or tab X found" },
    );

    push(
        &mut results,
        "Theme",
        if orange_hits.is_empty() { Level::Pass } else { Level::Fail },
        "Catppuccin cold",
        if orange_hits.is_empty() {
            "zero orange".to_string()
        } else {
            format!("orange in: {}", orange_hits.join(", "))
        },
    );

    let non_mouse_root = count_non_mouse_root_hotkeys(&ro.keys_root);
    push(
        &mut results,
        "Keys",
        if non_mouse_root == 16 { Level::Pass } else { Level::Fail },
        "root hotkeys",
        format!("{non_mouse_root} bindings (expected 16)"),
    );

    let cp_cnt = if ro.rc_cp == 0 {
        ro.cp_keys.lines().filter(|l| !l.trim().is_empty()).count()
    } else {
        0
    };
    push(
        &mut results,
        "Keys",
        if cp_cnt > 0 { Level::Pass } else { Level::Fail },
        "chief-popup table",
        if cp_cnt > 0 { format!("{cp_cnt} bindings active") } else { "missing chief-popup table".to_string() },
    );

    push(
        &mut results,
        "Bar",
        if rc_st == 0 && ms < 250 { Level::Pass } else { Level::Warn },
        "--status latency",
        format!("{ms}ms"),
    );

    results.push(wheel_check);
    results
}

fn collect_plugins_sync_and_rules(home: &Path) -> Vec<Check> {
    let mut results = Vec::new();
    // 4. Plugins & auto-save snapshot
    let pdir = home.join(".tmux/plugins");
    for pl in ["tpm", "tmux-resurrect", "tmux-continuum"] {
        let ok = pdir.join(pl).is_dir();
        push(&mut results, "Plugins", if ok { Level::Pass } else { Level::Warn }, pl, if ok { "installed" } else { "missing" });
    }
    let last_snap = home.join(".local/share/tmux/resurrect/last");
    if let Ok(meta) = fs::metadata(&last_snap)
        && let Ok(mtime) = meta.modified()
    {
        let age_m = SystemTime::now().duration_since(mtime).map_or(0, |d| d.as_secs() / 60);
        push(&mut results, "Backup", Level::Pass, "resurrect snapshot", format!("{age_m}m ago"));
    } else {
        push(&mut results, "Backup", Level::Warn, "resurrect snapshot", "none yet (auto-saves every 15m)");
    }

    // 5. ~/pure sync check (compare only entries tracked in ~/pure/coo/debian so local overlays stay clean)
    let pure_repo = resolve_pure_repo(home);
    let pure_deb = pure_repo.join("coo/debian");
    if pure_deb.is_dir() {
        let local_deb = home.join(".config/debian");
        let user_systemd = home.join(".config/systemd/user");
        let mut drifted = Vec::new();
        if let Ok(entries) = fs::read_dir(&pure_deb) {
            let mut names: Vec<String> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                let Some(dst) = resolve_pure_sync_dest(&name, &local_deb, &user_systemd) else {
                    continue;
                };
                let src = pure_deb.join(&name);
                if !paths_match(&dst, &src) {
                    drifted.push(name);
                }
            }
        }
        push(
            &mut results,
            "Sync",
            if drifted.is_empty() { Level::Pass } else { Level::Warn },
            "~/pure sync",
            if drifted.is_empty() {
                "identical".to_string()
            } else {
                format!("diff detected: {}", drifted.join(", "))
            },
        );
    }

    // 6. Global agent rules SSOT check
    let rules_master = fs::canonicalize(pure_repo.join("coo/gemini/plugins/syuan-core/rules/AGENTS.md")).ok();
    let rule_targets = [
        ("gemini", home.join(".gemini/config/plugins/syuan-core/rules/AGENTS.md")),
        ("claude", home.join(".claude/CLAUDE.md")),
        ("home", home.join("CLAUDE.md")),
        ("codex", home.join(".codex/AGENTS.md")),
    ];
    let mut bad_rules = Vec::new();
    match rules_master {
        Some(ref master) if master.is_file() => {
            for (lbl, path) in &rule_targets {
                let is_link = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
                let real = fs::canonicalize(path).ok();
                if !is_link || real.as_ref() != Some(master) {
                    bad_rules.push(*lbl);
                }
            }
        }
        _ => bad_rules.push("master-missing"),
    }
    if fs::symlink_metadata(home.join(".gemini/GEMINI.md")).is_ok() {
        bad_rules.push("GEMINI.md-dup");
    }
    push(
        &mut results,
        "Rules",
        if bad_rules.is_empty() { Level::Pass } else { Level::Fail },
        "global agent rules",
        if bad_rules.is_empty() {
            format!("{}/{} linked to ~/pure", rule_targets.len(), rule_targets.len())
        } else {
            format!("drift: {}", bad_rules.join(", "))
        },
    );
    let (budget_lvl, budget_detail) = check_rules_byte_budget(
        &home.join(".gemini/config/plugins/syuan-core/rules"),
        RULES_BUDGET_BYTES,
    );
    push(&mut results, "Rules", budget_lvl, "rules byte budget", budget_detail);
    results
}

fn collect_chief_checks(home: &Path, is_macos: bool) -> Vec<Check> {
    let mut results = Vec::new();
    // 7. Isolated Chief of Staff supervisor
    let chief_conf = home.join(".config/debian/chief-tmux.conf");
    push(&mut results, "Chief", if chief_conf.is_file() { Level::Pass } else { Level::Fail }, "chief-tmux.conf", if chief_conf.is_file() { "present" } else { "missing" });
    check_native_or_bash(&mut results, "Chief", "chief-core", &home.join(".config/debian/chief-core"), "executable (native)", "executable + bash -n ok");
    let cp_local = home.join(".local/bin/chief-portal");
    let chief_portal = if is_executable(&cp_local) { cp_local } else { home.join(".config/debian/chief-portal") };
    check_native_or_bash(&mut results, "Chief", "chief-portal", &chief_portal, "executable (native)", "executable + bash -n ok");

    if is_macos {
        let la_dir = home.join("Library/LaunchAgents");
        for label in ["com.pure.chief-discord", "com.pure.tmux-fleet-patrol", "com.pure.chief-proactive"] {
            let p = la_dir.join(format!("{label}.plist"));
            push(&mut results, "Launchd", if p.is_file() { Level::Pass } else { Level::Warn }, label, if p.is_file() { "plist present" } else { "missing (run ./launch.sh --dotfiles)" });
        }
        push(&mut results, "Chief", Level::Pass, "chief-core.service", "macOS: N/A (systemd-only)");
        push(&mut results, "Chief", Level::Pass, "chief-watchdog", "macOS: N/A (systemd-only)");
    } else {
        let sys_chief_unit = Path::new("/etc/systemd/system/chief-core.service");
        let legacy_user_unit = home.join(".config/systemd/user/chief-core.service");
        if legacy_user_unit.exists() {
            push(&mut results, "Chief", Level::Fail, "chief-core.service", "duplicate legacy user unit present");
        } else if !sys_chief_unit.is_file() {
            push(&mut results, "Chief", Level::Fail, "chief-core.service", "PID 1 unit missing");
        } else if which("systemctl").is_some() {
            let (rc_en, out_en, _) = run_cmd("systemctl", &["is-enabled", "chief-core.service"]);
            let (_, out_sh, _) = run_cmd("systemctl", &["show", "chief-core.service", "-p", "OOMScoreAdjust", "-p", "StartLimitIntervalUSec"]);
            let en_ok = rc_en == 0 && out_en.trim() == "enabled";
            let oom_ok = out_sh.contains("OOMScoreAdjust=-900");
            let sl_ok = out_sh.contains("StartLimitIntervalUSec=0");
            if en_ok && oom_ok && sl_ok {
                push(&mut results, "Chief", Level::Pass, "chief-core.service", "PID 1 enabled · OOM=-900 · no start-limit");
            } else {
                let mut bad = Vec::new();
                if !en_ok {
                    bad.push(format!("state={}", if out_en.trim().is_empty() { format!("rc={rc_en}") } else { out_en.trim().to_string() }));
                }
                if !oom_ok { bad.push("OOM!=-900".to_string()); }
                if !sl_ok { bad.push("StartLimit!=0".to_string()); }
                push(&mut results, "Chief", Level::Fail, "chief-core.service", bad.join(", "));
            }
        } else {
            push(&mut results, "Chief", Level::Warn, "chief-core.service", "unit present (no systemctl)");
        }

        let wd_bin = Path::new("/usr/local/sbin/chief-watchdog");
        let wd_svc = Path::new("/etc/systemd/system/chief-watchdog.service");
        let wd_tmr = Path::new("/etc/systemd/system/chief-watchdog.timer");
        if is_executable(wd_bin) && wd_svc.is_file() && wd_tmr.is_file() {
            check_native_or_bash(
                &mut results,
                "Chief",
                "chief-watchdog",
                wd_bin,
                "installed (native) + 60s timer present",
                "installed + 60s timer present",
            );
        } else {
            push(&mut results, "Chief", Level::Fail, "chief-watchdog", "missing /usr/local/sbin/chief-watchdog or timer");
        }
    }

    let chief_bin = home.join(".local/bin/chief");
    push(
        &mut results,
        "Chief",
        if is_executable(&chief_bin) { Level::Pass } else { Level::Warn },
        "chief launcher",
        if is_executable(&chief_bin) { "executable" } else { "missing +x" },
    );
    results
}

fn collect_models_and_pure_checks(home: &Path, is_macos: bool) -> Vec<Check> {
    let mut results = Vec::new();
    // 8. Model watch radar
    let mw_local = home.join(".local/bin/agy-model-watch");
    let mw_bin = if is_executable(&mw_local) { mw_local } else { home.join(".config/debian/agy-model-watch") };
    if is_executable(&mw_bin) {
        if is_native_bin(&mw_bin) {
            push(&mut results, "Models", Level::Pass, "agy-model-watch", "executable (native)");
        } else {
            let bs = mw_bin.to_string_lossy().into_owned();
            let code = format!("import ast; ast.parse(open({bs:?}, encoding='utf-8').read())");
            let (rc, _, err) = run_cmd("python3", &["-c", &code]);
            push(
                &mut results,
                "Models",
                if rc == 0 { Level::Pass } else { Level::Fail },
                "agy-model-watch",
                if rc == 0 { "executable + syntax ok".to_string() } else { format!("syntax error: {}", truncate_chars(err.trim(), 36)) },
            );
        }
    } else {
        push(&mut results, "Models", Level::Fail, "agy-model-watch", "missing or not executable");
    }

    let mw_svc = home.join(".config/systemd/user/agy-model-watch.service");
    let mw_tmr = home.join(".config/systemd/user/agy-model-watch.timer");
    if is_macos {
        push(&mut results, "Models", Level::Pass, "model-watch timer", "macOS: N/A (systemd-only)");
    } else if mw_svc.is_file() && mw_tmr.is_file() {
        if which("systemctl").is_some() {
            let (rc, out, _) = run_cmd("systemctl", &["--user", "is-enabled", "agy-model-watch.timer"]);
            if rc == 0 && out.trim() == "enabled" {
                push(&mut results, "Models", Level::Pass, "model-watch timer", "daily timer enabled");
            } else {
                push(&mut results, "Models", Level::Fail, "model-watch timer", format!("state={}", if out.trim().is_empty() { format!("rc={rc}") } else { out.trim().to_string() }));
            }
        } else {
            push(&mut results, "Models", Level::Warn, "model-watch timer", "units present (no systemctl)");
        }
    } else {
        push(&mut results, "Models", Level::Fail, "model-watch timer", "unit file(s) missing");
    }

    // 9. Unified Pure control-plane CLI & context backup
    let pure_bin = home.join(".local/bin/pure");
    if is_executable(&pure_bin) {
        if is_native_bin(&pure_bin) {
            push(&mut results, "Pure", Level::Pass, "pure CLI", "executable (native)");
        } else {
            let bs = pure_bin.to_string_lossy().into_owned();
            let code = format!("import ast; ast.parse(open({bs:?}, encoding='utf-8').read())");
            let (rc, _, err) = run_cmd("python3", &["-c", &code]);
            push(
                &mut results,
                "Pure",
                if rc == 0 { Level::Pass } else { Level::Fail },
                "pure CLI",
                if rc == 0 { "executable + syntax ok".to_string() } else { format!("syntax error: {}", truncate_chars(err.trim(), 36)) },
            );
        }
    } else {
        push(&mut results, "Pure", Level::Fail, "pure CLI", "missing or not executable");
    }

    check_native_or_py_timer(
        &mut results,
        "Backup",
        "chief-context-backup",
        &home.join(".local/bin/chief-context-backup"),
        &home.join(".config/systemd/user/chief-context-backup.service"),
        &home.join(".config/systemd/user/chief-context-backup.timer"),
        "chief-context-backup.timer",
    );

    let cac_local = home.join(".local/bin/chief-auto-compact");
    let cac_bin = if is_executable(&cac_local) { cac_local } else { home.join(".config/debian/chief-auto-compact") };
    check_native_or_py_timer(
        &mut results,
        "Backup",
        "chief-auto-compact",
        &cac_bin,
        &home.join(".config/systemd/user/chief-auto-compact.service"),
        &home.join(".config/systemd/user/chief-auto-compact.timer"),
        "chief-auto-compact.timer",
    );

    if !is_macos {
        let (exe_lvl, exe_det) = check_running_exe_deleted(
            Path::new("/proc"),
            &home.join(".local/bin"),
        );
        push(&mut results, "Pure", exe_lvl, "running exe fresh", exe_det);
    }
    results
}

fn collect_doctor_checks(home: &Path, self_path: &Path, is_macos: bool) -> Vec<Check> {
    let (tools_scripts, tmux_checks, plugins_sync_rules, chief_checks, models_pure) =
        std::thread::scope(|s| {
            let h_tools = s.spawn(|| collect_tools_and_scripts(home, self_path));
            let h_plugins = s.spawn(|| collect_plugins_sync_and_rules(home));
            let h_chief = s.spawn(|| collect_chief_checks(home, is_macos));
            let h_models = s.spawn(|| collect_models_and_pure_checks(home, is_macos));
            let tmux = collect_tmux_checks(home, self_path);
            (
                h_tools.join().expect("tools/scripts doctor thread panicked"),
                tmux,
                h_plugins.join().expect("plugins/sync/rules doctor thread panicked"),
                h_chief.join().expect("chief doctor thread panicked"),
                h_models.join().expect("models/pure doctor thread panicked"),
            )
        });

    let mut results = Vec::with_capacity(
        tools_scripts.len()
            + tmux_checks.len()
            + plugins_sync_rules.len()
            + chief_checks.len()
            + models_pure.len(),
    );
    results.extend(tools_scripts);
    results.extend(tmux_checks);
    results.extend(plugins_sync_rules);
    results.extend(chief_checks);
    results.extend(models_pure);
    results
}

pub fn doctor_run(is_check: bool) -> i32 {
    let home = home_dir();
    let self_path = self_exe_path();
    let is_macos = cfg!(target_os = "macos");
    let results = collect_doctor_checks(&home, &self_path, is_macos);

    let fails = results.iter().filter(|r| r.level == Level::Fail).count();
    let warns = results.iter().filter(|r| r.level == Level::Warn).count();
    let passes = results.iter().filter(|r| r.level == Level::Pass).count();

    if is_check {
        for r in &results {
            let tag = match r.level {
                Level::Pass => "[OK]",
                Level::Warn => "[WARN]",
                Level::Fail => "[FAIL]",
            };
            println!("{tag:6} [{}] {}: {}", r.group, r.label, r.detail);
        }
        println!("SUMMARY pass={passes} warn={warns} fail={fails}");
        return i32::from(fails > 0);
    }

    let w = 76usize;
    let title_bar = "\x1b[48;2;36;94;219m\x1b[38;2;255;255;255m\x1b[1m";
    println!();
    println!("  {title_bar}{}{C_RESET}", pad_dw(" ✦ tmux System Doctor", w - 1));
    let sum_col = if fails > 0 { C_RED } else if warns > 0 { C_YELLOW } else { C_GREEN };
    println!("  {sum_col}{C_BOLD}  Result: {passes} pass · {warns} warn · {fails} fail{C_RESET}\n");
    println!("  {C_BLUE}┌{}┐{C_RESET}", "─".repeat(w));
    for r in &results {
        let icon = match r.level {
            Level::Pass => format!("{C_GREEN}✦ PASS{C_RESET}"),
            Level::Warn => format!("{C_YELLOW}! WARN{C_RESET}"),
            Level::Fail => format!("{C_RED}✗ FAIL{C_RESET}"),
        };
        let mut line = format!(
            "{icon}  {C_SKY}{}{C_RESET} {} {C_DIM}{}{C_RESET}",
            pad_dw(r.group, 7),
            pad_dw(&r.label, 21),
            r.detail
        );
        let dw = display_width(&line);
        if dw > w - 2 {
            let over = dw - (w - 2);
            let keep = r.detail.chars().count().saturating_sub(over + 1);
            let det_cut = if keep > 0 {
                format!("{}…", r.detail.chars().take(keep).collect::<String>())
            } else {
                r.detail.clone()
            };
            line = format!(
                "{icon}  {C_SKY}{}{C_RESET} {} {C_DIM}{det_cut}{C_RESET}",
                pad_dw(r.group, 7),
                pad_dw(&r.label, 21)
            );
        }
        println!("  {C_BLUE}│{C_RESET} {} {C_BLUE}│{C_RESET}", pad_dw(&line, w - 2));
    }
    println!("  {C_BLUE}└{}┘{C_RESET}", "─".repeat(w));
    println!("\n  {C_SKY}[r]{C_RESET} Fix & reload mouse/config   {C_DIM}[q/Esc] Close{C_RESET}");
    i32::from(fails > 0)
}

fn strip_tmux_styles(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '#' && chars.peek() == Some(&'[') {
            chars.next();
            for inner in chars.by_ref() {
                if inner == ']' {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

pub fn cmd_doctor(sub: &str) -> i32 {
    match sub {
        "--check" | "-c" => doctor_run(true),
        "--fix" | "-f" => {
            doctor_fix();
            doctor_run(true)
        }
        _ => {
            if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                return doctor_run(false);
            }
            loop {
                print!("\x1b[2J\x1b[H");
                let _ = doctor_run(false);
                let _ = std::io::stdout().flush();
                match read_key_safe().as_deref() {
                    Some("r") | Some("R") => doctor_fix(),
                    Some("q") | Some("Q") | Some("ESC") | None => return 0,
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orange_scan_catches_configs_and_skips_docs_and_tests() {
        let dir = std::env::temp_dir().join(format!("pure-hub-orange-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let needle = ["#fab", "387"].concat();
        fs::write(dir.join("theme.conf"), format!("fg={needle}\n")).unwrap();
        fs::write(dir.join("notes.md"), format!("avoid {needle}\n")).unwrap();
        fs::write(dir.join("foo_selftest.py"), format!("x = '{needle}'\n")).unwrap();
        fs::write(dir.join("clean.conf"), "fg=#cba6f7\n").unwrap();

        let hits = scan_dir_for_orange(&dir, &needle, "deb/");
        assert_eq!(hits, vec!["deb/theme.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_byte_budget_reports_pass_and_warn_with_top3() {
        let dir = std::env::temp_dir().join(format!("pure-hub-rules-budget-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("AGENTS.md"), vec![b'a'; 100]).unwrap();
        fs::write(dir.join("OWNER.local.md"), vec![b'b'; 200]).unwrap();
        fs::write(dir.join("ignored.lock"), vec![b'z'; 50_000]).unwrap();

        let (lvl_ok, det_ok) = check_rules_byte_budget(&dir, 500);
        assert_eq!(lvl_ok as u8, Level::Pass as u8);
        assert!(det_ok.contains("300 B"), "det={det_ok}");
        assert!(det_ok.contains("2 files"), "det={det_ok}");

        fs::write(dir.join("BIG.local.md"), vec![b'c'; 300]).unwrap();
        fs::write(dir.join("TINY.local.md"), vec![b'd'; 10]).unwrap();
        let (lvl_warn, det_warn) = check_rules_byte_budget(&dir, 500);
        assert_eq!(lvl_warn as u8, Level::Warn as u8);
        assert!(det_warn.contains("610 B"), "det={det_warn}");
        assert!(det_warn.contains("BIG.local.md (300 B)"), "det={det_warn}");
        assert!(det_warn.contains("OWNER.local.md (200 B)"), "det={det_warn}");
        assert!(det_warn.contains("AGENTS.md (100 B)"), "det={det_warn}");
        assert!(!det_warn.contains("TINY.local.md"), "det={det_warn}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn select_tmux_clients_falls_back_to_chief_socket() {
        let (out1, src1) = select_tmux_clients("/dev/pts/1|xterm|mouse|attached\n", "/dev/pts/2|xterm|mouse|attached\n");
        assert!(out1.contains("/dev/pts/1"));
        assert_eq!(src1, "");

        let (out2, src2) = select_tmux_clients("\n", "/dev/pts/2|tmux-256color|mouse|attached\n");
        assert!(out2.contains("/dev/pts/2"));
        assert_eq!(src2, " (-L chief)");

        let (out3, src3) = select_tmux_clients("   ", "");
        assert_eq!(out3, "");
        assert_eq!(src3, "");
    }

    #[test]
    fn resolve_pure_sync_dest_routes_units_and_skips_templates() {
        let deb = Path::new("/h/.config/debian");
        let usr = Path::new("/h/.config/systemd/user");
        assert_eq!(resolve_pure_sync_dest("foo.service", deb, usr), Some(usr.join("foo.service")));
        assert_eq!(resolve_pure_sync_dest("foo.timer", deb, usr), Some(usr.join("foo.timer")));
        assert_eq!(resolve_pure_sync_dest("foo.path", deb, usr), Some(usr.join("foo.path")));
        assert_eq!(resolve_pure_sync_dest("tmux.conf", deb, usr), Some(deb.join("tmux.conf")));
        assert_eq!(resolve_pure_sync_dest("chief-core.system.service", deb, usr), None);
        assert_eq!(resolve_pure_sync_dest("chief-watchdog.system.timer", deb, usr), None);
        assert_eq!(resolve_pure_sync_dest("chief-watchdog", deb, usr), None);
        assert_eq!(resolve_pure_sync_dest("chief_discord_selftest.py", deb, usr), None);
    }

    #[cfg(unix)]
    #[test]
    fn running_exe_deleted_check_flags_stale_only() {
        let dir = std::env::temp_dir().join(format!("pure-hub-deleted-exe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("100")).unwrap();
        fs::create_dir_all(dir.join("101")).unwrap();
        fs::create_dir_all(dir.join("102")).unwrap();
        fs::create_dir_all(dir.join("103")).unwrap();
        let bin_dir = Path::new("/home/demo/.local/bin");
        std::os::unix::fs::symlink(
            "/home/demo/.local/bin/pure-discord (deleted)",
            dir.join("100/exe"),
        )
        .unwrap();
        std::os::unix::fs::symlink("/home/demo/.local/bin/chief-core", dir.join("101/exe"))
            .unwrap();
        std::os::unix::fs::symlink(
            "/home/demo/.local/bin/agy (deleted)",
            dir.join("102/exe"),
        )
        .unwrap();
        std::os::unix::fs::symlink("/usr/bin/other (deleted)", dir.join("103/exe")).unwrap();

        let (lvl, det) = check_running_exe_deleted(&dir, bin_dir);
        assert_eq!(lvl as u8, Level::Warn as u8);
        assert!(det.contains("pure-discord(pid=100)"), "got {det}");
        assert!(det.contains("agy(pid=102)"), "got {det}");
        assert!(!det.contains("101"), "got {det}");
        assert!(!det.contains("103"), "got {det}");

        fs::remove_file(dir.join("100/exe")).unwrap();
        fs::remove_file(dir.join("102/exe")).unwrap();
        let (lvl_ok, _) = check_running_exe_deleted(&dir, bin_dir);
        assert_eq!(lvl_ok as u8, Level::Pass as u8);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn workspace_tmux_command_removes_inherited_tmux_and_pane_only() {
        let cmd = workspace_tmux_command();
        assert_eq!(cmd.get_program(), "tmux");
        let envs: Vec<(&std::ffi::OsStr, Option<&std::ffi::OsStr>)> = cmd.get_envs().collect();
        assert!(
            envs.iter().any(|(k, v)| *k == "TMUX" && v.is_none()),
            "workspace_tmux_command must remove TMUX, envs={envs:?}"
        );
        assert!(
            envs.iter().any(|(k, v)| *k == "TMUX_PANE" && v.is_none()),
            "workspace_tmux_command must remove TMUX_PANE, envs={envs:?}"
        );
        assert!(
            !envs.iter().any(|(k, _)| *k == "TMUX_TMPDIR"),
            "workspace_tmux_command must preserve TMUX_TMPDIR, envs={envs:?}"
        );
    }

    #[test]
    fn probe_session_name_uses_hook_ignored_prefix_and_pid() {
        let a = probe_session_name(42);
        let b = probe_session_name(99);
        assert_eq!(a, "__doctor_probe_42");
        assert!(a.starts_with("__"));
        assert_ne!(a, b);
    }

    #[test]
    fn mouse_binding_and_hotkey_parsers_match_exact_key_tokens() {
        let keys = concat!(
            "bind-key -T root MouseDown1Pane select-pane -t =\n",
            "bind-key -T root MouseDrag1Pane copy-mode -M\n",
            "bind-key -r -T root WheelUpPane copy-mode -e\n",
            "bind-key -T root MouseDown1StatusLeft run-shell chief\n",
            "bind-key -T root MouseDown1StatusRight run-shell jump\n",
            "bind-key -T root M-a run-shell \"echo Mouse\"\n",
            "not a bind-key line\n",
        );
        // MouseDown1Status is absent; MouseDown1StatusLeft must NOT satisfy it.
        assert_eq!(missing_mouse_bindings(keys), vec!["MouseDown1Status"]);
        // M-a counts as a non-mouse root hotkey even if its command mentions "Mouse".
        assert_eq!(count_non_mouse_root_hotkeys(keys), 1);

        let full = format!("{keys}bind-key -T root MouseDown1Status switch-client -t =\n");
        assert!(missing_mouse_bindings(&full).is_empty());

        // Optional -N note flag (quoted with spaces/escapes or bare, before or after -T).
        assert_eq!(
            parse_bound_key_token(r#"bind-key -N "Scroll up pane" -T root WheelUpPane copy-mode -e"#),
            Some("WheelUpPane")
        );
        assert_eq!(
            parse_bound_key_token("bind-key -r -N note -T root MouseDown1Status switch-client -t ="),
            Some("MouseDown1Status")
        );
        assert_eq!(
            parse_bound_key_token(r#"bind-key -T root -N "Open \"AI\" hub" M-s display-popup"#),
            Some("M-s")
        );
        assert_eq!(
            parse_bound_key_token(r#"bind-key -N "unterminated -T root M-a cmd"#),
            None
        );
    }

    fn unit_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "pure-hub-doc-unit-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn paths_match_files_identical_diff_bytes_diff_size_and_missing() {
        let root = unit_temp_dir("files");
        let a = root.join("a.bin");
        let b = root.join("b.bin");

        // Empty files match.
        fs::write(&a, b"").unwrap();
        fs::write(&b, b"").unwrap();
        assert!(paths_match(&a, &b));

        // Multi-chunk (>16 KB) identical files match.
        let mut payload = vec![0x5Au8; 40_000];
        fs::write(&a, &payload).unwrap();
        fs::write(&b, &payload).unwrap();
        assert!(paths_match(&a, &b));

        // Differing single byte near the end (>16 KB) is caught.
        payload[39_999] = 0xA5;
        fs::write(&b, &payload).unwrap();
        assert!(!paths_match(&a, &b));

        // Different sizes (prefix match) is caught.
        fs::write(&a, b"abc").unwrap();
        fs::write(&b, b"abcd").unwrap();
        assert!(!paths_match(&a, &b));

        // Missing dst or missing src fails closed.
        assert!(!paths_match(&root.join("missing"), &a));
        assert!(!paths_match(&a, &root.join("missing")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn paths_match_recursive_dirs_and_excludes_pycache() {
        let root = unit_temp_dir("dirs");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::create_dir_all(dst.join("nested")).unwrap();
        fs::write(src.join("top.conf"), "k=v\n").unwrap();
        fs::write(dst.join("top.conf"), "k=v\n").unwrap();
        fs::write(src.join("nested/sub.txt"), "hello\n").unwrap();
        fs::write(dst.join("nested/sub.txt"), "hello\n").unwrap();

        // __pycache__ on one side only (top-level and nested) is ignored
        // (matches `diff -rq --exclude=__pycache__`).
        fs::create_dir_all(dst.join("__pycache__")).unwrap();
        fs::write(dst.join("__pycache__/x.pyc"), b"\x00\x01").unwrap();
        fs::create_dir_all(dst.join("nested/__pycache__")).unwrap();
        fs::write(dst.join("nested/__pycache__/mod.pyc"), b"\x02\x03").unwrap();
        assert!(paths_match(&dst, &src));

        // Modified nested file detected.
        fs::write(dst.join("nested/sub.txt"), "hello!\n").unwrap();
        assert!(!paths_match(&dst, &src));
        fs::write(dst.join("nested/sub.txt"), "hello\n").unwrap();
        assert!(paths_match(&dst, &src));

        // Extra file in dst detected.
        fs::write(dst.join("nested/extra.txt"), "extra").unwrap();
        assert!(!paths_match(&dst, &src));
        fs::remove_file(dst.join("nested/extra.txt")).unwrap();
        assert!(paths_match(&dst, &src));

        // Missing file in dst detected.
        fs::remove_file(dst.join("nested/sub.txt")).unwrap();
        assert!(!paths_match(&dst, &src));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn paths_match_handles_symlinks_loops_type_mismatch_and_unreadable() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = unit_temp_dir("sym");
        let src_file = root.join("src.txt");
        fs::write(&src_file, "same content\n").unwrap();

        // Symlink to identical regular file matches (mirrors ~/.config/debian -> ~/pure/coo/debian).
        let link_file = root.join("link.txt");
        symlink(&src_file, &link_file).unwrap();
        assert!(paths_match(&link_file, &src_file));

        // Broken symlink fails closed.
        let broken = root.join("broken.txt");
        symlink(root.join("nonexistent"), &broken).unwrap();
        assert!(!paths_match(&broken, &src_file));
        assert!(!paths_match(&broken, &broken));

        // Symlink-to-symlink loop fails closed promptly without hanging.
        let loop_a = root.join("loop_a");
        let loop_b = root.join("loop_b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert!(!paths_match(&loop_a, &loop_b));

        // Directory symlink loop (self & parent) fails closed promptly without hanging.
        let dir_a = root.join("dir_a");
        let dir_b = root.join("dir_b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        symlink(&dir_a, dir_a.join("cycle")).unwrap();
        symlink(&dir_b, dir_b.join("cycle")).unwrap();
        assert!(!paths_match(&dir_a, &dir_b));

        fs::remove_file(dir_a.join("cycle")).unwrap();
        fs::remove_file(dir_b.join("cycle")).unwrap();
        symlink("..", dir_a.join("up")).unwrap();
        symlink("..", dir_b.join("up")).unwrap();
        assert!(!paths_match(&dir_a, &dir_b));

        // Non-cyclic diamond symlinks to a shared directory match cleanly.
        fs::remove_file(dir_a.join("up")).unwrap();
        fs::remove_file(dir_b.join("up")).unwrap();
        let shared = root.join("shared");
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("ok.txt"), "ok").unwrap();
        symlink(&shared, dir_a.join("s1")).unwrap();
        symlink(&shared, dir_a.join("s2")).unwrap();
        symlink(&shared, dir_b.join("s1")).unwrap();
        symlink(&shared, dir_b.join("s2")).unwrap();
        assert!(paths_match(&dir_a, &dir_b));

        // File vs directory type mismatch fails closed.
        assert!(!paths_match(&src_file, &shared));
        assert!(!paths_match(&shared, &src_file));

        // Named pipe (FIFO) fails closed immediately without blocking on open().
        let fifo = root.join("pipe.fifo");
        let mk = Command::new("mkfifo").arg(&fifo).status();
        if mk.is_ok_and(|s| s.success()) {
            assert!(!paths_match(&fifo, &src_file));
            assert!(!paths_match(&fifo, &fifo));
        }

        // Unreadable file & directory fail closed (skip chmod assertions when running as root).
        let unreadable_file = root.join("secret.txt");
        fs::write(&unreadable_file, "same content\n").unwrap();
        fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&unreadable_file).is_err() {
            assert!(!paths_match(&unreadable_file, &src_file));
        }
        fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o644)).unwrap();

        let unreadable_dir = root.join("secret_dir");
        fs::create_dir_all(&unreadable_dir).unwrap();
        fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&unreadable_dir).is_err() {
            assert!(!paths_match(&unreadable_dir, &shared));
        }
        fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
