//! Zero-dependency native Rust tmux AI hub replacing `coo/debian/tmux-hub`.

pub mod assistant;
pub mod doctor;
pub mod urls;
pub mod views;
pub mod workspace;

pub use pure_common::fs::home_dir;
pub use pure_common::json;
pub use pure_common::time;

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;

// Cold Catppuccin Mocha palette (zero orange).
pub const C_RESET: &str = "\x1b[0m";
pub const C_BOLD: &str = "\x1b[1m";
pub const C_DIM: &str = "\x1b[2m";
pub const C_PINK: &str = "\x1b[38;2;243;139;168m";
pub const C_SKY: &str = "\x1b[38;2;137;220;235m";
pub const C_MAUVE: &str = "\x1b[38;2;203;166;247m";
pub const C_LAV: &str = "\x1b[38;2;180;190;254m";
pub const C_TEAL: &str = "\x1b[38;2;148;226;213m";
pub const C_TEXT: &str = "\x1b[38;2;205;214;244m";
pub const C_SUB: &str = "\x1b[38;2;166;173;200m";
pub const C_MUTED: &str = "\x1b[38;2;108;112;134m";
pub const C_GREEN: &str = "\x1b[38;2;166;227;161m";
pub const C_YELLOW: &str = "\x1b[38;2;249;226;175m";
pub const C_BLUE: &str = "\x1b[38;2;137;180;250m";
pub const C_RED: &str = "\x1b[38;2;243;139;168m";

pub const FZF_THEME: &[&str] = &[
    "--ansi",
    "--no-multi",
    "--layout=reverse",
    "--border=rounded",
    "--margin=0,1",
    "--padding=1,2",
    "--info=inline-right",
    "--pointer=▸ ",
    "--color=bg:#1e1e2e,bg+:#313244,fg:#cdd6f4,fg+:#cdd6f4,hl:#f38ba8,hl+:#f38ba8,info:#cba6f7,prompt:#cba6f7,pointer:#f5e0dc,marker:#b4befe,spinner:#f5e0dc,header:#a6adc8,border:#b4befe,gutter:#1e1e2e",
];

pub const PROJECTS: &[(&str, &str, &str)] = &[
    ("livepilot", "Taiwan-proxy/Taiwan-proxy", "LivePilot & Proxy Backend"),
    ("janenut", "janenut", "Janenut Store"),
    ("hermes", "hermes", "Ops & Business Docs"),
    ("gs3", "go_straight3", "Stream Monitor"),
    ("pure", "pure", "Workbench & Dotfiles"),
];

pub const AI_CMDS: &[&str] = &[
    "agy", "agy-safe", "claude", "codex", "gemini", "opencode", "aider",
];

pub fn pure_engine_bin() -> PathBuf {
    home_dir().join(".local/bin/pure-engine")
}

pub fn error_log_path() -> PathBuf {
    if let Ok(p) = env::var("CHIEF_ERROR_LOG")
        && !p.trim().is_empty()
    {
        return PathBuf::from(p);
    }
    home_dir().join(".local/state/tmux-ai/errors.log")
}

pub fn log_err(rc: i32, source: &str, msg: &str) {
    if rc == 130 {
        return;
    }
    let path = error_log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        #[cfg(unix)]
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let (iso, _) = time::format_taipei_iso(time::now_ts());
    let stamp = iso.replace('T', " ");
    let stamp = stamp.split('+').next().unwrap_or(&stamp);
    let line = format!("[{stamp}] [pure-hub] rc={rc} fn={source} msg={msg}\n");
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    if let Ok(mut f) = opts.open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn is_executable(path: &Path) -> bool {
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

pub fn is_native_bin(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0x7f, b'E', b'L', b'F']
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xca, 0xfe, 0xba, 0xbe]
    )
}

pub fn which(name: &str) -> Option<PathBuf> {
    let pv = env::var_os("PATH")?;
    for dir in env::split_paths(&pv) {
        let cand = dir.join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn self_exe_path() -> PathBuf {
    env::current_exe().unwrap_or_else(|_| home_dir().join(".local/bin/pure-hub"))
}

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

pub fn run_cmd(prog: &str, args: &[&str]) -> (i32, String, String) {
    match Command::new(prog)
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

pub fn run_cmd_timeout(prog: &str, args: &[&str], timeout: Duration) -> (i32, String, String) {
    let mut child = match Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let rc = if e.kind() == io::ErrorKind::NotFound {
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
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (124, String::new(), format!("timeout after {}ms", timeout.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break None,
        }
    };
    let out_s = out_h
        .and_then(|h| h.join().ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let err_s = err_h
        .and_then(|h| h.join().ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    (status.and_then(|s| s.code()).unwrap_or(1), out_s, err_s)
}

pub fn run_cmd_stdin(prog: &str, args: &[&str], input: &[u8]) -> (i32, String) {
    let mut child = match Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return (127, String::new()),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    match child.wait_with_output() {
        Ok(o) => (
            o.status.code().unwrap_or(1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        ),
        Err(_) => (1, String::new()),
    }
}

pub fn exec_replace(mut cmd: Command) -> i32 {
    #[cfg(unix)]
    {
        let err = cmd.exec();
        eprintln!("[pure-hub] exec failed: {err}");
        127
    }
    #[cfg(not(unix))]
    {
        cmd.status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
    }
}

pub fn has_session(name: &str) -> bool {
    let (_, out, _) = run_cmd("tmux", &["list-sessions", "-F", "#{session_name}"]);
    out.lines().any(|ln| ln == name)
}

pub fn toast_msg(msg: &str, ms: u64, tone: &str) {
    let eng = pure_engine_bin();
    if is_executable(&eng) {
        let ms_s = ms.to_string();
        let _ = Command::new(eng)
            .env_remove("TMUX")
            .args(["toast", "--tone", tone, msg, &ms_s])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

pub fn git_summary(dir: &str) -> String {
    if dir.is_empty() || !Path::new(dir).is_dir() {
        return String::new();
    }
    let (rc, out, _) = run_cmd("git", &["-C", dir, "branch", "--show-current"]);
    let branch = out.trim();
    if rc != 0 || branch.is_empty() {
        return String::new();
    }
    let (_, st, _) = run_cmd("git", &["-C", dir, "status", "--porcelain"]);
    if st.lines().any(|l| !l.trim().is_empty()) {
        format!("{branch}*")
    } else {
        branch.to_string()
    }
}

pub fn short_path(p: &str, home: &str) -> String {
    if p.is_empty() {
        return String::new();
    }
    if !home.is_empty() && p == home {
        return "~".to_string();
    }
    if !home.is_empty()
        && let Some(rest) = p.strip_prefix(home)
        && rest.starts_with('/')
    {
        return format!("~{rest}");
    }
    p.to_string()
}

pub fn strip_ansi(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b && i + 1 < b.len() {
            if b[i + 1] == b'[' {
                // CSI sequence: ESC [ [0-?]* [ -/]* [@-~]
                i += 2;
                while i < b.len() && (0x30..=0x3f).contains(&b[i]) {
                    i += 1;
                }
                while i < b.len() && (0x20..=0x2f).contains(&b[i]) {
                    i += 1;
                }
                if i < b.len() && (0x40..=0x7e).contains(&b[i]) {
                    i += 1;
                }
                continue;
            } else if b[i + 1] == b']' {
                // OSC sequence: ESC ] ... (BEL | ESC \)
                i += 2;
                while i < b.len() {
                    if b[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Approximate terminal display width (East Asian Wide/Fullwidth = 2, others = 1).
pub fn char_display_width(c: char) -> usize {
    let cp = c as u32;
    if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3041..=0x33FF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0x4E00..=0x9FFF).contains(&cp)
        || (0xA000..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE19).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF01..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x1F300..=0x1F9FF).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
        || (0x30000..=0x3FFFD).contains(&cp)
    {
        2
    } else {
        1
    }
}

pub fn display_width(s: &str) -> usize {
    strip_ansi(s).chars().map(char_display_width).sum()
}

pub fn pad_dw(s: &str, width: usize) -> String {
    let dw = display_width(s);
    if dw >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - dw))
    }
}

pub fn pad_trunc(s: &str, width: usize, color: &str) -> String {
    let mut cut = String::new();
    let mut cur = 0usize;
    for ch in s.chars() {
        let cw = char_display_width(ch);
        if cur + cw > width {
            if width >= 2 && cur < width {
                cut.push('…');
                cur += 1;
            }
            break;
        }
        cut.push(ch);
        cur += cw;
    }
    let pad = " ".repeat(width.saturating_sub(cur));
    if color.is_empty() {
        format!("{cut}{pad}")
    } else {
        format!("{color}{cut}{C_RESET}{pad}")
    }
}

#[cfg(unix)]
pub(crate) mod unix_poll {
    use std::ffi::c_int;

    #[cfg(target_os = "linux")]
    pub(crate) type Nfds = std::ffi::c_ulong;
    #[cfg(target_os = "macos")]
    pub(crate) type Nfds = std::ffi::c_uint;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(crate) type Nfds = usize;

    pub(crate) const POLLIN: i16 = 0x1;

    #[repr(C)]
    pub(crate) struct PollFd {
        pub(crate) fd: c_int,
        pub(crate) events: i16,
        pub(crate) revents: i16,
    }

    unsafe extern "C" {
        pub(crate) fn poll(fds: *mut PollFd, nfds: Nfds, timeout: c_int) -> c_int;
    }
}

/// Read a single key in raw mode, draining CSI/SGR mouse escape bursts as `ESC_SEQ`.
#[cfg(unix)]
pub fn read_key_safe() -> Option<String> {
    use std::ffi::c_int;
    use unix_poll::{POLLIN, PollFd, poll};
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        c_iflag: u32,
        c_oflag: u32,
        c_cflag: u32,
        c_lflag: u32,
        c_line: u8,
        c_cc: [u8; 32],
        c_ispeed: u32,
        c_ospeed: u32,
    }
    const ICANON: u32 = 0x2;
    const ECHO: u32 = 0x8;
    const TCSANOW: c_int = 0;

    unsafe extern "C" {
        fn tcgetattr(fd: c_int, termios_p: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, optional_actions: c_int, termios_p: *const Termios) -> c_int;
        fn read(fd: c_int, buf: *mut std::ffi::c_void, count: usize) -> isize;
    }

    let mut orig = unsafe { std::mem::zeroed::<Termios>() };
    let is_tty = unsafe { tcgetattr(0, &mut orig) } == 0;
    if is_tty {
        let mut raw = orig;
        raw.c_lflag &= !(ICANON | ECHO);
        raw.c_cc[6] = 1; // VMIN
        raw.c_cc[5] = 0; // VTIME
        unsafe {
            let _ = tcsetattr(0, TCSANOW, &raw);
        }
    }

    struct Restore<'a>(&'a Termios, bool);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if self.1 {
                unsafe {
                    let _ = tcsetattr(0, TCSANOW, self.0);
                }
            }
        }
    }
    let _guard = Restore(&orig, is_tty);

    let mut buf = [0u8; 1];
    let n = unsafe { read(0, buf.as_mut_ptr().cast(), 1) };
    if n <= 0 {
        return None;
    }
    if buf[0] == 0x1b {
        let mut pfd = PollFd { fd: 0, events: POLLIN, revents: 0 };
        if unsafe { poll(&mut pfd, 1, 20) } > 0 {
            let mut drain = [0u8; 64];
            loop {
                if unsafe { poll(&mut pfd, 1, 10) } > 0 {
                    if unsafe { read(0, drain.as_mut_ptr().cast(), drain.len()) } <= 0 {
                        break;
                    }
                } else {
                    break;
                }
            }
            return Some("ESC_SEQ".to_string());
        }
        return Some("ESC".to_string());
    }
    Some((buf[0] as char).to_string())
}

#[cfg(not(unix))]
pub fn read_key_safe() -> Option<String> {
    let mut b = [0u8; 1];
    io::stdin().read(&mut b).ok().filter(|&n| n > 0).map(|_| (b[0] as char).to_string())
}

pub fn prompt_line(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim_end_matches(['\r', '\n']).to_string()),
    }
}

pub fn wait_any_key(label: &str) {
    print!("  {C_DIM}{label}{C_RESET}");
    let _ = io::stdout().flush();
    let _ = read_key_safe();
}

pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn run_selftest() -> i32 {
    let fail = |msg: &str| -> i32 {
        eprintln!("PURE_HUB_SELFTEST_FAIL: {msg}");
        1
    };

    // 1. Positive: zero-orange ANSI check across pure-hub sources (avoiding literal in check)
    let orange_ansi = ["250;179;", "135"].concat();
    let orange_hex = ["#", "fab387"].concat();
    for (name, txt) in [
        ("palette", format!("{C_PINK}{C_SKY}{C_MAUVE}{C_LAV}{C_TEAL}{C_TEXT}{C_SUB}{C_MUTED}{C_GREEN}{C_YELLOW}{C_BLUE}{C_RED}")),
        ("fzf_theme", FZF_THEME.join(" ")),
    ] {
        if txt.contains(&orange_ansi) || txt.contains(&orange_hex) {
            return fail(&format!("forbidden orange found in {name}"));
        }
    }

    // 2. Positive: --urls-extract parsing, ANSI stripping, trailing punct, bracket balance, dedup, http before file
    let sample_urls = concat!(
        "See \x1b[38;2;137;220;235mhttps://example.com/a(b).\x1b[0m and ",
        "file:///tmp/notes.md, then https://example.com/a(b) and ",
        "https://localhost:8080/ok]! and [bad](https://foo.bar/x)\n"
    );
    let extracted = urls::extract_urls(sample_urls);
    if extracted.len() != 4 {
        return fail(&format!("expected 4 urls, got {:?}", extracted));
    }
    if extracted[0] != "https://foo.bar/x"
        || extracted[1] != "https://localhost:8080/ok"
        || extracted[2] != "https://example.com/a(b)"
        || extracted[3] != "file:///tmp/notes.md"
    {
        return fail(&format!("unexpected url order/cleanup: {:?}", extracted));
    }

    // 3. Negative: invalid URLs rejected
    let bad_urls = "http://notadomain https:// /tmp/no-scheme file:///";
    if !urls::extract_urls(bad_urls).is_empty() {
        return fail(&format!("invalid URLs were not rejected: {:?}", urls::extract_urls(bad_urls)));
    }

    // 4. Positive: tmux helper parsing (build_tmux_args)
    if urls::build_tmux_args("") != vec!["tmux"] {
        return fail("empty socket should yield bare tmux");
    }
    if urls::build_tmux_args("/tmp/tmux-1000/sock") != vec!["env", "-u", "TMUX", "tmux", "-S", "/tmp/tmux-1000/sock"] {
        return fail("path socket should use -S");
    }
    if urls::build_tmux_args("chief") != vec!["env", "-u", "TMUX", "tmux", "-L", "chief"] {
        return fail("name socket should use -L");
    }
    if urls::build_tmux_args("#{socket_path}") != vec!["tmux"] {
        return fail("unexpanded tmux format token should be ignored");
    }

    // 5. Positive: --status returns empty under width 105 and non-empty zero-orange for ~/pure at 120
    if !views::get_status("/tmp", 80).is_empty() {
        return fail("--status width < 105 should be empty");
    }
    let repo_dir = std::env::var("PURE_REPO")
        .ok()
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(std::path::Path::parent)
                .map(std::path::Path::to_path_buf)
                .filter(|p| p.is_dir())
        })
        .unwrap_or_else(|| home_dir().join("pure"));
    let st_out = views::get_status(&repo_dir.to_string_lossy(), 120);
    if st_out.is_empty() || st_out.contains(&orange_hex) || st_out.contains(&orange_ansi) {
        return fail(&format!("--status invalid output: {st_out:?}"));
    }

    // 6. Positive: --errors non-TTY formatter handles missing and populated files cleanly
    let err_out = views::format_errors_text(20);
    if err_out.is_empty() {
        return fail("--errors output should not be empty");
    }

    // 7. Positive: workspace row init pos selection (waiting wins over working, sticky wins over all)
    let rows = concat!(
        "win\tassistant:1|%1\trow1\t1\t1\t1\tidle\n",
        "win\twork:2|%2\trow2\t2\t1\t2\tworking\n",
        "win\tfix:3|%3\trow3\t3\t2\t3\twaiting\n",
    );
    let (f, l, h, init) = workspace::pick_init_pos_from_str(rows, "assistant:1", "", "");
    if (f, l, h, init) != (1, 3, 1, 3) {
        return fail(&format!("pick_init_pos expected (1,3,1,3), got ({f},{l},{h},{init})"));
    }
    let (_, _, _, sticky) = workspace::pick_init_pos_from_str(rows, "assistant:1", "win\twork:2|%2", "");
    if sticky != 2 {
        return fail(&format!("sticky pick_init_pos expected 2, got {sticky}"));
    }

    // 8. Positive: --doctor --check via binary + Negative: unknown flag rejection
    if let Ok(exe) = env::current_exe() {
        let exe_s = exe.to_string_lossy().into_owned();
        if exe.file_name().and_then(|n| n.to_str()) == Some("pure-hub") {
            let (rc_unk, _, err_unk) = run_cmd(&exe_s, &["--definitely-unknown-flag"]);
            if rc_unk == 0 || !err_unk.contains("Unknown option") {
                return fail(&format!("unknown flag not rejected: rc={rc_unk} err={err_unk}"));
            }
            let (rc_doc, out_doc, _) = run_cmd(&exe_s, &["--doctor", "--check"]);
            let provisioned = home_dir().join(".config/debian/chief-tmux.conf").is_file()
                && env::var("CI").as_deref() != Ok("true");
            if provisioned {
                if rc_doc != 0 || !out_doc.contains("SUMMARY pass=") || !out_doc.contains("fail=0") {
                    return fail(&format!("--doctor --check failed rc={rc_doc} out_tail={}", out_doc.lines().last().unwrap_or("")));
                }
            } else if !(rc_doc == 0 || rc_doc == 1) || !out_doc.contains("SUMMARY pass=") {
                return fail(&format!("--doctor --check crashed rc={rc_doc} out_tail={}", out_doc.lines().last().unwrap_or("")));
            } else {
                println!("[INFO] doctor host-provisioning fail=0 gate skipped (unprovisioned/CI HOME)");
            }
        }
    }

    // 9. Positive: quota parser handles sample agy usage output
    let sample_q = "Gemini Five Hour Remaining: 84%\nGemini Weekly Remaining: 62%\nClaude Five Hour Remaining: 100%\nClaude Weekly Remaining: 100%\n";
    let parsed_q = views::parse_quota_summary(sample_q);
    if parsed_q.as_deref() != Some("Gemini 5h 84% · 7d 62%  │  Claude/GPT 100%") {
        return fail(&format!("quota parse mismatch: {parsed_q:?}"));
    }

    // 10. Negative: invalid session name validation
    if is_valid_name("") || is_valid_name("a b") || is_valid_name("../x") || !is_valid_name("dev_1-a") {
        return fail("name validation failed");
    }

    println!("PURE_HUB_SELFTEST_OK checks=10");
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
    fn run_cmd_timeout_does_not_block_on_grandchild_pipes() {
        let start = Instant::now();
        let (rc, _, _) =
            run_cmd_timeout("sh", &["-c", "sleep 4 & sleep 10"], Duration::from_millis(500));
        assert_eq!(rc, 124);
        assert!(
            start.elapsed() < Duration::from_millis(2200),
            "run_cmd_timeout blocked on grandchild pipes: {:?}",
            start.elapsed()
        );
    }
}
