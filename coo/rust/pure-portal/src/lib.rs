//! Zero-dependency Rust multi-call replacement for `chief`, `chief-portal`, and `pure-sync`.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}
#[cfg(unix)]
const SIGINT: i32 = 2;
#[cfg(unix)]
const SIG_IGN: usize = 1;

pub fn home_dir() -> PathBuf {
    env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/tmp"))
}

fn utc_iso() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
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
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", sod / 3600, (sod % 3600) / 60, sod % 60)
}

fn exec_replace(mut cmd: Command) -> i32 {
    #[cfg(unix)]
    {
        let err = cmd.exec();
        eprintln!("exec failed: {err}");
        127
    }
    #[cfg(not(unix))]
    {
        cmd.status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
    }
}

pub fn run_chief(args: &[String]) -> i32 {
    if env::var("TMUX").is_ok_and(|t| t.contains("/chief,")) {
        println!("Already inside isolated Chief of Staff (tmux -L chief). Press Alt+a or Ctrl+B d to detach.");
        return 0;
    }
    if args.first().is_some_and(|a| a == "--direct") {
        let mut cmd = Command::new("tmux");
        cmd.env_remove("TMUX").env_remove("TMUX_PANE").env("TMUX_TMPDIR", "/tmp")
            .args(["-L", "chief", "attach-session", "-t", "=chief"]);
        return exec_replace(cmd);
    }
    let pure_hub = home_dir().join(".local/bin/pure-hub");
    let hub = if pure_hub.is_file() { pure_hub } else { home_dir().join(".config/debian/tmux-hub") };
    if hub.is_file() {
        let mut cmd = Command::new(hub);
        cmd.arg(if env::var("TMUX").is_ok_and(|t| !t.is_empty()) { "--assistant" } else { "--assistant-boot" });
        return exec_replace(cmd);
    }
    let mut cmd = Command::new("tmux");
    cmd.env_remove("TMUX").env_remove("TMUX_PANE").env("TMUX_TMPDIR", "/tmp")
        .args(["-L", "chief", "attach-session", "-t", "=chief"]);
    exec_replace(cmd)
}

fn has_chief_session(sock: &str, sess: &str) -> bool {
    Command::new("tmux")
        .env_remove("TMUX").env_remove("TMUX_PANE").env("TMUX_TMPDIR", "/tmp")
        .args(["-L", sock, "has-session", "-t", &format!("={sess}")])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn ensure_chief_up(sock: &str, sess: &str) -> bool {
    if has_chief_session(sock, sess) { return true; }
    if sock == "chief" {
        if Path::new("/etc/systemd/system/chief-core.service").is_file() {
            let active = Command::new("systemctl")
                .args(["is-active", "--quiet", "chief-core.service"])
                .status().is_ok_and(|s| s.success());
            if !active {
                let _ = Command::new("sudo").args(["-n", "systemctl", "start", "chief-core.service"])
                    .stdout(Stdio::null()).stderr(Stdio::null()).status();
            }
            for _ in 0..20 {
                if has_chief_session(sock, sess) { return true; }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        let pure_hub = home_dir().join(".local/bin/pure-hub");
        let hub = if pure_hub.is_file() { pure_hub } else { home_dir().join(".config/debian/tmux-hub") };
        if hub.is_file() {
            let _ = Command::new(hub)
                .env("CHIEF_TMUX_SOCKET", sock).env("CHIEF_TMUX_SESSION", sess)
                .arg("--ensure-chief")
                .stdout(Stdio::null()).stderr(Stdio::null()).status();
            if has_chief_session(sock, sess) { return true; }
        }
    }
    false
}

pub fn run_chief_portal(args: &[String]) -> i32 {
    let mut sock = env::var("CHIEF_TMUX_SOCKET").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "chief".to_string());
    let mut sess = env::var("CHIEF_TMUX_SESSION").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "chief".to_string());
    let mut once = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" if i + 1 < args.len() => { sock = args[i + 1].clone(); i += 2; }
            "--session" if i + 1 < args.len() => { sess = args[i + 1].clone(); i += 2; }
            "--once" => { once = true; i += 1; }
            "-h" | "--help" => {
                println!("Usage: chief-portal [--socket NAME] [--session NAME] [--once]");
                return 0;
            }
            other if other.starts_with("--socket=") => { sock = other["--socket=".len()..].to_string(); i += 1; }
            other if other.starts_with("--session=") => { sess = other["--session=".len()..].to_string(); i += 1; }
            other => { eprintln!("[chief-portal] Unknown option: {other}"); return 2; }
        }
    }
    if sock.is_empty() || sess.is_empty() {
        eprintln!("[chief-portal] --socket and --session cannot be empty");
        return 2;
    }
    #[cfg(unix)]
    unsafe { let _ = signal(SIGINT, SIG_IGN); }

    loop {
        if !ensure_chief_up(&sock, &sess) {
            if once {
                eprintln!("[chief-portal] target session {sock}:{sess} not available");
                return 1;
            }
            print!("\x1b[2J\x1b[H\n  \x1b[38;2;203;166;247m✦\x1b[0m \x1b[38;2;180;190;254mReconnecting to isolated Chief (PID 1)...\x1b[0m\n");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let eng = home_dir().join(".local/bin/pure-engine");
        if eng.is_file() {
            let _ = Command::new(eng).env_remove("TMUX").arg("chief-read")
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        }
        let rc = Command::new("tmux")
            .env_remove("TMUX").env_remove("TMUX_PANE").env("TMUX_TMPDIR", "/tmp")
            .args(["-L", &sock, "attach-session", "-t", &format!("={sess}")])
            .status().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        if once { return rc; }
        print!("\x1b[2J\x1b[H\n  \x1b[38;2;203;166;247m✦\x1b[0m \x1b[38;2;180;190;254mReconnecting to isolated Chief (PID 1)...\x1b[0m\n");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub fn run_pure_sync() -> i32 {
    let dir = env::var("PURE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("PURE_REPO").ok().filter(|s| !s.trim().is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join("pure"));
    let ds = dir.to_string_lossy().into_owned();
    let log = |m: &str| println!("{} [pure-sync] {m}", utc_iso());
    let is_git = Command::new("git").args(["-C", &ds, "rev-parse", "--is-inside-work-tree"])
        .stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    if !is_git { log(&format!("skip: not a git repository ({ds})")); return 0; }
    let dirty = Command::new("git").args(["-C", &ds, "status", "--porcelain"]).output()
        .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty()).unwrap_or(true);
    if dirty { log(&format!("skip: working tree is dirty ({ds})")); return 0; }
    if !Command::new("git").args(["-C", &ds, "fetch", "--quiet", "origin", "main"]).status().is_ok_and(|s| s.success()) {
        log("skip: git fetch origin main failed");
        return 0;
    }
    let rev = |r: &str| Command::new("git").args(["-C", &ds, "rev-parse", r]).output()
        .ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let local = rev("HEAD");
    let remote = rev("origin/main");
    if local.is_empty() || remote.is_empty() { log("skip: unable to resolve HEAD or origin/main"); return 0; }
    if local == remote { return 0; }
    if !Command::new("git").args(["-C", &ds, "merge-base", "--is-ancestor", &local, &remote]).status().is_ok_and(|s| s.success()) {
        log(&format!("skip: branch diverged from origin/main (HEAD={local} origin/main={remote})"));
        return 0;
    }
    if !Command::new("git").args(["-C", &ds, "merge", "--ff-only", "origin/main"]).status().is_ok_and(|s| s.success()) {
        return 1;
    }
    let pure_bin = home_dir().join(".local/bin/pure");
    if pure_bin.is_file() {
        let _ = Command::new(&pure_bin).arg("setup").current_dir(&dir).status();
    } else {
        let launch = dir.join("launch.sh");
        if launch.is_file() {
            let _ = Command::new(&launch).arg("--dotfiles").current_dir(&dir).status();
        }
    }
    log(&format!("synced: {} -> {}", &local[..local.len().min(7)], &remote[..remote.len().min(7)]));
    0
}

pub fn run_selftest() -> i32 {
    if run_chief_portal(&["--socket".into(), String::new()]) != 2 { return 1; }
    if run_chief_portal(&["--bogus".into()]) != 2 { return 1; }
    if run_chief_portal(&["--socket".into(), "nonexistent-pure-test-sock".into(), "--session".into(), "x".into(), "--once".into()]) != 1 { return 1; }
    println!("PURE_PORTAL_SELFTEST_OK checks=3");
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selftest_ok() { assert_eq!(run_selftest(), 0); }
}
