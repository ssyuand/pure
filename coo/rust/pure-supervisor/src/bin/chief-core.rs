use pure_supervisor::{
    find_leaf_agent_pid, leaf_agent_conv_id, now_unix_i64, pane_safe_for_auto_arm,
    read_cooldown_ts, read_pinned_conv_id, run_cmd_timeout, run_cmd_timeout_detached,
    run_shared_selftest, short_conv_id, should_skip_auto_arm_for_conv_mismatch,
    try_claim_auto_arm_cooldown, utc_now_iso, wait_event_running,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
const SIGINT: c_int = 2;
#[cfg(unix)]
const SIGTERM: c_int = 15;

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: c_int, handler: usize) -> usize;
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_sig: i32) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

const DEFAULT_ARM_PROMPT: &str = "Auto-arm after boot/resurrection: immediately arm your background Discord hook via ~/.local/bin/pure-watch wait-event --timeout 21600 --interval 0.05 --coalesce 0.35 --coalesce-max 1.0, process any unread messages if present, and stay silent if the inbox is empty.";
const MISMATCH_LOG_DEDUP_SEC: i64 = 600;

fn should_log_conv_mismatch(
    last_mismatch_log: Option<(&str, &str, i64)>,
    pinned: &str,
    active: &str,
    now: i64,
    dedup_sec: i64,
) -> bool {
    match last_mismatch_log {
        Some((lp, la, lts)) if lp == pinned && la == active => {
            now < lts || now.saturating_sub(lts) >= dedup_sec
        }
        _ => true,
    }
}

fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

fn log_info(msg: &str) {
    println!("{} [chief-core] {msg}", utc_now_iso());
}

fn log_death(sock: &str, err_log: &Path, msg: &str) {
    let ts = utc_now_iso();
    eprintln!("{ts} [chief-core] ERROR: {msg}");
    if sock == "chief" {
        if let Some(parent) = err_log.parent() {
            #[cfg(unix)]
            let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(parent);
            #[cfg(not(unix))]
            let _ = fs::create_dir_all(parent);
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        if let Ok(mut f) = opts.open(err_log) {
            let _ = writeln!(f, "{ts} [chief-core] {msg}");
            #[cfg(unix)]
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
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

fn build_launch_cmd(custom_cmd: &str) -> Result<String, String> {
    if !custom_cmd.is_empty() {
        return Ok(format!(
            "env -u TMUX -u TMUX_PANE DISABLE_AUTO_TMUX=1 bash -c {}",
            shell_quote(custom_cmd)
        ));
    }
    let home = home_dir();
    for cand in [
        home.join(".local/bin/chief-guard"),
        home.join(".config/debian/chief-guard"),
    ] {
        if cand.is_file() {
            return Ok(format!(
                "env -u TMUX -u TMUX_PANE DISABLE_AUTO_TMUX=1 CHIEF_GUARD_IMMORTAL=1 CHIEF_GUARD_NO_SHELL=1 {} --continue",
                shell_quote(&cand.to_string_lossy())
            ));
        }
    }
    Err("chief-guard not found in ~/.local/bin or ~/.config/debian".to_string())
}

#[allow(clippy::too_many_arguments)]
fn inject_arm_prompt(
    sock: &str,
    sess: &str,
    pane_pid: u32,
    conv_file: &Path,
    ready_rx: &str,
    cd_file: &Path,
    cd_sec: i64,
    prompt: &str,
    last_mismatch_log: &mut Option<(String, String, i64)>,
) -> Option<&'static str> {
    if wait_event_running(Path::new("/proc"), None, &["pure-watch wait-event", "tmux-ai-engine.py wait-event"]) {
        // Intentionally retain `last_mismatch_log` across transient `wait-event` recoveries so
        // flapping restarts do not spam identical logs for the same un-cutover (pinned, active)
        // pair. It still re-logs on pair change, non-mismatch clear, or after MISMATCH_LOG_DEDUP_SEC.
        return None;
    }
    let pinned = read_pinned_conv_id(conv_file);
    let active = leaf_agent_conv_id(Path::new("/proc"), pane_pid);
    let now = now_unix_i64();
    if should_skip_auto_arm_for_conv_mismatch(pinned.as_deref(), active.as_deref()) {
        if let (Some(p), Some(a)) = (pinned.as_deref(), active.as_deref()) {
            let prev = last_mismatch_log
                .as_ref()
                .map(|(lp, la, lts)| (lp.as_str(), la.as_str(), *lts));
            if should_log_conv_mismatch(prev, p, a, now, MISMATCH_LOG_DEDUP_SEC) {
                log_info(&format!(
                    "SKIP auto-arm: conv_mismatch pinned={} active={} (pane awaits cutover; auto-arm paused)",
                    short_conv_id(p),
                    short_conv_id(a)
                ));
                *last_mismatch_log = Some((p.to_string(), a.to_string(), now));
            }
        }
        return Some("conv_mismatch");
    }
    *last_mismatch_log = None;
    let last = read_cooldown_ts(cd_file);
    if last <= now && now.saturating_sub(last) < cd_sec {
        return Some("cooldown");
    }
    let target_eq = format!("={sess}");
    let (_, pid_out, _) = run_cmd_timeout("tmux", &["-L", sock, "list-panes", "-t", &target_eq, "-F", "#{pane_id}"], 5.0);
    let pane_id = pid_out.lines().next().unwrap_or("").trim();
    if pane_id.is_empty() {
        return Some("no_pane");
    }
    let (_, cap, _) = run_cmd_timeout("tmux", &["-L", sock, "capture-pane", "-p", "-t", pane_id], 5.0);
    match pane_safe_for_auto_arm(ready_rx, &cap) {
        Ok(()) => {
            match try_claim_auto_arm_cooldown(cd_file, now, cd_sec, None) {
                Ok(false) => return Some("cooldown"),
                Err(e) => {
                    log_info(&format!("WARNING: failed updating cooldown {}: {e}", cd_file.display()));
                    return Some("cooldown_error");
                }
                Ok(true) => {}
            }
            if run_cmd_timeout("tmux", &["-L", sock, "send-keys", "-t", pane_id, "-l", "--", prompt], 5.0).0 == 0 {
                std::thread::sleep(Duration::from_millis(200));
                let _ = run_cmd_timeout("tmux", &["-L", sock, "send-keys", "-t", pane_id, "Enter"], 5.0);
                log_info(&format!("auto-heal prompt sent (socket={sock} session={sess} pane={pane_id})"));
            }
            None
        }
        Err(reason) => Some(reason),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let home = home_dir();
    let mut sock = env::var("CHIEF_CORE_SOCKET").unwrap_or_else(|_| "chief".into());
    let mut sess = env::var("CHIEF_CORE_SESSION").unwrap_or_else(|_| "chief".into());
    let mut tmux_conf = env::var("CHIEF_CORE_TMUX_CONF")
        .unwrap_or_else(|_| home.join(".config/debian/chief-tmux.conf").to_string_lossy().into_owned());
    let mut workdir = env::var("CHIEF_CORE_WORKDIR")
        .unwrap_or_else(|_| home.join("hermes").to_string_lossy().into_owned());
    let mut custom_cmd = String::new();
    let mut auto_arm_opt: Option<bool> = env::var("CHIEF_CORE_AUTO_ARM").ok().map(|v| v == "1");
    let mut ready_rx = env::var("CHIEF_CORE_READY_REGEX").unwrap_or_else(|_| "for shortcuts".into());
    let mut missing_grace: i64 = env::var("CHIEF_CORE_MISSING_GRACE_SEC").ok().and_then(|s| s.parse().ok()).unwrap_or(12);
    let mut arm_cooldown: i64 = env::var("CHIEF_CORE_ARM_COOLDOWN_SEC").ok().and_then(|s| s.parse().ok()).unwrap_or(45);
    let err_log = env::var("CHIEF_CORE_ERROR_LOG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(".local/state/tmux-ai/errors.log"));
    let cd_file = env::var("CHIEF_CORE_ARM_COOLDOWN_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(".local/state/tmux-ai/last-auto-arm.ts"));
    let conv_file = env::var("CHIEF_GUARD_CONV_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let state_dir = env::var("CHIEF_GUARD_STATE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| home.join(".local/state/assistant"));
            state_dir.join("chief-conversation-id")
        });
    let arm_prompt = env::var("CHIEF_CORE_ARM_PROMPT").unwrap_or_else(|_| DEFAULT_ARM_PROMPT.into());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => return ExitCode::from(run_shared_selftest() as u8),
            "-h" | "--help" => {
                println!("Usage: chief-core [--socket NAME] [--session NAME] [--tmux-conf PATH] [--workdir DIR] [--cmd CMD] [--auto-arm|--no-auto-arm] [--ready-regex REGEX] [--track-pattern REGEX] [--arm-timeout SEC] [--missing-grace SEC] [--arm-cooldown SEC] [--selftest]");
                return ExitCode::SUCCESS;
            }
            "--socket" => { if let Some(v) = args.get(i + 1) { sock = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--socket=") => sock = s["--socket=".len()..].into(),
            "--session" => { if let Some(v) = args.get(i + 1) { sess = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--session=") => sess = s["--session=".len()..].into(),
            "--tmux-conf" => { if let Some(v) = args.get(i + 1) { tmux_conf = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            "--workdir" => { if let Some(v) = args.get(i + 1) { workdir = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            "--cmd" => { if let Some(v) = args.get(i + 1) { custom_cmd = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            "--auto-arm" => auto_arm_opt = Some(true),
            "--no-auto-arm" => auto_arm_opt = Some(false),
            "--ready-regex" => { if let Some(v) = args.get(i + 1) { ready_rx = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            "--track-pattern" | "--arm-timeout" => { if args.get(i + 1).is_some() { i += 1; } }
            "--missing-grace" => { if let Some(v) = args.get(i + 1) { missing_grace = v.parse().unwrap_or(12); i += 1; } }
            "--arm-cooldown" => { if let Some(v) = args.get(i + 1) { arm_cooldown = v.parse().unwrap_or(45); i += 1; } }
            other => {
                eprintln!("[chief-core] Unknown option: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if !Path::new(&workdir).is_dir() {
        workdir = home.to_string_lossy().into_owned();
    }
    let auto_arm = auto_arm_opt.unwrap_or(custom_cmd.is_empty());

    let launch_cmd = match build_launch_cmd(&custom_cmd) {
        Ok(c) => c,
        Err(e) => {
            log_death(&sock, &err_log, &e);
            return ExitCode::from(1);
        }
    };

    let target_eq = format!("={sess}");
    let conf_file = if Path::new(&tmux_conf).is_file() {
        tmux_conf.as_str()
    } else {
        "/dev/null"
    };

    if run_cmd_timeout("tmux", &["-L", &sock, "has-session", "-t", &target_eq], 5.0).0 == 0 {
        let _ = run_cmd_timeout("tmux", &["-L", &sock, "source-file", conf_file], 5.0);
        log_info(&format!("adopted existing isolated session (socket={sock} session={sess})"));
    } else {
        let rc = run_cmd_timeout_detached(
            "tmux",
            &["-L", &sock, "-f", conf_file, "new-session", "-d", "-s", &sess, "-n", "chief", "-c", &workdir, &launch_cmd],
            10.0,
        );
        if rc != 0 {
            log_death(&sock, &err_log, &format!("failed to create isolated session (socket={sock} session={sess} rc={rc})"));
            return ExitCode::from(1);
        }
        let _ = run_cmd_timeout("tmux", &["-L", &sock, "source-file", conf_file], 5.0);
    }

    let _ = run_cmd_timeout("tmux", &["-L", &sock, "set-option", "-g", "remain-on-exit", "off"], 5.0);
    let _ = run_cmd_timeout("tmux", &["-L", &sock, "set-option", "-t", &target_eq, "remain-on-exit", "off"], 5.0);
    log_info(&format!("supervising isolated Chief (socket={sock} session={sess} auto_arm={auto_arm})"));

    #[cfg(unix)]
    unsafe {
        signal(SIGTERM, on_stop as *const () as usize);
        signal(SIGINT, on_stop as *const () as usize);
    }

    let mut last_agent_pid: Option<u32> = None;
    let mut missing_since: Option<i64> = None;
    let mut last_skip_log = 0i64;
    let mut last_mismatch_log: Option<(String, String, i64)> = None;

    loop {
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            log_info(&format!("received stop signal; exiting cleanly (socket={sock} session={sess})"));
            return ExitCode::SUCCESS;
        }
        if run_cmd_timeout("tmux", &["-L", &sock, "has-session", "-t", &target_eq], 5.0).0 != 0 {
            log_death(&sock, &err_log, &format!("isolated tmux server or session died unexpectedly (socket={sock} session={sess})"));
            return ExitCode::from(1);
        }
        let (_, pane_out, _) = run_cmd_timeout("tmux", &["-L", &sock, "list-panes", "-t", &target_eq, "-F", "#{pane_pid}|#{pane_dead}"], 5.0);
        let first = pane_out.lines().next().unwrap_or("").trim();
        let (pid_s, dead_s) = first.split_once('|').unwrap_or(("", ""));
        let Ok(pane_pid) = pid_s.parse::<u32>() else {
            log_death(&sock, &err_log, &format!("isolated Chief pane dead or missing (pane_info={first})"));
            return ExitCode::from(1);
        };
        if dead_s == "1" {
            log_death(&sock, &err_log, &format!("isolated Chief pane dead (pane_pid={pane_pid})"));
            return ExitCode::from(1);
        }
        #[cfg(unix)]
        if unsafe { kill(pane_pid as c_int, 0) } != 0 {
            log_death(&sock, &err_log, &format!("isolated Chief pane PID {pane_pid} no longer alive"));
            return ExitCode::from(1);
        }

        if auto_arm {
            if let Some(cur_pid) = find_leaf_agent_pid(Path::new("/proc"), pane_pid, "agy") {
                if let Some(prev) = last_agent_pid
                    && cur_pid != prev
                {
                    log_info(&format!("respawn detected (prev_pid={prev} new_pid={cur_pid}); triggering auto-arm"));
                    missing_since = None;
                    let _ = inject_arm_prompt(
                        &sock,
                        &sess,
                        pane_pid,
                        &conv_file,
                        &ready_rx,
                        &cd_file,
                        arm_cooldown,
                        &arm_prompt,
                        &mut last_mismatch_log,
                    );
                }
                last_agent_pid = Some(cur_pid);
            }
            if wait_event_running(Path::new("/proc"), None, &["pure-watch wait-event", "tmux-ai-engine.py wait-event"]) {
                // Intentionally keep `last_mismatch_log` here too (see `inject_arm_prompt`).
                missing_since = None;
            } else {
                let now = now_unix_i64();
                match missing_since {
                    None => missing_since = Some(now),
                    Some(ms) if now - ms >= missing_grace => {
                        let should_log = now - last_skip_log >= arm_cooldown;
                        match inject_arm_prompt(
                            &sock,
                            &sess,
                            pane_pid,
                            &conv_file,
                            &ready_rx,
                            &cd_file,
                            arm_cooldown,
                            &arm_prompt,
                            &mut last_mismatch_log,
                        ) {
                            None => missing_since = None,
                            Some("conv_mismatch") => {}
                            Some(reason) if should_log => {
                                log_info(&format!("auto-heal deferred (reason={reason})"));
                                last_skip_log = now;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }

        for _ in 0..10 {
            if STOP_REQUESTED.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_log_conv_mismatch_deduplicates_per_pair_and_window() {
        assert!(should_log_conv_mismatch(None, "aaa", "bbb", 1000, 600));
        assert!(!should_log_conv_mismatch(
            Some(("aaa", "bbb", 1000)),
            "aaa",
            "bbb",
            1599,
            600
        ));
        assert!(should_log_conv_mismatch(
            Some(("aaa", "bbb", 1000)),
            "aaa",
            "bbb",
            1600,
            600
        ));
        assert!(should_log_conv_mismatch(
            Some(("aaa", "bbb", 1000)),
            "ccc",
            "bbb",
            1005,
            600
        ));
        assert!(should_log_conv_mismatch(
            Some(("aaa", "bbb", 1000)),
            "aaa",
            "ddd",
            1005,
            600
        ));
        assert!(should_log_conv_mismatch(
            Some(("aaa", "bbb", 1000)),
            "aaa",
            "bbb",
            999,
            600
        ));
    }
}
