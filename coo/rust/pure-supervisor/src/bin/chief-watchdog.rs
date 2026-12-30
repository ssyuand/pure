use pure_supervisor::{
    build_run_as_user_env_args, evaluate_discord_health_warnings, leaf_agent_conv_id,
    now_unix_i64, pane_safe_for_auto_arm, pane_tree_matches_any, read_cooldown_ts,
    read_pinned_conv_id_owned, run_cmd_timeout, run_shared_selftest, short_conv_id,
    should_skip_auto_arm_for_conv_mismatch, try_claim_auto_arm_cooldown, utc_now_iso,
    wait_event_running,
};
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_ARM_PROMPT: &str = "Auto-arm after boot/resurrection: immediately arm your background Discord hook via ~/.local/bin/pure-watch wait-event --timeout 21600 --interval 0.05 --coalesce 0.35 --coalesce-max 1.0, process any unread messages if present, and stay silent if the inbox is empty.";

fn log(msg: &str) {
    println!("{} [chief-watchdog] {msg}", utc_now_iso());
}

fn current_uid() -> u32 {
    pure_common::fs::current_euid()
}

fn current_user() -> Result<String, String> {
    let (rc, out, err) = run_cmd_timeout("id", &["-un"], 3.0);
    let s = out.trim().to_string();
    if rc != 0 || s.is_empty() {
        return Err(format!("failed to determine current user (rc={rc}): {}", err.trim()));
    }
    Ok(s)
}

fn lookup_user(name: &str) -> Result<(u32, u32, String), String> {
    let (rc, out, _) = run_cmd_timeout("getent", &["passwd", name], 3.0);
    if rc != 0 || out.trim().is_empty() {
        return Err(format!("user not found: {name}"));
    }
    let parts: Vec<&str> = out.trim().split(':').collect();
    if parts.len() < 6 {
        return Err(format!("malformed passwd line for {name}"));
    }
    let uid = parts[2].parse::<u32>().map_err(|_| "invalid uid")?;
    let gid = parts[3].parse::<u32>().map_err(|_| "invalid gid")?;
    Ok((uid, gid, parts[5].to_string()))
}

fn run_as_user(user_name: &str, user_home: &str, user_uid: u32, cmd: &[&str], timeout_s: f64) -> (i32, String, String) {
    let me = match current_user() {
        Ok(u) => u,
        Err(e) => return (1, String::new(), e),
    };
    let env_args = match build_run_as_user_env_args(user_name, user_home, user_uid, cmd) {
        Ok(a) => a,
        Err(e) => return (2, String::new(), e.to_string()),
    };
    let env_refs: Vec<&str> = env_args.iter().map(String::as_str).collect();
    if me == user_name {
        run_cmd_timeout("env", &env_refs, timeout_s)
    } else if current_uid() == 0 {
        let mut args = vec!["-u", user_name, "--", "env"];
        args.extend_from_slice(&env_refs);
        run_cmd_timeout("runuser", &args, timeout_s)
    } else {
        let mut args = vec!["-n", "-u", user_name, "--", "env"];
        args.extend_from_slice(&env_refs);
        run_cmd_timeout("sudo", &args, timeout_s)
    }
}

fn run_systemctl_sys(args: &[&str], dry_run: bool) -> (i32, String, String) {
    if dry_run {
        log(&format!("[dry-run] would run: systemctl {}", args.join(" ")));
        return (0, String::new(), String::new());
    }
    if current_uid() == 0 {
        run_cmd_timeout("systemctl", args, 15.0)
    } else {
        let mut full = vec!["-n", "systemctl"];
        full.extend_from_slice(args);
        run_cmd_timeout("sudo", &full, 15.0)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut service = env::var("CHIEF_WATCHDOG_SERVICE").unwrap_or_else(|_| "chief-core.service".into());
    let mut sock = env::var("CHIEF_WATCHDOG_SOCKET").unwrap_or_else(|_| "chief".into());
    let mut sess = env::var("CHIEF_WATCHDOG_SESSION").unwrap_or_else(|_| "chief".into());
    let mut user_name = match env::var("CHIEF_WATCHDOG_USER")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("SUDO_USER").ok().filter(|s| !s.is_empty()))
    {
        Some(u) => u,
        None => match current_user() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("[chief-watchdog] ERROR: {e}");
                return ExitCode::from(1);
            }
        },
    };
    let mut stop_file_opt: Option<String> = None;
    let mut claim_cooldown_path: Option<String> = None;
    let mut claim_now: Option<i64> = None;
    let mut claim_cd_sec: i64 = 45;
    let mut dry_run = false;
    let mut skip_discord = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => return ExitCode::from(run_shared_selftest() as u8),
            "--claim-cooldown" => { if let Some(v) = args.get(i + 1) { claim_cooldown_path = Some(v.clone()); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--claim-cooldown=") => claim_cooldown_path = Some(s["--claim-cooldown=".len()..].into()),
            "--now" => { if let Some(v) = args.get(i + 1) { claim_now = Some(match v.parse::<i64>() { Ok(n) => n, Err(_) => return ExitCode::from(2) }); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--now=") => claim_now = Some(match s["--now=".len()..].parse::<i64>() { Ok(n) => n, Err(_) => return ExitCode::from(2) }),
            "--cooldown-sec" => { if let Some(v) = args.get(i + 1) { claim_cd_sec = match v.parse::<i64>() { Ok(n) => n, Err(_) => return ExitCode::from(2) }; i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--cooldown-sec=") => claim_cd_sec = match s["--cooldown-sec=".len()..].parse::<i64>() { Ok(n) => n, Err(_) => return ExitCode::from(2) },
            "-h" | "--help" => {
                println!("Usage: chief-watchdog [--service NAME] [--socket NAME] [--session NAME] [--user USER] [--stop-file PATH] [--cmd-pattern REGEX] [--dry-run] [--skip-discord] [--selftest]");
                return ExitCode::SUCCESS;
            }
            "--dry-run" => dry_run = true,
            "--skip-discord" => skip_discord = true,
            "--service" => { if let Some(v) = args.get(i + 1) { service = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--service=") => service = s["--service=".len()..].into(),
            "--socket" => { if let Some(v) = args.get(i + 1) { sock = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--socket=") => sock = s["--socket=".len()..].into(),
            "--session" => { if let Some(v) = args.get(i + 1) { sess = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--session=") => sess = s["--session=".len()..].into(),
            "--user" => { if let Some(v) = args.get(i + 1) { user_name = v.clone(); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--user=") => user_name = s["--user=".len()..].into(),
            "--stop-file" => { if let Some(v) = args.get(i + 1) { stop_file_opt = Some(v.clone()); i += 1; } else { return ExitCode::from(2); } }
            s if s.starts_with("--stop-file=") => stop_file_opt = Some(s["--stop-file=".len()..].into()),
            "--cmd-pattern" => { if args.get(i + 1).is_some() { i += 1; } }
            s if s.starts_with("--cmd-pattern=") => {}
            other => {
                eprintln!("[chief-watchdog] Unknown option: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if let Some(cd_path) = claim_cooldown_path {
        let ts = claim_now.unwrap_or_else(now_unix_i64);
        return handle_claim_cooldown(Path::new(&cd_path), ts, claim_cd_sec);
    }

    let (user_uid, user_gid, user_home) = match lookup_user(&user_name) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[chief-watchdog] ERROR: {e}");
            return ExitCode::from(1);
        }
    };
    let stop_file = stop_file_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&user_home).join(".local/state/assistant/chief-guard.stop"));
    if stop_file.exists() {
        log(&format!("intentional stop sentinel present ({}); skipping revival", stop_file.display()));
        return ExitCode::SUCCESS;
    }

    let target_eq = format!("={sess}");
    let mut revived = false;
    let mut active_pane_pid: Option<u32> = None;
    let (rc_act, _, _) = run_cmd_timeout("systemctl", &["is-active", "--quiet", &service], 5.0);
    if rc_act != 0 {
        log(&format!("service {service} is inactive; reviving via systemctl start"));
        run_systemctl_sys(&["start", &service], dry_run);
        revived = true;
        if !dry_run {
            for _ in 0..10 {
                if run_as_user(&user_name, &user_home, user_uid, &["tmux", "-L", &sock, "has-session", "-t", &target_eq], 5.0).0 == 0 {
                    log(&format!("revived {service} and confirmed isolated session ={sess} on socket {sock}"));
                    break;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    }

    if !revived {
        if run_as_user(&user_name, &user_home, user_uid, &["tmux", "-L", &sock, "has-session", "-t", &target_eq], 5.0).0 != 0 {
            log(&format!("isolated session ={sess} missing on socket {sock} while {service} active; restarting {service}"));
            run_systemctl_sys(&["restart", &service], dry_run);
        } else {
            let (_, pane_out, _) = run_as_user(
                &user_name,
                &user_home,
                user_uid,
                &["tmux", "-L", &sock, "list-panes", "-t", &target_eq, "-F", "#{pane_pid}|#{pane_dead}"],
                5.0,
            );
            let first = pane_out.lines().next().unwrap_or("").trim();
            let (pid_s, dead_s) = first.split_once('|').unwrap_or(("", ""));
            let Ok(pane_pid) = pid_s.parse::<u32>() else {
                log(&format!("isolated pane dead/missing (pane_info={first}); restarting {service}"));
                run_systemctl_sys(&["restart", &service], dry_run);
                return ExitCode::SUCCESS;
            };
            if dead_s == "1" {
                log(&format!("isolated pane dead (pane_pid={pane_pid}); restarting {service}"));
                run_systemctl_sys(&["restart", &service], dry_run);
            } else if !pane_tree_matches_any(Path::new("/proc"), pane_pid, &["chief-guard", "agy-safe", "agy"]) {
                log(&format!("degraded pane detected (pane_pid={pane_pid}); restarting {service}"));
                run_systemctl_sys(&["restart", &service], dry_run);
            } else {
                active_pane_pid = Some(pane_pid);
            }
        }
    }

    if !skip_discord && Path::new(&format!("/run/user/{user_uid}/bus")).exists() {
        let en_rc = run_as_user(&user_name, &user_home, user_uid, &["systemctl", "--user", "is-enabled", "--quiet", "chief-discord.service"], 5.0).0;
        if en_rc == 0 {
            let act_rc = run_as_user(&user_name, &user_home, user_uid, &["systemctl", "--user", "is-active", "--quiet", "chief-discord.service"], 5.0).0;
            if act_rc != 0 {
                log(&format!("chief-discord.service inactive for user {user_name}; restarting"));
                if dry_run {
                    log("[dry-run] would run: systemctl --user restart chief-discord.service");
                } else {
                    let _ = run_as_user(&user_name, &user_home, user_uid, &["systemctl", "--user", "restart", "chief-discord.service"], 10.0);
                }
            }
        }

        let discord_bin = PathBuf::from(&user_home).join(".local/bin/pure-discord");
        if discord_bin.is_file() {
            let bin_s = discord_bin.to_string_lossy().into_owned();
            let (_, h_out, _) = run_as_user(&user_name, &user_home, user_uid, &[&bin_s, "health", "--json"], 10.0);
            if h_out.trim().is_empty() {
                log("WARNING: pure-discord health --json produced no output");
            } else {
                let ack_max = env::var("CHIEF_WATCHDOG_ACK_MAX_AGE_S").ok().and_then(|s| s.parse().ok()).unwrap_or(90.0);
                let lag_max = env::var("CHIEF_WATCHDOG_INBOX_MAX_LAG_S").ok().and_then(|s| s.parse().ok()).unwrap_or(180.0);
                for w in evaluate_discord_health_warnings(&h_out, ack_max, lag_max) {
                    log(&w);
                }
            }
        }

        if !wait_event_running(Path::new("/proc"), Some(user_uid), &["pure-watch wait-event", "tmux-ai-engine.py wait-event"]) {
            log("WARNING: chief wait-event watcher missing");
            if dry_run {
                log(&format!("[dry-run] would evaluate/auto-arm missing wait-event on Chief pane (socket={sock} session={sess})"));
            } else {
                let conv_file = env::var("CHIEF_GUARD_CONV_FILE")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| {
                        let state_dir = env::var("CHIEF_GUARD_STATE_DIR")
                            .map(PathBuf::from)
                            .unwrap_or_else(|_| PathBuf::from(&user_home).join(".local/state/assistant"));
                        state_dir.join("chief-conversation-id")
                    });
                let conv_owner = (current_uid() == 0 && user_uid != 0).then_some((user_uid, user_gid));
                let pinned = match read_pinned_conv_id_owned(&conv_file, conv_owner) {
                    Ok(v) => v,
                    Err(e) => {
                        log(&format!(
                            "WARNING: refusing unsafe pinned conv id {}: {e}",
                            conv_file.display()
                        ));
                        return ExitCode::SUCCESS;
                    }
                };
                let mut conv_checked = false;
                let mut conv_mismatched = false;
                if let Some(pid) = active_pane_pid {
                    let active = leaf_agent_conv_id(Path::new("/proc"), pid);
                    conv_checked = true;
                    if should_skip_auto_arm_for_conv_mismatch(pinned.as_deref(), active.as_deref()) {
                        if let (Some(p), Some(a)) = (pinned.as_deref(), active.as_deref()) {
                            log(&format!(
                                "SKIP auto-arm: conv_mismatch pinned={} active={} (pane awaits cutover; auto-arm paused)",
                                short_conv_id(p),
                                short_conv_id(a)
                            ));
                        }
                        conv_mismatched = true;
                    }
                }
                if !conv_mismatched {
                    let cd_sec: i64 = env::var("CHIEF_WATCHDOG_ARM_COOLDOWN_SEC").ok().and_then(|s| s.parse().ok()).unwrap_or(45);
                    let cd_file = PathBuf::from(&user_home).join(".local/state/tmux-ai/last-auto-arm.ts");
                    let now = now_unix_i64();
                    let last = if current_uid() == 0 && user_uid != 0 {
                        match pure_common::fs::read_file_nofollow_owned(&cd_file, Some((user_uid, user_gid)), 4096) {
                            Ok(Some(raw)) => raw
                                .chars()
                                .filter(|c| c.is_ascii_digit())
                                .collect::<String>()
                                .parse::<i64>()
                                .unwrap_or(0),
                            Ok(None) => 0,
                            Err(e) => {
                                log(&format!("WARNING: refusing unsafe cooldown read {}: {e}", cd_file.display()));
                                return ExitCode::SUCCESS;
                            }
                        }
                    } else {
                        read_cooldown_ts(&cd_file)
                    };
                    if last <= now && now.saturating_sub(last) < cd_sec {
                        log(&format!("SKIPPED_HEAL: cooldown elapsed={}s<{cd_sec}s", now.saturating_sub(last)));
                    } else {
                        let (_, pid_out, _) = run_as_user(&user_name, &user_home, user_uid, &["tmux", "-L", &sock, "list-panes", "-t", &target_eq, "-F", "#{pane_id}|#{pane_pid}"], 5.0);
                        let first = pid_out.lines().next().unwrap_or("").trim();
                        let (pane_id, pane_pid_s) = first.split_once('|').unwrap_or((first, ""));
                        if !conv_checked
                            && let Ok(pid) = pane_pid_s.parse::<u32>()
                        {
                            let active = leaf_agent_conv_id(Path::new("/proc"), pid);
                            if should_skip_auto_arm_for_conv_mismatch(pinned.as_deref(), active.as_deref()) {
                                if let (Some(p), Some(a)) = (pinned.as_deref(), active.as_deref()) {
                                    log(&format!(
                                        "SKIP auto-arm: conv_mismatch pinned={} active={} (pane awaits cutover; auto-arm paused)",
                                        short_conv_id(p),
                                        short_conv_id(a)
                                    ));
                                }
                                conv_mismatched = true;
                            }
                        }
                        if !conv_mismatched && !pane_id.is_empty() {
                            let (_, cap, _) = run_as_user(&user_name, &user_home, user_uid, &["tmux", "-L", &sock, "capture-pane", "-p", "-t", pane_id], 5.0);
                            match pane_safe_for_auto_arm("for shortcuts", &cap) {
                                Ok(()) => {
                                    let claim_res = if current_uid() == 0 && user_uid != 0 {
                                        match env::current_exe() {
                                            Ok(exe) => {
                                                let self_exe = exe.to_string_lossy().into_owned();
                                                let cd_s = cd_file.to_string_lossy().into_owned();
                                                let now_s = now.to_string();
                                                let cd_sec_s = cd_sec.to_string();
                                                let (rc, _out, err) = run_as_user(&user_name, &user_home, user_uid, &[&self_exe, "--claim-cooldown", &cd_s, "--now", &now_s, "--cooldown-sec", &cd_sec_s], 5.0);
                                                match rc {
                                                    0 => Ok(true),
                                                    10 => Ok(false),
                                                    _ => Err(format!("user-context cooldown claim failed (rc={rc}): {}", err.trim())),
                                                }
                                            }
                                            Err(e) => Err(format!("resolve current_exe failed: {e}")),
                                        }
                                    } else {
                                        try_claim_auto_arm_cooldown(&cd_file, now, cd_sec, None)
                                    };
                                    match claim_res {
                                        Ok(false) => {
                                            log(&format!("SKIPPED_HEAL: cooldown active for {}", cd_file.display()));
                                        }
                                        Err(e) => {
                                            log(&format!("WARNING: failed updating cooldown {}: {e}", cd_file.display()));
                                        }
                                        Ok(true) => {
                                            let prompt = env::var("CHIEF_WATCHDOG_ARM_PROMPT").unwrap_or_else(|_| DEFAULT_ARM_PROMPT.into());
                                            if run_as_user(&user_name, &user_home, user_uid, &["tmux", "-L", &sock, "send-keys", "-t", pane_id, "-l", "--", &prompt], 5.0).0 == 0 {
                                                std::thread::sleep(Duration::from_millis(200));
                                                let _ = run_as_user(&user_name, &user_home, user_uid, &["tmux", "-L", &sock, "send-keys", "-t", pane_id, "Enter"], 5.0);
                                                log(&format!("HEALED: auto-armed missing wait-event on Chief pane (socket={sock} pane={pane_id})"));
                                            }
                                        }
                                    }
                                }
                                Err(reason) => log(&format!("SKIPPED_HEAL: pane not safe (reason={reason})")),
                            }
                        }
                    }
                }
            }
        }
    }

    ExitCode::SUCCESS
}

fn handle_claim_cooldown(cd_file: &Path, now: i64, cd_sec: i64) -> ExitCode {
    match try_claim_auto_arm_cooldown(cd_file, now, cd_sec, None) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(10),
        Err(e) => {
            eprintln!("[chief-watchdog] ERROR: {e}");
            ExitCode::from(1)
        }
    }
}
