//! Chief of Staff session management, project bootstrap, and memory viewer.

use crate::{
    exec_replace, has_session, home_dir, is_executable, pure_engine_bin, run_cmd, sh_quote,
    toast_msg, which,
};
use std::env;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

fn chief_socket() -> String {
    env::var("CHIEF_TMUX_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "chief".to_string())
}

fn chief_session() -> String {
    env::var("CHIEF_TMUX_SESSION")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "chief".to_string())
}

fn has_chief_session(sock: &str, sess: &str) -> bool {
    Command::new("tmux")
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .env("TMUX_TMPDIR", "/tmp")
        .args(["-L", sock, "has-session", "-t", &format!("={sess}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn agy_boot_cmd(prompt: &str) -> String {
    let q = sh_quote(prompt);
    let inner = format!(
        "if command -v agy-safe >/dev/null 2>&1; then agy-safe --managed -i {q}; \
         elif command -v agy >/dev/null 2>&1; then agy --dangerously-skip-permissions -i {q}; fi; exec bash -l"
    );
    format!("bash -lc {}", sh_quote(&inner))
}

fn spawn_chief_read() {
    let eng = pure_engine_bin();
    if is_executable(&eng) {
        let _ = Command::new(eng)
            .env_remove("TMUX")
            .arg("chief-read")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

pub fn ensure_chief_server() {
    let sock = chief_socket();
    let sess = chief_session();
    if has_chief_session(&sock, &sess) {
        return;
    }

    if sock == "chief" && which("systemctl").is_some() {
        let sys_unit = Path::new("/etc/systemd/system/chief-core.service").is_file()
            || run_cmd("systemctl", &["cat", "chief-core.service"]).0 == 0;
        if sys_unit {
            let active = run_cmd("systemctl", &["is-active", "--quiet", "chief-core.service"]).0 == 0;
            if !active {
                let _ = run_cmd("sudo", &["-n", "systemctl", "start", "chief-core.service"]);
            }
            for _ in 0..20 {
                if has_chief_session(&sock, &sess) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        } else if run_cmd("systemctl", &["--user", "cat", "chief-core.service"]).0 == 0 {
            let _ = run_cmd("systemctl", &["--user", "start", "chief-core.service"]);
            for _ in 0..20 {
                if has_chief_session(&sock, &sess) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    let home = home_dir();
    let hermes = home.join("hermes");
    let dir = if hermes.is_dir() { hermes } else { home.clone() };
    let dir_s = dir.to_string_lossy().into_owned();
    let conf = home.join(".config/debian/chief-tmux.conf");
    let guard_local = home.join(".local/bin/chief-guard");
    let guard_deb = home.join(".config/debian/chief-guard");
    let guard = if is_executable(&guard_local) {
        Some(guard_local)
    } else if is_executable(&guard_deb) {
        Some(guard_deb)
    } else {
        None
    };

    let target_cmd = if let Some(g) = guard {
        format!(
            "env -u TMUX -u TMUX_PANE DISABLE_AUTO_TMUX=1 CHIEF_GUARD_IMMORTAL=1 CHIEF_GUARD_NO_SHELL=1 {} --continue",
            sh_quote(&g.to_string_lossy())
        )
    } else {
        let boot_prompt = "Read ~/.config/debian/assistant-brief.md, ~/.local/state/assistant/MEMORY.md, ~/.local/state/assistant/TASKS.md, ~/.local/state/assistant/HANDOFF.md, and ~/hermes/AGENTS.md, then run ~/.local/bin/pure-engine json. Greet me concisely in Traditional Chinese with 1-line status of each active worker/agent and top pending items from TASKS.md. Stay ready to orchestrate.";
        let q = sh_quote(boot_prompt);
        let inner = format!(
            "if command -v agy-safe >/dev/null 2>&1; then agy-safe --managed --continue || agy-safe --managed -i {q}; \
             elif command -v agy >/dev/null 2>&1; then agy --dangerously-skip-permissions --continue || agy --dangerously-skip-permissions -i {q}; fi; exec bash -l"
        );
        format!("env -u TMUX -u TMUX_PANE DISABLE_AUTO_TMUX=1 bash -lc {}", sh_quote(&inner))
    };

    let mut cmd = Command::new("tmux");
    cmd.env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .env("TMUX_TMPDIR", "/tmp")
        .args(["-L", &sock]);
    if conf.is_file() {
        cmd.args(["-f", &conf.to_string_lossy()]);
    }
    let _ = cmd
        .args(["new-session", "-d", "-s", &sess, "-n", "chief", "-c", &dir_s, &target_cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    if conf.is_file() {
        let _ = Command::new("tmux")
            .env_remove("TMUX")
            .env_remove("TMUX_PANE")
            .env("TMUX_TMPDIR", "/tmp")
            .args(["-L", &sock, "source-file", &conf.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    for args in [
        vec!["-L", &sock, "set-option", "-g", "remain-on-exit", "off"],
        vec!["-L", &sock, "set-option", "-t", &format!("={sess}"), "remain-on-exit", "off"],
    ] {
        let _ = Command::new("tmux")
            .env_remove("TMUX")
            .env_remove("TMUX_PANE")
            .env("TMUX_TMPDIR", "/tmp")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn ensure_assistant_session() {
    ensure_chief_server();
    let sock = chief_socket();
    let sess = chief_session();
    let home = home_dir();
    let hermes = home.join("hermes");
    let dir = if hermes.is_dir() { hermes } else { home.clone() };
    let dir_s = dir.to_string_lossy().into_owned();
    let portal_local = home.join(".local/bin/chief-portal");
    let portal_deb = home.join(".config/debian/chief-portal");
    let portal_cmd = if is_executable(&portal_local) {
        format!(
            "{} --socket {} --session {}",
            sh_quote(&portal_local.to_string_lossy()),
            sh_quote(&sock),
            sh_quote(&sess)
        )
    } else if is_executable(&portal_deb) {
        format!(
            "{} --socket {} --session {}",
            sh_quote(&portal_deb.to_string_lossy()),
            sh_quote(&sock),
            sh_quote(&sess)
        )
    } else {
        format!(
            "env -u TMUX -u TMUX_PANE TMUX_TMPDIR=/tmp tmux -L {} attach-session -t ={}",
            sh_quote(&sock),
            sh_quote(&sess)
        )
    };

    if !has_session("assistant") {
        let _ = run_cmd(
            "tmux",
            &["new-session", "-d", "-s", "assistant", "-n", "chief", "-c", &dir_s, &portal_cmd],
        );
    } else {
        let (_, wins, _) = run_cmd("tmux", &["list-windows", "-t", "=assistant", "-F", "#{window_index}"]);
        let has_w1 = wins.lines().any(|l| l.trim() == "1");
        if !has_w1 {
            let (rc, _, _) = run_cmd(
                "tmux",
                &["new-window", "-d", "-t", "=assistant:1", "-n", "chief", "-c", &dir_s, &portal_cmd],
            );
            if rc != 0 {
                let (_, new_wid, _) = run_cmd(
                    "tmux",
                    &["new-window", "-d", "-P", "-F", "#{window_id}", "-t", "=assistant:", "-n", "chief", "-c", &dir_s, &portal_cmd],
                );
                let wid = new_wid.trim();
                if !wid.is_empty() {
                    let _ = run_cmd("tmux", &["move-window", "-d", "-s", wid, "-t", "=assistant:1"]);
                }
            }
        } else {
            let (_, pinfo, _) = run_cmd(
                "tmux",
                &["list-panes", "-t", "=assistant:1", "-F", "#{pane_start_command}|#{pane_pid}|#{pane_dead}"],
            );
            let line = pinfo.lines().next().unwrap_or("");
            let mut parts = line.splitn(3, '|');
            let pstart = parts.next().unwrap_or("");
            let ppid = parts.next().unwrap_or("");
            let pdead = parts.next().unwrap_or("");
            let mut is_portal = pstart.contains("chief-portal");
            if !is_portal && !ppid.is_empty()
                && let Ok(raw) = fs::read(format!("/proc/{ppid}/cmdline"))
                && String::from_utf8_lossy(&raw).contains("chief-portal")
            {
                is_portal = true;
            }
            if is_portal {
                if pdead == "1" {
                    let _ = run_cmd(
                        "tmux",
                        &["respawn-pane", "-k", "-t", "=assistant:1.1", "-c", &dir_s, &portal_cmd],
                    );
                }
            } else {
                let (_, new_wid, _) = run_cmd(
                    "tmux",
                    &["new-window", "-d", "-P", "-F", "#{window_id}", "-t", "=assistant:", "-n", "chief", "-c", &dir_s, &portal_cmd],
                );
                let wid = new_wid.trim();
                if !wid.is_empty() {
                    let _ = run_cmd("tmux", &["swap-window", "-d", "-s", wid, "-t", "=assistant:1"]);
                }
            }
        }
    }

    let _ = run_cmd("tmux", &["rename-window", "-t", "=assistant:1", "chief"]);
    let _ = run_cmd("tmux", &["set-window-option", "-t", "=assistant:1", "automatic-rename", "off"]);
    let _ = run_cmd("tmux", &["set-window-option", "-t", "=assistant:1", "allow-rename", "off"]);
}

pub fn cmd_assistant(client_arg: &str) {
    let client = if client_arg.starts_with("#{") { "" } else { client_arg };
    spawn_chief_read();
    let sock = chief_socket();
    let sock_marker = format!("/{sock},");
    if env::var("TMUX").is_ok_and(|t| t.contains(&sock_marker)) {
        toast_msg("✦ Already in isolated Chief", 2500, "info");
        return;
    }
    let in_tmux = env::var("TMUX").is_ok_and(|t| !t.is_empty());
    if in_tmux || !client.is_empty() {
        ensure_assistant_session();
        let mut cur_args = vec!["display-message"];
        if !client.is_empty() {
            cur_args.extend(["-c", client]);
        }
        cur_args.extend(["-p", "#{session_name}:#{window_index}"]);
        let cur_ref = run_cmd("tmux", &cur_args).1.trim().to_string();

        if cur_ref == "assistant:1" {
            let prev = run_cmd("tmux", &["show-options", "-gqv", "@chief_prev_target"])
                .1
                .trim()
                .to_string();
            let all_wins = run_cmd("tmux", &["list-windows", "-a", "-F", "#{session_name}:#{window_index}"]).1;
            if !prev.is_empty() && prev != "assistant:1" && all_wins.lines().any(|l| l == prev) {
                let prev_sess = prev.split(':').next().unwrap_or(&prev);
                let _ = run_cmd("tmux", &["select-window", "-t", &format!("={prev}")]);
                let mut sw = vec!["switch-client"];
                if !client.is_empty() {
                    sw.extend(["-c", client]);
                }
                let target = format!("={prev_sess}");
                sw.extend(["-t", target.as_str()]);
                let _ = run_cmd("tmux", &sw);
                return;
            }
            if !prev.is_empty() {
                let prev_sess = prev.split(':').next().unwrap_or(&prev);
                if prev_sess != "assistant" && has_session(prev_sess) {
                    let mut sw = vec!["switch-client"];
                    if !client.is_empty() {
                        sw.extend(["-c", client]);
                    }
                    let target = format!("={prev_sess}");
                    sw.extend(["-t", target.as_str()]);
                    let _ = run_cmd("tmux", &sw);
                    return;
                }
            }
            let other_aw = run_cmd("tmux", &["list-windows", "-t", "=assistant", "-F", "#{window_index}"])
                .1
                .lines()
                .find(|l| !l.trim().is_empty() && l.trim() != "1")
                .map(|l| l.trim().to_string());
            if let Some(aw) = other_aw {
                let _ = run_cmd("tmux", &["select-window", "-t", &format!("=assistant:{aw}")]);
                return;
            }
            let alt_s = run_cmd("tmux", &["list-sessions", "-F", "#{session_name}"])
                .1
                .lines()
                .find(|l| {
                    let s = l.trim();
                    !s.is_empty() && s != "assistant" && s != "chief-popup"
                })
                .map(|l| l.trim().to_string());
            if let Some(alt) = alt_s {
                let mut sw = vec!["switch-client"];
                if !client.is_empty() {
                    sw.extend(["-c", client]);
                }
                let target = format!("={alt}");
                sw.extend(["-t", target.as_str()]);
                let _ = run_cmd("tmux", &sw);
                return;
            }
            toast_msg("✦ Already on Chief Page 1", 2000, "info");
            return;
        }

        if !cur_ref.is_empty() {
            let _ = run_cmd("tmux", &["set-option", "-gq", "@chief_prev_target", &cur_ref]);
        }
        let _ = run_cmd("tmux", &["select-window", "-t", "=assistant:1"]);
        let mut sw = vec!["switch-client"];
        if !client.is_empty() {
            sw.extend(["-c", client]);
        }
        sw.extend(["-t", "=assistant"]);
        let _ = run_cmd("tmux", &sw);
        return;
    }
    cmd_assistant_boot();
}

pub fn cmd_assistant_boot() {
    spawn_chief_read();
    ensure_assistant_session();
    if env::var("TMUX").is_ok_and(|t| !t.is_empty()) {
        cmd_assistant("");
        return;
    }
    print!("\x1b[2J\x1b[H");
    let _ = std::io::stdout().flush();
    let mut cmd = Command::new("tmux");
    cmd.args(["attach-session", "-t", "=assistant", ";", "select-window", "-t", "=assistant:1"]);
    let _ = exec_replace(cmd);
}

pub fn cmd_chief_popup() -> i32 {
    let eng = pure_engine_bin();
    if is_executable(&eng) {
        let _ = Command::new(eng)
            .env_remove("TMUX")
            .args(["track", "chief_popup"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    spawn_chief_read();
    ensure_chief_server();
    let sock = chief_socket();
    let sess = chief_session();
    let mut cmd = Command::new("tmux");
    cmd.env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .env("TMUX_TMPDIR", "/tmp")
        .args(["-L", &sock, "attach-session", "-t", &format!("={sess}")]);
    exec_replace(cmd)
}

pub fn cmd_init_projects() {
    let home = home_dir();
    let pick_dir = |rel: &str| {
        let p = home.join(rel);
        if p.is_dir() { p } else { home.clone() }.to_string_lossy().into_owned()
    };
    let pure_dir = pick_dir("pure");
    let hermes_dir = pick_dir("hermes");
    let lp_dir = pick_dir("Taiwan-proxy/Taiwan-proxy");
    let jn_dir = pick_dir("janenut");

    if !has_session("system") {
        let _ = run_cmd("tmux", &["new-session", "-d", "-s", "system", "-c", &pure_dir, "-n", "tmux"]);
        let _ = run_cmd("tmux", &["new-window", "-d", "-t", "=system:", "-c", &hermes_dir, "-n", "win11"]);
    } else if !run_cmd("tmux", &["list-windows", "-t", "=system", "-F", "#{window_name}"])
        .1
        .lines()
        .any(|l| l == "win11")
    {
        let _ = run_cmd("tmux", &["new-window", "-d", "-t", "=system:", "-c", &hermes_dir, "-n", "win11"]);
    }

    let lp_prompt = "You are the LivePilot/Taiwan-proxy engineer (livepilot:core). Read AGENTS.md, WORK-STATUS.md (top 80 lines), docs/00-start/BRIEF.md, and server/netlog/backlog.json. Report current status and top items concisely in English and stay ready. Read-only until instructed: do not modify files, touch Mac VM, or build installers.";
    let jn_dev_prompt = "You are the Janenut Store engineer (janenut:dev). Read HANDOFF.md, README.md, data/shop.json, and run git status -s && git log -n 5 --oneline. Report current status concisely in English and stay ready. Read-only until instructed; never stop or restart janenut-web or janenut-tunnel.";
    let jn_mkt_prompt = "You are the Janenut Store marketing specialist (janenut:marketing). Read HANDOFF.md, data/shop.json, data/products.json, and docs/marketing/ if present. Report current status concisely in English and stay ready. Never touch site code (server/public/data/.env) or services, never include owner personal name, and never fabricate reviews/sales.";

    if !has_session("livepilot") {
        let cmd = agy_boot_cmd(lp_prompt);
        let _ = run_cmd("tmux", &["new-session", "-d", "-s", "livepilot", "-c", &lp_dir, "-n", "core", &cmd]);
    }
    if !has_session("janenut") {
        let d_cmd = agy_boot_cmd(jn_dev_prompt);
        let m_cmd = agy_boot_cmd(jn_mkt_prompt);
        let _ = run_cmd("tmux", &["new-session", "-d", "-s", "janenut", "-c", &jn_dir, "-n", "dev", &d_cmd]);
        let _ = run_cmd("tmux", &["new-window", "-d", "-t", "=janenut:", "-c", &jn_dir, "-n", "marketing", &m_cmd]);
    } else if !run_cmd("tmux", &["list-windows", "-t", "=janenut", "-F", "#{window_name}"])
        .1
        .lines()
        .any(|l| l == "marketing")
    {
        let m_cmd = agy_boot_cmd(jn_mkt_prompt);
        let _ = run_cmd("tmux", &["new-window", "-d", "-t", "=janenut:", "-c", &jn_dir, "-n", "marketing", &m_cmd]);
    }
    toast_msg("✦ workspaces ready: system · livepilot · janenut", 3200, "done");
}

pub fn cmd_memory() {
    let mem_dir = home_dir().join(".local/state/assistant");
    if !mem_dir.is_dir() {
        println!("\x1b[1;33mNo assistant memory found in {}\x1b[0m", mem_dir.display());
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            crate::wait_any_key("Press any key to close...");
        }
        return;
    }
    let mut content = String::new();
    content.push_str("══════════════════════════════════════════════════════════════\n");
    content.push_str("  ✦ CHIEF OF STAFF — LIVE TASKS, HANDOFF & PERMANENT MEMORY\n");
    content.push_str("══════════════════════════════════════════════════════════════\n\n");
    for name in ["TASKS.md", "HANDOFF.md", "MEMORY.md"] {
        let p = mem_dir.join(name);
        if let Ok(txt) = fs::read_to_string(&p) {
            content.push_str(&format!("━━━ {name} ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"));
            content.push_str(&txt);
            content.push_str("\n\n");
        }
    }
    if !std::io::stdout().is_terminal() {
        print!("{content}");
        return;
    }
    let (tmp, mut f) = match pure_common::fs::create_unique_temp_0600(&mem_dir, true, "pure-hub-mem") {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("pure-hub: failed creating private memory temp file: {e}");
            return;
        }
    };
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        eprintln!("pure-hub: failed writing private memory temp file: {e}");
        return;
    }
    drop(f);
    let ts = tmp.to_string_lossy().into_owned();
    let pager = if which("batcat").is_some() {
        ("batcat", vec!["--language=markdown", "--style=plain", "--paging=always", "--color=always", &ts])
    } else if which("bat").is_some() {
        ("bat", vec!["--language=markdown", "--style=plain", "--paging=always", "--color=always", &ts])
    } else {
        ("less", vec!["-R", &ts])
    };
    let _ = Command::new(pager.0).args(&pager.1).status();
    let _ = fs::remove_file(&tmp);
}
