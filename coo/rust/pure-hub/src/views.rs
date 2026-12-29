//! Status strip, error log viewer, usage, fleet, and agy quota views.

use crate::{
    C_BOLD, C_DIM, C_MAUVE, C_RESET, C_SKY, error_log_path, git_summary, home_dir, is_executable,
    pure_engine_bin, read_key_safe, run_cmd, strip_ansi, wait_any_key, which,
};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn get_status(dir: &str, width: usize) -> String {
    if width < 105 {
        return String::new();
    }
    let eng = pure_engine_bin();
    if is_executable(&eng) {
        let es = eng.to_string_lossy().into_owned();
        let ws = width.to_string();
        let (rc, out, _) = run_cmd(&es, &["hub-status", dir, &ws]);
        if rc == 0 {
            return out;
        }
    }
    // Minimal native fallback if pure-engine is absent.
    let mut out = String::new();
    if !dir.is_empty() && Path::new(dir).is_dir() {
        let home = home_dir().to_string_lossy().into_owned();
        let bname = if dir == home {
            "~"
        } else {
            let trimmed = dir.trim_end_matches('/');
            if trimmed.is_empty() {
                "/"
            } else {
                trimmed.rsplit('/').next().unwrap_or(trimmed)
            }
        };
        let gs = git_summary(dir);
        if !gs.is_empty() {
            if gs.ends_with('*') {
                out.push_str(&format!("#[fg=#9399b2,bg=#181825] {bname} #[fg=#94e2d5,bg=#181825]({gs}) "));
            } else {
                out.push_str(&format!("#[fg=#9399b2,bg=#181825] {bname} #[fg=#cba6f7,bg=#181825]({gs}) "));
            }
        } else {
            out.push_str(&format!("#[fg=#9399b2,bg=#181825] {bname} "));
        }
    }
    out
}

pub fn format_errors_text(limit: usize) -> String {
    let eng = pure_engine_bin();
    if is_executable(&eng) {
        let es = eng.to_string_lossy().into_owned();
        let lim = limit.to_string();
        let (rc, out, _) = run_cmd(&es, &["errors", &lim]);
        if rc == 0 && !out.trim().is_empty() {
            return out;
        }
    }
    let path = error_log_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return "  (No error log yet)\n".to_string();
    };
    let lines: Vec<&str> = raw.lines().collect();
    if lines.is_empty() {
        return "  (No error log yet)\n".to_string();
    }
    let start = lines.len().saturating_sub(limit);
    let mut out = String::new();
    for ln in &lines[start..] {
        out.push_str(ln);
        out.push('\n');
    }
    out
}

pub fn cmd_errors() {
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !interactive {
        print!("{}", format_errors_text(40));
        return;
    }
    loop {
        print!("\x1b[2J\x1b[H");
        println!("\n  {C_BOLD}{C_SKY}✦ AI Workbench Error Log{C_RESET}");
        println!("  {C_DIM}────────────────────────────────────────────────────────────────────{C_RESET}\n");
        print!("{}", format_errors_text(40));
        println!("\n  {C_DIM}[r] Refresh  │  [c] Clear Log  │  [q / Esc] Close{C_RESET}");
        let _ = std::io::stdout().flush();
        match read_key_safe().as_deref() {
            Some("c") | Some("C") => {
                let eng = pure_engine_bin();
                if is_executable(&eng) {
                    let _ = run_cmd(&eng.to_string_lossy(), &["clear-errors"]);
                } else {
                    let _ = fs::write(error_log_path(), b"");
                }
            }
            Some("r") | Some("R") => continue,
            Some("q") | Some("Q") | Some("ESC") | None => break,
            _ => {}
        }
    }
}

pub fn cmd_usage(days: &str) {
    let eng = pure_engine_bin();
    let (_, out, err) = run_cmd(&eng.to_string_lossy(), &["usage", days]);
    let body = if !out.trim().is_empty() { out } else { err };
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        println!("\x1b[2J\x1b[H\n{body}\n");
        wait_any_key("Press any key to close...");
    } else {
        println!("{body}");
    }
}

pub fn cmd_fleet_view(remote: bool) {
    let eng = pure_engine_bin();
    let args: Vec<&str> = if remote {
        vec!["fleet", "--remote"]
    } else {
        vec!["fleet"]
    };
    let (_, out, err) = run_cmd(&eng.to_string_lossy(), &args);
    let body = if !out.trim().is_empty() { out } else { err };
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        println!("\x1b[2J\x1b[H\n{body}\n");
        wait_any_key("Press any key to close...");
    } else {
        println!("{body}");
    }
}

pub fn quota_cache_path() -> std::path::PathBuf {
    home_dir().join(".local/state/tmux-ai/agy-usage-cache.txt")
}

fn first_percent(line: &str) -> Option<String> {
    let b = line.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'%' {
            let mut s = i;
            while s > 0 && b[s - 1].is_ascii_digit() {
                s -= 1;
            }
            if s < i {
                return Some(line[s..=i].to_string());
            }
        }
    }
    None
}

pub fn parse_quota_summary(raw: &str) -> Option<String> {
    let clean = strip_ansi(raw);
    let mut g5 = None;
    let mut gw = None;
    let mut c5 = None;
    let mut cw = None;
    for ln in clean.lines() {
        if ln.contains("Gemini") && ln.contains("Five Hour") {
            if let Some(p) = first_percent(ln) {
                g5 = Some(p);
            }
        } else if ln.contains("Gemini") && ln.contains("Weekly") {
            if let Some(p) = first_percent(ln) {
                gw = Some(p);
            }
        } else if (ln.contains("Claude") || ln.contains("GPT")) && ln.contains("Five Hour") {
            if let Some(p) = first_percent(ln) {
                c5 = Some(p);
            }
        } else if (ln.contains("Claude") || ln.contains("GPT")) && ln.contains("Weekly")
            && let Some(p) = first_percent(ln)
        {
            cw = Some(p);
        }
    }
    let mut parts = Vec::new();
    if g5.is_some() || gw.is_some() {
        let mut gp = Vec::new();
        if let Some(v) = g5 {
            gp.push(format!("5h {v}"));
        }
        if let Some(v) = gw {
            gp.push(format!("7d {v}"));
        }
        parts.push(format!("Gemini {}", gp.join(" · ")));
    }
    if c5.is_some() || cw.is_some() {
        if c5.is_some() && c5 == cw {
            parts.push(format!("Claude/GPT {}", c5.unwrap_or_default()));
        } else {
            let mut cp = Vec::new();
            if let Some(v) = c5 {
                cp.push(format!("5h {v}"));
            }
            if let Some(v) = cw {
                cp.push(format!("7d {v}"));
            }
            parts.push(format!("Claude/GPT {}", cp.join(" · ")));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("  │  "))
    }
}

pub fn write_quota_cache(raw: &str) {
    let Some(summary) = parse_quota_summary(raw) else {
        return;
    };
    let cache = quota_cache_path();
    if let Err(e) = pure_common::fs::write_atomic_0600(&cache, format!("{summary}\n").as_bytes()) {
        eprintln!("pure-hub: failed writing quota cache {}: {e}", cache.display());
    }
}

fn find_agy_bin() -> String {
    if let Some(p) = which("agy") {
        return p.to_string_lossy().into_owned();
    }
    for cand in [home_dir().join(".local/bin/agy"), Path::new("/usr/local/bin/agy").to_path_buf()] {
        if is_executable(&cand) {
            return cand.to_string_lossy().into_owned();
        }
    }
    "agy".to_string()
}

fn find_agy_safe_bin() -> Option<String> {
    if let Some(p) = which("agy-safe") {
        return Some(p.to_string_lossy().into_owned());
    }
    for cand in [
        home_dir().join(".local/bin/agy-safe"),
        home_dir().join(".config/debian/agy-safe"),
    ] {
        if is_executable(&cand) {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn fetch_agy_usage_raw() -> String {
    use std::io::Read;
    use std::time::{Duration, Instant};
    let agy = find_agy_bin();
    let mut child = match Command::new(agy)
        .env_remove("GEMINI_API_KEY")
        .env_remove("GEMINI_BACKUP_API_KEY")
        .args(["--settings", "{\"modelProvider\":\"\"}", "usage"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return String::new(),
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
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return String::new();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    let out_b = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let out = String::from_utf8_lossy(&out_b);
    if !out.trim().is_empty() {
        out.into_owned()
    } else {
        let err_b = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
        String::from_utf8_lossy(&err_b).into_owned()
    }
}

pub fn get_agy_quota_line() -> String {
    let cache = quota_cache_path();
    let mut cached = String::new();
    let mut stale = true;
    if let Ok(meta) = fs::metadata(&cache) {
        if let Ok(txt) = fs::read_to_string(&cache) {
            cached = txt.trim().to_string();
        }
        if let Ok(mtime) = meta.modified() {
            let age = SystemTime::now()
                .duration_since(mtime)
                .unwrap_or(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default());
            if !cached.is_empty() && age.as_secs() < 60 {
                stale = false;
            }
        }
    }
    if stale {
        // Trigger detached refresh in background using our own binary (zero Python).
        let self_bin = crate::self_exe_path();
        let _ = Command::new(self_bin)
            .arg("--quota")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    if cached.is_empty() {
        "updating...".to_string()
    } else {
        cached
    }
}

pub fn cmd_quota_view() {
    let raw = fetch_agy_usage_raw();
    write_quota_cache(&raw);
    let api_out = find_agy_safe_bin()
        .map(|b| {
            let (_, o, e) = run_cmd(&b, &["api-usage"]);
            if !o.trim().is_empty() { o } else { e }
        })
        .unwrap_or_default();
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        if !api_out.trim().is_empty() {
            println!(
                "\x1b[2J\x1b[H\n  {C_BOLD}{C_MAUVE}✦ agy Live Quota{C_RESET}\n\n{raw}\n\n  {C_BOLD}{C_SKY}✦ Gemini API (Local Telemetry){C_RESET}\n\n{api_out}\n"
            );
        } else {
            println!("\x1b[2J\x1b[H\n  {C_BOLD}{C_MAUVE}✦ agy Live Quota{C_RESET}\n\n{raw}\n");
        }
        wait_any_key("Press any key to close...");
    } else if !api_out.trim().is_empty() {
        println!("{raw}\n\n{api_out}");
    } else {
        println!("{raw}");
    }
}

pub fn cmd_usage_quota(days: &str) {
    let eng = pure_engine_bin();
    let (_, u_out, u_err) = run_cmd(&eng.to_string_lossy(), &["usage", days]);
    let u_body = if !u_out.trim().is_empty() { u_out } else { u_err };
    let q_raw = fetch_agy_usage_raw();
    write_quota_cache(&q_raw);
    let api_out = find_agy_safe_bin()
        .map(|b| {
            let (_, o, e) = run_cmd(&b, &["api-usage"]);
            if !o.trim().is_empty() { o } else { e }
        })
        .unwrap_or_default();
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        if !api_out.trim().is_empty() {
            println!(
                "\x1b[2J\x1b[H\n{u_body}\n\n  {C_BOLD}{C_MAUVE}✦ agy Live Quota{C_RESET}\n\n{q_raw}\n\n  {C_BOLD}{C_SKY}✦ Gemini API (Local Telemetry){C_RESET}\n\n{api_out}\n"
            );
        } else {
            println!("\x1b[2J\x1b[H\n{u_body}\n\n  {C_BOLD}{C_MAUVE}✦ agy Live Quota{C_RESET}\n\n{q_raw}\n");
        }
        wait_any_key("Press any key to return...");
    } else if !api_out.trim().is_empty() {
        println!("{u_body}\n\n{q_raw}\n\n{api_out}");
    } else {
        println!("{u_body}\n\n{q_raw}");
    }
}
