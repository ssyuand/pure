use pure_engine::json::{JsonValue, to_json_compact};
use pure_engine::*;
use std::env;
use std::io::Read;
use std::process::Command;

fn parse_toast_args(args: &[String], def_dur: u64, def_tone: &str) -> (String, u64, String, Option<i32>) {
    let mut tone = def_tone.to_string();
    let mut prio = None;
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let t = &args[i];
        if t == "--tone" && i + 1 < args.len() { tone = args[i + 1].clone(); i += 2; }
        else if let Some(v) = t.strip_prefix("--tone=") { tone = v.to_string(); i += 1; }
        else if t == "--prio" && i + 1 < args.len() { prio = args[i + 1].parse().ok(); i += 2; }
        else if let Some(v) = t.strip_prefix("--prio=") { prio = v.parse().ok(); i += 1; }
        else { pos.push(t.clone()); i += 1; }
    }
    let mut dur = def_dur;
    let msg = if pos.len() >= 2 && pos.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        dur = pos.pop().unwrap().parse().unwrap_or(def_dur);
        pos.join(" ")
    } else {
        pos.join(" ")
    };
    (msg, dur, tone, prio)
}

fn delegate_bin(name: &str, args: &[String]) -> i32 {
    let bin = home_dir().join(".local/bin").join(name);
    Command::new(bin).args(args).status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rc = match sub {
        "--selftest" => run_selftest(),
        "__island-clear" => {
            if args.len() >= 3 {
                run_island_clear(args[1].parse().unwrap_or(4200), &args[2]);
            }
            0
        }
        "status" => { cmd_status(); 0 }
        "hub-status" => {
            let dir = args.get(1).map(String::as_str).unwrap_or("");
            let width = args.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(120);
            print!("{}", format_hub_status(dir, width));
            0
        }
        "jump" => { cmd_jump(); 0 }
        "json" => {
            let items: Vec<JsonValue> = scan_all(false).into_iter().map(JsonValue::Object).collect();
            println!("{}", to_json_compact(&JsonValue::Array(items)));
            0
        }
        "mark-read" if args.len() > 1 => { cmd_mark_read(&args[1]); 0 }
        "send" if args.len() > 2 => {
            let text = if args[2] == "--stdin" {
                let mut b = String::new();
                let _ = std::io::stdin().read_to_string(&mut b);
                b.trim_end_matches(['\r', '\n']).to_string()
            } else {
                args[2..].join(" ")
            };
            if cmd_send(&args[1], &text) { 0 } else { 1 }
        }
        "approve" if args.len() > 1 => {
            cmd_mark_read(&args[1]);
            let _ = Command::new("tmux").args(["send-keys", "-t", &args[1], "Enter"]).status();
            let _ = show_toast(&format!("✦ approved -> {}", args[1]), 4200, "done", None);
            0
        }
        "cancel" if args.len() > 1 => {
            let _ = Command::new("tmux").args(["send-keys", "-t", &args[1], "Escape"]).status();
            let _ = show_toast(&format!("✦ cancelled -> {}", args[1]), 4200, "info", None);
            0
        }
        "dispatch" if args.len() >= 5 => {
            let prompt = if args.get(5).is_some_and(|a| a == "--stdin") {
                let mut b = String::new();
                let _ = std::io::stdin().read_to_string(&mut b);
                b
            } else if args.len() > 5 {
                args[5..].join(" ")
            } else {
                String::new()
            };
            cmd_dispatch(&args[1], &args[2], &args[3], &args[4], &prompt)
        }
        "capture" if args.len() >= 2 => {
            let n = args.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(80).clamp(10, 1000);
            let out = Command::new("tmux").args(["capture-pane", "-p", "-t", &args[1], "-S", &format!("-{n}")]).output();
            match out {
                Ok(o) if o.status.success() => { print!("{}", String::from_utf8_lossy(&o.stdout)); 0 }
                _ => { eprintln!("Error: cannot capture target '{}'", args[1]); 1 }
            }
        }
        "read" if args.len() >= 2 => {
            let n = args.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(200).clamp(10, 2000);
            let out = Command::new("tmux").args(["capture-pane", "-p", "-J", "-t", &args[1], "-S", &format!("-{n}")]).output();
            match out {
                Ok(o) if o.status.success() => { print!("{}", String::from_utf8_lossy(&o.stdout)); 0 }
                _ => { eprintln!("Error: cannot read target '{}'", args[1]); 1 }
            }
        }
        "inspect" => {
            let mut sess: Option<&str> = None;
            let mut lines = 25usize;
            let mut as_json = false;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--json" { as_json = true; i += 1; }
                else if args[i] == "--lines" && i + 1 < args.len() { lines = args[i + 1].parse().unwrap_or(25); i += 2; }
                else if !args[i].starts_with('-') && sess.is_none() { sess = Some(&args[i]); if lines == 25 { lines = 60; } i += 1; }
                else { i += 1; }
            }
            cmd_inspect(sess, lines, as_json);
            0
        }
        "audit" => { run_audit(args[1..].iter().any(|a| a == "--json")); 0 }
        "fleet" => { run_fleet(args[1..].iter().any(|a| a == "--json")); 0 }
        "track" if args.len() >= 2 => { cmd_track(&args[1], &args[2..].join(" ")); 0 }
        "usage" => {
            let as_json = args[1..].iter().any(|a| a == "--json");
            let days = args[1..].iter().find_map(|a| a.parse::<u64>().ok()).unwrap_or(7);
            cmd_usage(days, as_json);
            0
        }
        "toast" if args.len() >= 2 => {
            let (msg, dur, tone, prio) = parse_toast_args(&args[1..], 4200, "info");
            if show_toast(&msg, dur, &tone, prio) { 0 } else { 1 }
        }
        "chief-notify" if args.len() >= 2 => {
            let (msg, dur, tone, prio) = parse_toast_args(&args[1..], 4200, "done");
            cmd_chief_notify(&msg, dur, &tone, prio)
        }
        "chief-read" => { cmd_chief_read(); 0 }
        "report" => cmd_report(&args[1..]),
        "verify" if args.len() >= 2 => cmd_verify(&args[1], args[2..].iter().any(|a| a == "--json")),
        "dismiss" if args.len() >= 2 => cmd_dismiss(&args[1]),
        "log" if args.len() >= 3 => { log_error(&args[1], &args[2..].join(" ")); 0 }
        "errors" => {
            let lim = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(60);
            let ef = error_log_file();
            match std::fs::read_to_string(&ef) {
                Ok(raw) if !raw.is_empty() => {
                    let lines: Vec<&str> = raw.lines().collect();
                    let start = lines.len().saturating_sub(lim);
                    println!("=== {} (last {} lines / {} total) ===", ef.display(), lines.len() - start, lines.len());
                    for ln in &lines[start..] { println!("{ln}"); }
                }
                _ => println!("✦ No errors recorded in {}", ef.display()),
            }
            0
        }
        "errors-rotate" => {
            let force = args[1..].iter().any(|a| a == "--force");
            let mut max_b = MAX_ERROR_LOG_BYTES;
            let mut target = error_log_file();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--max-bytes" && i + 1 < args.len() { max_b = args[i + 1].parse().unwrap_or(MAX_ERROR_LOG_BYTES); i += 2; }
                else if args[i] == "--path" && i + 1 < args.len() { target = std::path::PathBuf::from(&args[i + 1]); i += 2; }
                else { i += 1; }
            }
            match rotate_errors_log(&target, max_b, force) {
                Ok(v) => { println!("{}", to_json_compact(&v)); 0 }
                Err(e) => { eprintln!("{e}"); 1 }
            }
        }
        "errors-clear" | "clear-errors" => {
            let ef = error_log_file();
            let real_patrol = resolve_real_path(&patrol_state_file());
            if let Err(e) = rotate_errors_log(&ef, MAX_ERROR_LOG_BYTES, true) {
                eprintln!("pure-engine: errors-clear rotate failed: {e}");
                1
            } else {
                match FlockGuard::acquire(&resolve_lock_path(&real_patrol), true) {
                    Err(e) => {
                        eprintln!("pure-engine: errors-clear lock failed: {e}");
                        1
                    }
                    Ok(_guard) => {
                        if let Err(e) = pure_fsm::write_atomic_private(&real_patrol, br#"{"sig":"","ts":0}"#) {
                            eprintln!("pure-engine: errors-clear patrol-state write failed: {e}");
                            1
                        } else {
                            if sub == "clear-errors" { let _ = show_toast("✦ error log cleared", 2500, "info", None); }
                            else { println!("{{\"ok\":true,\"rotated\":true}}"); }
                            0
                        }
                    }
                }
            }
        }
        "patrol-check" | "proactive-pulse" => delegate_bin("pure-patrol", &args),
        "wait-event" => delegate_bin("pure-watch", &args),
        _ => {
            eprintln!("usage: pure-engine [--selftest|status|hub-status|jump|json|inspect|read|audit|fleet|track|usage|toast|chief-notify|chief-read|report|verify|send|approve|cancel|dispatch|capture|dismiss|mark-read|log|errors|errors-rotate|errors-clear|clear-errors|patrol-check|proactive-pulse|wait-event]");
            1
        }
    };
    std::process::exit(rc);
}
