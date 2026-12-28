use pure_patrol::{
    PatrolOptions, PulseOptions, default_discord_history, default_discord_inbox,
    default_discord_typing_stop, default_error_log, default_events_cursor, default_events_file,
    default_patrol_state, default_proactive_state, expand_tilde, format_out, run_patrol_check,
    run_proactive_pulse, run_selftest,
};
use std::env;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        eprintln!("usage: pure-patrol [--selftest] <patrol-check|proactive-pulse> [options]");
        std::process::exit(if args.is_empty() { 2 } else { 0 });
    }
    if args.len() == 1 && args[0] == "--selftest" {
        std::process::exit(run_selftest());
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "patrol-check" => {
            let mut opts = PatrolOptions {
                events_file: default_events_file(),
                events_cursor: default_events_cursor(),
                state_file: default_patrol_state(),
                error_log: default_error_log(),
                repos_file: None,
                cooldown_s: None,
                no_write: false,
            };
            let mut pretty = false;
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "--no-write" { opts.no_write = true; i += 1; }
                else if t == "--json" { pretty = false; i += 1; }
                else if t == "--pretty" { pretty = true; i += 1; }
                else if t == "--events-file" && i + 1 < rest.len() { opts.events_file = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--events-file=") { opts.events_file = expand_tilde(v); i += 1; }
                else if t == "--events-cursor" && i + 1 < rest.len() { opts.events_cursor = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--events-cursor=") { opts.events_cursor = expand_tilde(v); i += 1; }
                else if t == "--state-file" && i + 1 < rest.len() { opts.state_file = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--state-file=") { opts.state_file = expand_tilde(v); i += 1; }
                else if t == "--error-log" && i + 1 < rest.len() { opts.error_log = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--error-log=") { opts.error_log = expand_tilde(v); i += 1; }
                else if t == "--repos-file" && i + 1 < rest.len() { opts.repos_file = Some(expand_tilde(&rest[i + 1])); i += 2; }
                else if let Some(v) = t.strip_prefix("--repos-file=") { opts.repos_file = Some(expand_tilde(v)); i += 1; }
                else if t == "--cooldown" && i + 1 < rest.len() {
                    opts.cooldown_s = rest[i + 1].parse::<f64>().ok().map(|v| v.max(0.0));
                    i += 2;
                } else if let Some(v) = t.strip_prefix("--cooldown=") {
                    opts.cooldown_s = v.parse::<f64>().ok().map(|v| v.max(0.0));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            let (rc, out) = run_patrol_check(&opts);
            println!("{}", format_out(&out, pretty));
            std::process::exit(rc);
        }
        "proactive-pulse" => {
            let mut opts = PulseOptions {
                events_file: default_events_file(),
                history_file: default_discord_history(),
                inbox_file: Some(default_discord_inbox()),
                typing_stop_file: Some(default_discord_typing_stop()),
                state_file: default_proactive_state(),
                min_idle_min: 30.0,
                min_gap_min: 45.0,
                force: false,
                no_write: false,
                now_epoch: None,
            };
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "--force" { opts.force = true; i += 1; }
                else if t == "--no-write" || t == "--dry-run" { opts.no_write = true; i += 1; }
                else if t == "--min-idle-min" && i + 1 < rest.len() {
                    if let Ok(v) = rest[i + 1].parse::<f64>() { opts.min_idle_min = v.max(0.0); }
                    i += 2;
                } else if let Some(v) = t.strip_prefix("--min-idle-min=") {
                    if let Ok(n) = v.parse::<f64>() { opts.min_idle_min = n.max(0.0); }
                    i += 1;
                } else if t == "--min-gap-min" && i + 1 < rest.len() {
                    if let Ok(v) = rest[i + 1].parse::<f64>() { opts.min_gap_min = v.max(0.0); }
                    i += 2;
                } else if let Some(v) = t.strip_prefix("--min-gap-min=") {
                    if let Ok(n) = v.parse::<f64>() { opts.min_gap_min = n.max(0.0); }
                    i += 1;
                } else if t == "--events-file" && i + 1 < rest.len() { opts.events_file = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--events-file=") { opts.events_file = expand_tilde(v); i += 1; }
                else if t == "--history-file" && i + 1 < rest.len() { opts.history_file = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--history-file=") { opts.history_file = expand_tilde(v); i += 1; }
                else if t == "--inbox-file" && i + 1 < rest.len() { opts.inbox_file = Some(expand_tilde(&rest[i + 1])); i += 2; }
                else if let Some(v) = t.strip_prefix("--inbox-file=") { opts.inbox_file = Some(expand_tilde(v)); i += 1; }
                else if t == "--typing-stop-file" && i + 1 < rest.len() { opts.typing_stop_file = Some(expand_tilde(&rest[i + 1])); i += 2; }
                else if let Some(v) = t.strip_prefix("--typing-stop-file=") { opts.typing_stop_file = Some(expand_tilde(v)); i += 1; }
                else if t == "--state-file" && i + 1 < rest.len() { opts.state_file = expand_tilde(&rest[i + 1]); i += 2; }
                else if let Some(v) = t.strip_prefix("--state-file=") { opts.state_file = expand_tilde(v); i += 1; }
                else if t == "--now-epoch" && i + 1 < rest.len() {
                    opts.now_epoch = rest[i + 1].parse::<f64>().ok();
                    i += 2;
                } else if let Some(v) = t.strip_prefix("--now-epoch=") {
                    opts.now_epoch = v.parse::<f64>().ok();
                    i += 1;
                } else {
                    i += 1;
                }
            }
            let out = run_proactive_pulse(&opts);
            println!("{}", format_out(&out, false));
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
