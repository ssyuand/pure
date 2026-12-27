use pure_watch::{WatchConfig, find_pane_tracked_pid, wait_for_event};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n  \
         pure-watch wait-event [--timeout SEC] [--interval SEC] [--progress-interval SEC] [--coalesce SEC] [--coalesce-max SEC] [--discord-inbox PATH] [--discord-cursor PATH] [--inbox PATH] [--inbox-cursor PATH] [--events-file PATH] [--events-cursor PATH] [--mail-dir PATH] [--no-mail] [--compact]\n  \
         pure-watch find-pane-pid <ROOT_PID> [PATTERN]"
    );
}

fn parse_f64(raw: &str, flag: &str, min_val: f64) -> Result<f64, String> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid value '{raw}' for {flag}"))?;
    if !v.is_finite() || v < min_val {
        return Err(format!("{flag} must be >= {min_val}"));
    }
    Ok(v)
}

fn parse_wait_event_args(args: &[String]) -> Result<WatchConfig, String> {
    let mut cfg = WatchConfig::from_env();
    let mut custom_inbox = false;
    let mut custom_inbox_cur = false;
    let mut custom_discord = false;
    let mut custom_discord_cur = false;
    let mut custom_events = false;
    let mut custom_events_cur = false;

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        let next_val = |idx: usize, flag: &str| -> Result<(String, usize), String> {
            let Some(v) = args.get(idx + 1) else {
                return Err(format!("{flag} requires a value"));
            };
            Ok((v.clone(), idx + 2))
        };

        if tok == "--timeout" {
            let (v, ni) = next_val(i, tok)?;
            cfg.timeout_s = parse_f64(&v, tok, 0.1)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--timeout=") {
            cfg.timeout_s = parse_f64(v, "--timeout", 0.1)?;
            i += 1;
        } else if tok == "--interval" {
            let (v, ni) = next_val(i, tok)?;
            cfg.interval_s = parse_f64(&v, tok, 0.05)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--interval=") {
            cfg.interval_s = parse_f64(v, "--interval", 0.05)?;
            i += 1;
        } else if tok == "--progress-interval" {
            let (_v, ni) = next_val(i, tok)?;
            i = ni;
        } else if tok.starts_with("--progress-interval=") {
            i += 1;
        } else if tok == "--coalesce" {
            let (v, ni) = next_val(i, tok)?;
            cfg.coalesce_s = parse_f64(&v, tok, 0.0)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--coalesce=") {
            cfg.coalesce_s = parse_f64(v, "--coalesce", 0.0)?;
            i += 1;
        } else if tok == "--coalesce-max" {
            let (v, ni) = next_val(i, tok)?;
            cfg.coalesce_max_s = parse_f64(&v, tok, 0.0)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--coalesce-max=") {
            cfg.coalesce_max_s = parse_f64(v, "--coalesce-max", 0.0)?;
            i += 1;
        } else if tok == "--discord-inbox" {
            let (v, ni) = next_val(i, tok)?;
            cfg.discord_inbox = PathBuf::from(v);
            custom_discord = true;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--discord-inbox=") {
            cfg.discord_inbox = PathBuf::from(v);
            custom_discord = true;
            i += 1;
        } else if tok == "--discord-cursor" {
            let (v, ni) = next_val(i, tok)?;
            cfg.discord_cursor = PathBuf::from(v);
            custom_discord_cur = true;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--discord-cursor=") {
            cfg.discord_cursor = PathBuf::from(v);
            custom_discord_cur = true;
            i += 1;
        } else if tok == "--inbox" {
            let (v, ni) = next_val(i, tok)?;
            cfg.report_inbox = PathBuf::from(v);
            custom_inbox = true;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--inbox=") {
            cfg.report_inbox = PathBuf::from(v);
            custom_inbox = true;
            i += 1;
        } else if tok == "--inbox-cursor" {
            let (v, ni) = next_val(i, tok)?;
            cfg.report_cursor = PathBuf::from(v);
            custom_inbox_cur = true;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--inbox-cursor=") {
            cfg.report_cursor = PathBuf::from(v);
            custom_inbox_cur = true;
            i += 1;
        } else if tok == "--events-file" {
            let (v, ni) = next_val(i, tok)?;
            cfg.events_file = PathBuf::from(v);
            custom_events = true;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--events-file=") {
            cfg.events_file = PathBuf::from(v);
            custom_events = true;
            i += 1;
        } else if tok == "--events-cursor" {
            let (v, ni) = next_val(i, tok)?;
            cfg.events_cursor = PathBuf::from(v);
            custom_events_cur = true;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--events-cursor=") {
            cfg.events_cursor = PathBuf::from(v);
            custom_events_cur = true;
            i += 1;
        } else if tok == "--mail-dir" {
            let (v, ni) = next_val(i, tok)?;
            cfg.mail_dir = PathBuf::from(v);
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--mail-dir=") {
            cfg.mail_dir = PathBuf::from(v);
            i += 1;
        } else if tok == "--no-mail" {
            cfg.no_mail = true;
            i += 1;
        } else if tok == "--compact" {
            cfg.compact = true;
            i += 1;
        } else {
            return Err(format!("unknown flag '{tok}' for wait-event"));
        }
    }

    if custom_inbox && !custom_inbox_cur {
        cfg.report_cursor = PathBuf::from(format!("{}.cursor", cfg.report_inbox.display()));
    }
    if custom_discord && !custom_discord_cur {
        cfg.discord_cursor = PathBuf::from(format!("{}.cursor", cfg.discord_inbox.display()));
    }
    if custom_events && !custom_events_cur {
        cfg.events_cursor = PathBuf::from(format!("{}.cursor", cfg.events_file.display()));
    }
    Ok(cfg)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(sub) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(1);
    };
    match sub {
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "wait-event" => match parse_wait_event_args(&args[1..]) {
            Ok(cfg) => match wait_for_event(&cfg) {
                Some(line) => {
                    println!("{line}");
                    ExitCode::SUCCESS
                }
                None => ExitCode::from(124),
            },
            Err(msg) => {
                eprintln!("error: {msg}");
                print_usage();
                ExitCode::from(2)
            }
        },
        "find-pane-pid" => {
            let Some(root_raw) = args.get(1) else {
                eprintln!("error: find-pane-pid requires <ROOT_PID>");
                return ExitCode::from(2);
            };
            let Ok(root_pid) = root_raw.trim().parse::<u32>() else {
                eprintln!("error: invalid ROOT_PID '{root_raw}'");
                return ExitCode::from(2);
            };
            let pattern = args.get(2).map(String::as_str).unwrap_or("(^|/)agy$");
            if let Some(pid) = find_pane_tracked_pid(root_pid, pattern) {
                println!("{pid}");
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}
