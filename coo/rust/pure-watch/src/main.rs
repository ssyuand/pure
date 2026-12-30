use pure_watch::bridge::{BridgeConfig, is_safe_conv_id, run_bridge};
use pure_watch::{WatchConfig, find_pane_tracked_pid, wait_for_event};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n  \
         pure-watch wait-event [--timeout SEC] [--interval SEC] [--progress-interval SEC] [--coalesce SEC] [--coalesce-max SEC] [--discord-inbox PATH] [--discord-cursor PATH] [--inbox PATH] [--inbox-cursor PATH] [--events-file PATH] [--events-cursor PATH] [--mail-dir PATH] [--waivers-file PATH] [--no-filter] [--no-mail] [--compact]\n  \
         pure-watch bridge [--cmd BIN] [--arg ARG]... [--conversation CID] [--model MODEL] [--no-server] [--skip-permissions] [--interval SEC] [--coalesce SEC] [--coalesce-max SEC] [--turn-timeout SEC] [--max-turns N] [--max-restarts N] [--conv-out PATH] [--dry-run] [--discord-inbox PATH] [--discord-cursor PATH] [--inbox PATH] [--inbox-cursor PATH] [--events-file PATH] [--events-cursor PATH] [--mail-dir PATH] [--waivers-file PATH] [--no-filter] [--no-mail] [--compact]\n  \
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

fn parse_f64_bounded(
    raw: &str,
    flag: &str,
    min_val: f64,
    strict_min: bool,
    max_val: f64,
) -> Result<f64, String> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid value '{raw}' for {flag}"))?;
    let below = if strict_min { v <= min_val } else { v < min_val };
    if !v.is_finite() || below || v > max_val {
        let cmp = if strict_min { ">" } else { ">=" };
        return Err(format!("{flag} must be finite, {cmp} {min_val}, and <= {max_val}"));
    }
    Ok(v)
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid non-negative integer '{raw}' for {flag}"))
}

#[derive(Default)]
struct CustomPathFlags {
    inbox: bool,
    inbox_cur: bool,
    discord: bool,
    discord_cur: bool,
    events: bool,
    events_cur: bool,
}

impl CustomPathFlags {
    fn apply_defaults(&self, cfg: &mut WatchConfig) {
        if self.inbox && !self.inbox_cur {
            cfg.report_cursor = PathBuf::from(format!("{}.cursor", cfg.report_inbox.display()));
        }
        if self.discord && !self.discord_cur {
            cfg.discord_cursor = PathBuf::from(format!("{}.cursor", cfg.discord_inbox.display()));
        }
        if self.events && !self.events_cur {
            cfg.events_cursor = PathBuf::from(format!("{}.cursor", cfg.events_file.display()));
        }
    }
}

fn next_flag_val(args: &[String], idx: usize, flag: &str) -> Result<(String, usize), String> {
    let Some(v) = args.get(idx + 1) else {
        return Err(format!("{flag} requires a value"));
    };
    Ok((v.clone(), idx + 2))
}

/// Parses flags shared between `wait-event` and `bridge`.
/// Returns `Ok(Some(next_idx))` if consumed, `Ok(None)` if unrecognized.
fn parse_common_watch_flag(
    args: &[String],
    idx: usize,
    cfg: &mut WatchConfig,
    custom: &mut CustomPathFlags,
) -> Result<Option<usize>, String> {
    let tok = args[idx].as_str();
    let (flag, val_opt, next_idx) = if let Some((k, v)) = tok.split_once('=') {
        (k, Some(v.to_string()), idx + 1)
    } else {
        (tok, None, idx + 2)
    };
    let need_val = || -> Result<String, String> {
        match &val_opt {
            Some(v) => Ok(v.clone()),
            None => next_flag_val(args, idx, flag).map(|(v, _)| v),
        }
    };

    match flag {
        "--discord-inbox" => {
            cfg.discord_inbox = PathBuf::from(need_val()?);
            custom.discord = true;
            Ok(Some(next_idx))
        }
        "--discord-cursor" => {
            cfg.discord_cursor = PathBuf::from(need_val()?);
            custom.discord_cur = true;
            Ok(Some(next_idx))
        }
        "--inbox" => {
            cfg.report_inbox = PathBuf::from(need_val()?);
            custom.inbox = true;
            Ok(Some(next_idx))
        }
        "--inbox-cursor" => {
            cfg.report_cursor = PathBuf::from(need_val()?);
            custom.inbox_cur = true;
            Ok(Some(next_idx))
        }
        "--events-file" => {
            cfg.events_file = PathBuf::from(need_val()?);
            custom.events = true;
            Ok(Some(next_idx))
        }
        "--events-cursor" => {
            cfg.events_cursor = PathBuf::from(need_val()?);
            custom.events_cur = true;
            Ok(Some(next_idx))
        }
        "--mail-dir" => {
            cfg.mail_dir = PathBuf::from(need_val()?);
            Ok(Some(next_idx))
        }
        "--mail-cursor" => {
            cfg.mail_cursor = PathBuf::from(need_val()?);
            Ok(Some(next_idx))
        }
        "--waivers-file" => {
            let v = need_val()?;
            let trimmed = v.trim();
            cfg.waivers_file = if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            };
            Ok(Some(next_idx))
        }
        "--no-filter" | "--raw" if val_opt.is_none() => {
            cfg.no_filter = true;
            Ok(Some(idx + 1))
        }
        "--no-mail" if val_opt.is_none() => {
            cfg.no_mail = true;
            Ok(Some(idx + 1))
        }
        "--compact" if val_opt.is_none() => {
            cfg.compact = true;
            Ok(Some(idx + 1))
        }
        _ => Ok(None),
    }
}

fn parse_wait_event_args(args: &[String]) -> Result<WatchConfig, String> {
    let mut cfg = WatchConfig::from_env();
    let mut custom = CustomPathFlags::default();

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--timeout" {
            let (v, ni) = next_flag_val(args, i, tok)?;
            cfg.timeout_s = parse_f64(&v, tok, 0.1)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--timeout=") {
            cfg.timeout_s = parse_f64(v, "--timeout", 0.1)?;
            i += 1;
        } else if tok == "--interval" {
            let (v, ni) = next_flag_val(args, i, tok)?;
            cfg.interval_s = parse_f64(&v, tok, 0.05)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--interval=") {
            cfg.interval_s = parse_f64(v, "--interval", 0.05)?;
            i += 1;
        } else if tok == "--progress-interval" {
            let (_v, ni) = next_flag_val(args, i, tok)?;
            i = ni;
        } else if tok.starts_with("--progress-interval=") {
            i += 1;
        } else if tok == "--coalesce" {
            let (v, ni) = next_flag_val(args, i, tok)?;
            cfg.coalesce_s = parse_f64(&v, tok, 0.0)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--coalesce=") {
            cfg.coalesce_s = parse_f64(v, "--coalesce", 0.0)?;
            i += 1;
        } else if tok == "--coalesce-max" {
            let (v, ni) = next_flag_val(args, i, tok)?;
            cfg.coalesce_max_s = parse_f64(&v, tok, 0.0)?;
            i = ni;
        } else if let Some(v) = tok.strip_prefix("--coalesce-max=") {
            cfg.coalesce_max_s = parse_f64(v, "--coalesce-max", 0.0)?;
            i += 1;
        } else if let Some(ni) = parse_common_watch_flag(args, i, &mut cfg, &mut custom)? {
            i = ni;
        } else {
            return Err(format!("unknown flag '{tok}' for wait-event"));
        }
    }

    custom.apply_defaults(&mut cfg);
    Ok(cfg)
}

fn parse_bridge_args(args: &[String]) -> Result<BridgeConfig, String> {
    let mut cfg = BridgeConfig::from_env();
    let mut custom = CustomPathFlags::default();

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        let (flag, val_opt, next_idx) = if let Some((k, v)) = tok.split_once('=') {
            (k, Some(v.to_string()), i + 1)
        } else {
            (tok, None, i + 2)
        };
        let need_val = || -> Result<String, String> {
            match &val_opt {
                Some(v) => Ok(v.clone()),
                None => next_flag_val(args, i, flag).map(|(v, _)| v),
            }
        };

        match flag {
            "--cmd" => {
                let v = need_val()?;
                if v.trim().is_empty() {
                    return Err("--cmd must not be empty".to_string());
                }
                cfg.cmd = v;
                i = next_idx;
            }
            "--arg" => {
                cfg.extra_args.push(need_val()?);
                i = next_idx;
            }
            "--conversation" => {
                let v = need_val()?;
                if !is_safe_conv_id(&v) {
                    return Err(format!(
                        "invalid --conversation value '{v}': must start with ASCII alphanumeric or '_' and contain only [A-Za-z0-9._-] (max 256 bytes)"
                    ));
                }
                cfg.conversation = Some(v);
                i = next_idx;
            }
            "--model" => {
                cfg.model = Some(need_val()?);
                i = next_idx;
            }
            "--no-server" if val_opt.is_none() => {
                cfg.no_server = true;
                i += 1;
            }
            "--skip-permissions" if val_opt.is_none() => {
                cfg.skip_permissions = true;
                i += 1;
            }
            "--dry-run" if val_opt.is_none() => {
                cfg.dry_run = true;
                i += 1;
            }
            "--interval" => {
                let v = need_val()?;
                cfg.watch.interval_s = parse_f64_bounded(&v, "--interval", 0.05, false, 86_400.0)?;
                i = next_idx;
            }
            "--coalesce" => {
                let v = need_val()?;
                cfg.watch.coalesce_s = parse_f64_bounded(&v, "--coalesce", 0.0, false, 86_400.0)?;
                i = next_idx;
            }
            "--coalesce-max" => {
                let v = need_val()?;
                cfg.watch.coalesce_max_s =
                    parse_f64_bounded(&v, "--coalesce-max", 0.0, false, 86_400.0)?;
                i = next_idx;
            }
            "--turn-timeout" => {
                let v = need_val()?;
                cfg.turn_timeout_s =
                    parse_f64_bounded(&v, "--turn-timeout", 0.0, true, 86_400.0)?;
                i = next_idx;
            }
            "--max-turns" => {
                let v = need_val()?;
                cfg.max_turns = parse_usize(&v, "--max-turns")?;
                i = next_idx;
            }
            "--max-restarts" => {
                let v = need_val()?;
                cfg.max_restarts = parse_usize(&v, "--max-restarts")?;
                i = next_idx;
            }
            "--conv-out" => {
                cfg.conv_out = Some(PathBuf::from(need_val()?));
                i = next_idx;
            }
            _ => {
                if let Some(ni) = parse_common_watch_flag(args, i, &mut cfg.watch, &mut custom)? {
                    i = ni;
                } else {
                    return Err(format!("unknown flag '{tok}' for bridge"));
                }
            }
        }
    }

    custom.apply_defaults(&mut cfg.watch);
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
        "bridge" => match parse_bridge_args(&args[1..]) {
            Ok(cfg) => run_bridge(&cfg),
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
