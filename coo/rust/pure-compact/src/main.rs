use pure_compact::rotate::{RotateOptions, execute_rotate, format_rotate_output};
use pure_compact::{
    CompactOptions, DEFAULT_IDLE_MINS, DEFAULT_SESSION, DEFAULT_SOCKET, execute_auto_compact,
    run_selftest,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n\
         \x20 chief-auto-compact [--run] [--dry-run] [--idle-mins FLOAT] [--socket NAME] [--session NAME] [--selftest]\n\
         \x20 chief-auto-compact rotate [--dry-run | --apply] [--out PATH]"
    );
}

fn run_rotate_cli(args: &[String]) -> ExitCode {
    let mut apply = false;
    let mut dry_run = false;
    let mut out_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--dry-run" => dry_run = true,
            "--apply" => apply = true,
            "--out" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("ERROR: --out requires a file path");
                    return ExitCode::from(2);
                };
                out_override = Some(PathBuf::from(v));
                i += 1;
            }
            s if s.starts_with("--out=") => {
                out_override = Some(PathBuf::from(&s["--out=".len()..]));
            }
            other => {
                eprintln!("ERROR: unknown rotate flag '{other}'");
                print_usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if apply && dry_run {
        eprintln!("ERROR: --dry-run and --apply are mutually exclusive");
        return ExitCode::from(2);
    }

    let opts = RotateOptions::from_env(apply, out_override);
    match execute_rotate(&opts) {
        Ok(report) => {
            print!("{}", format_rotate_output(&report, apply));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: rotate failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("rotate") {
        return run_rotate_cli(&args[1..]);
    }

    let mut dry_run = false;
    let mut selftest = false;
    let mut idle_mins = DEFAULT_IDLE_MINS;
    let mut socket = DEFAULT_SOCKET.to_string();
    let mut session = DEFAULT_SESSION.to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--run" => {}
            "--dry-run" => dry_run = true,
            "--selftest" => selftest = true,
            "--idle-mins" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("ERROR: --idle-mins requires a number");
                    return ExitCode::from(2);
                };
                let Ok(n) = v.parse::<f64>() else {
                    eprintln!("ERROR: invalid --idle-mins '{v}'");
                    return ExitCode::from(2);
                };
                idle_mins = n;
                i += 1;
            }
            s if s.starts_with("--idle-mins=") => {
                let v = &s["--idle-mins=".len()..];
                let Ok(n) = v.parse::<f64>() else {
                    eprintln!("ERROR: invalid --idle-mins '{v}'");
                    return ExitCode::from(2);
                };
                idle_mins = n;
            }
            "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("ERROR: --socket requires a value");
                    return ExitCode::from(2);
                };
                socket = v.clone();
                i += 1;
            }
            s if s.starts_with("--socket=") => socket = s["--socket=".len()..].to_string(),
            "--session" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("ERROR: --session requires a value");
                    return ExitCode::from(2);
                };
                session = v.clone();
                i += 1;
            }
            s if s.starts_with("--session=") => session = s["--session=".len()..].to_string(),
            other => {
                eprintln!("ERROR: unknown flag '{other}'");
                print_usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if selftest {
        return ExitCode::from(run_selftest() as u8);
    }
    if !idle_mins.is_finite() || idle_mins < 0.0 {
        eprintln!("ERROR: --idle-mins must be >= 0");
        return ExitCode::from(2);
    }

    let opts = CompactOptions::from_env(socket, session, idle_mins, dry_run);
    let (rc, status) = execute_auto_compact(&opts);
    println!("{}", status.to_json());
    ExitCode::from(rc as u8)
}
