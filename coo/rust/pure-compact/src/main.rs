use pure_compact::{
    CompactOptions, DEFAULT_IDLE_MINS, DEFAULT_SESSION, DEFAULT_SOCKET, execute_auto_compact,
    run_selftest,
};
use std::env;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: chief-auto-compact [--run] [--dry-run] [--idle-mins FLOAT] \
         [--socket NAME] [--session NAME] [--selftest]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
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
