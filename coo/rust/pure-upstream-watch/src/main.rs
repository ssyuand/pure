use pure_upstream_watch::{
    default_config_path, default_events_path, default_state_path, expand_tilde,
    fetch_latest_commit_gh, run_once_with, run_selftest,
};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = default_config_path();
    let mut st = default_state_path();
    let mut ev = default_events_path();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => return ExitCode::from(run_selftest() as u8),
            "-h" | "--help" => {
                eprintln!("usage: pure-upstream-watch [--config PATH] [--state PATH] [--events PATH] [--selftest]");
                return ExitCode::SUCCESS;
            }
            "--config" => {
                if let Some(v) = args.get(i + 1) {
                    cfg = expand_tilde(v);
                    i += 1;
                } else {
                    return ExitCode::from(2);
                }
            }
            "--state" => {
                if let Some(v) = args.get(i + 1) {
                    st = expand_tilde(v);
                    i += 1;
                } else {
                    return ExitCode::from(2);
                }
            }
            "--events" => {
                if let Some(v) = args.get(i + 1) {
                    ev = expand_tilde(v);
                    i += 1;
                } else {
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("unknown flag: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match run_once_with(&cfg, &st, &ev, fetch_latest_commit_gh, None) {
        Ok(stats) => {
            if stats.seeded > 0 || stats.alerted > 0 || stats.errors > 0 {
                println!(
                    "upstream-watch: checked={} seeded={} alerted={} unchanged={} errors={}",
                    stats.checked, stats.seeded, stats.alerted, stats.unchanged, stats.errors
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("upstream-watch: ERROR: {err}");
            ExitCode::from(1)
        }
    }
}
