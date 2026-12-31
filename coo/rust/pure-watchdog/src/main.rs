use pure_watchdog::{default_config_path, default_state_path, run_check, run_selftest};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n  \
         pure-watchdog --check [--dry-run] [--config PATH] [--state PATH] [--json]\n  \
         pure-watchdog --status [--state PATH]\n  \
         pure-watchdog --selftest"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help" || a == "help") {
        print_usage();
        return if args.is_empty() {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }

    let mut do_check = false;
    let mut do_status = false;
    let mut do_selftest = false;
    let mut dry_run = false;
    let mut as_json = false;
    let mut cfg_path = default_config_path();
    let mut state_path = default_state_path();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => do_check = true,
            "--status" => do_status = true,
            "--selftest" => do_selftest = true,
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            "--config" if i + 1 < args.len() => {
                cfg_path = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--state" if i + 1 < args.len() => {
                state_path = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            other => {
                eprintln!("error: unknown flag '{other}'");
                print_usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if do_selftest {
        return ExitCode::from(run_selftest() as u8);
    }

    if do_status {
        match fs::read_to_string(&state_path) {
            Ok(s) => {
                print!("{s}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error reading {}: {e}", state_path.display());
                return ExitCode::from(1);
            }
        }
    }

    if do_check {
        match run_check(&cfg_path, &state_path, dry_run) {
            Ok(sum) => {
                if as_json {
                    println!("{}", sum.to_json());
                } else {
                    println!(
                        "checked={} healthy={} unhealthy={} healed={} alerted={} skipped_disabled={} bridge_emitted={}",
                        sum.checked,
                        sum.healthy,
                        sum.unhealthy,
                        sum.healed,
                        sum.alerted,
                        sum.skipped_disabled,
                        sum.bridge_emitted
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    print_usage();
    ExitCode::from(2)
}
