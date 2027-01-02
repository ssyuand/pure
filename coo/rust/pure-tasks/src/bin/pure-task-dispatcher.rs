//! `pure-task-dispatcher` CLI binary — event-driven task dispatcher sharing `pure-fsm`.

use pure_common::fs::expand_tilde;
use pure_tasks::dispatcher::{
    DispatchConfig, DispatchHooks, default_events_path, default_state_path, dispatch,
    run_dispatcher_selftest,
};
use pure_tasks::ledger::{default_ledger_path, parse_now_epoch};
use std::env;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: pure-task-dispatcher [--ledger <path>] [--events <path>] [--state <path>] \
         [--now <epoch|RFC3339>] [--arm-wakeup] [--no-wakeup] [--dry-run] [--json] [--selftest]"
    );
}

fn flag_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(k, _)| k)
}

fn take_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    if let Some((_, val)) = args[*idx].split_once('=') {
        return Ok(val);
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut ledger = default_ledger_path();
    let mut events = default_events_path();
    let mut state = default_state_path();
    let mut now_raw: Option<String> = None;
    let mut arm_wakeup = false;
    let mut no_wakeup = false;
    let mut dry_run = false;
    let mut json = false;
    let mut selftest = false;

    let mut i = 0usize;
    while i < args.len() {
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--selftest" => {
                selftest = true;
                Ok(())
            }
            "--ledger" => take_val(&args, &mut i, name).map(|v| ledger = expand_tilde(v)),
            "--events" => take_val(&args, &mut i, name).map(|v| events = expand_tilde(v)),
            "--state" => take_val(&args, &mut i, name).map(|v| state = expand_tilde(v)),
            "--now" => take_val(&args, &mut i, name).map(|v| now_raw = Some(v.to_string())),
            "--arm-wakeup" => {
                arm_wakeup = true;
                Ok(())
            }
            "--no-wakeup" => {
                no_wakeup = true;
                Ok(())
            }
            "--dry-run" => {
                dry_run = true;
                Ok(())
            }
            "--json" => {
                json = true;
                Ok(())
            }
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
        i += 1;
    }

    if selftest {
        return match run_dispatcher_selftest() {
            Ok(()) => {
                println!("SELFTEST PASS pure-task-dispatcher");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("SELFTEST FAIL pure-task-dispatcher: {e}");
                ExitCode::from(1)
            }
        };
    }

    let now_epoch = match now_raw.as_deref() {
        Some(raw) => match parse_now_epoch(Some(raw)) {
            Ok(ep) => Some(ep),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };

    let cfg = DispatchConfig {
        ledger_path: ledger,
        events_path: events,
        state_path: state,
        dry_run,
        now_epoch,
        arm_wakeup: arm_wakeup && !no_wakeup,
    };
    let mut hooks = DispatchHooks::default();
    match dispatch(&cfg, &mut hooks) {
        Ok(summary) => {
            if json {
                print!("{}", summary.to_json());
            } else if summary.emitted_count > 0 {
                print!("{}", summary.format_plain());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
