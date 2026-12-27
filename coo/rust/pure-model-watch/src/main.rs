use pure_model_watch::{
    build_status_json, default_state_path, expand_tilde, fetch_live_models, fetch_releases_meta,
    run_check_with, run_init_with, run_selftest, send_discord_notification,
};
use std::env;
use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Init,
    Check,
    Status,
    Selftest,
}

fn print_usage() {
    eprintln!("usage: agy-model-watch [--init | --check | --status | --selftest] [--state PATH]");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut mode: Option<Mode> = None;
    let mut state_path = default_state_path();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--init" => mode = Some(Mode::Init),
            "--check" => mode = Some(Mode::Check),
            "--status" => mode = Some(Mode::Status),
            "--selftest" => mode = Some(Mode::Selftest),
            "--state" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("agy-model-watch: ERROR: --state requires a path");
                    return ExitCode::from(2);
                };
                state_path = expand_tilde(v);
                i += 1;
            }
            s if s.starts_with("--state=") => state_path = expand_tilde(&s["--state=".len()..]),
            other => {
                eprintln!("agy-model-watch: ERROR: unknown flag '{other}'");
                print_usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match mode.unwrap_or(Mode::Check) {
        Mode::Selftest => ExitCode::from(run_selftest() as u8),
        Mode::Init => match run_init_with(&state_path, fetch_live_models, fetch_releases_meta) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("agy-model-watch: ERROR: {e}");
                ExitCode::from(1)
            }
        },
        Mode::Status => match build_status_json(&state_path) {
            Ok((exists, out)) => {
                println!("{out}");
                if exists {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                eprintln!("agy-model-watch: ERROR: {e}");
                ExitCode::from(1)
            }
        },
        Mode::Check => match run_check_with(
            &state_path,
            fetch_live_models,
            fetch_releases_meta,
            send_discord_notification,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("agy-model-watch: ERROR: {e}");
                ExitCode::from(1)
            }
        },
    }
}
