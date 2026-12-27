use pure_reply_lint::{run_files, run_selftest};
use std::env;
use std::process::ExitCode;

fn print_help() {
    println!(
        "usage: reply-lint [--selftest] [PATH...]\n\
         Lint agent replies for sycophancy, hype, and unproven absolutes (AGENTS.md §1).\n\
         Pass '-' or omit PATH to read from stdin."
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut selftest = false;
    let mut paths = Vec::new();
    let mut after_dashdash = false;

    for arg in args {
        if after_dashdash {
            paths.push(arg);
            continue;
        }
        match arg.as_str() {
            "--" => after_dashdash = true,
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--selftest" => selftest = true,
            s if s.starts_with('-') && s != "-" => {
                eprintln!("reply-lint: unknown flag '{s}'");
                return ExitCode::from(2);
            }
            _ => paths.push(arg),
        }
    }

    let code = if selftest {
        run_selftest()
    } else {
        run_files(&paths, false)
    };
    ExitCode::from(code as u8)
}
