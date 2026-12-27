use pure_guard::{DEFAULT_BOOT_PROMPT, run_guard, run_selftest};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut continue_mode = false;
    let mut prompt = DEFAULT_BOOT_PROMPT.to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => return ExitCode::from(run_selftest() as u8),
            "--continue" | "-c" => continue_mode = true,
            "--prompt" => {
                if let Some(v) = args.get(i + 1) {
                    prompt = v.clone();
                    i += 1;
                }
            }
            "--help" | "-h" => {
                println!("Usage: chief-guard [--continue | --prompt TEXT | --selftest]");
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
        i += 1;
    }

    ExitCode::from(run_guard(continue_mode, &prompt) as u8)
}
