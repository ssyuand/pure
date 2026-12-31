use pure_guard::{DEFAULT_BOOT_PROMPT, is_valid_model_id, run_guard, run_selftest};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut continue_mode = false;
    let mut prompt = DEFAULT_BOOT_PROMPT.to_string();
    let mut cli_model: Option<String> = None;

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
            "--model" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("[chief-guard] error: --model requires a valid model id");
                    return ExitCode::from(2);
                };
                if !is_valid_model_id(v) {
                    eprintln!("[chief-guard] error: invalid --model value {v:?}");
                    return ExitCode::from(2);
                }
                cli_model = Some(v.trim().to_string());
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: chief-guard [--continue | --prompt TEXT | --model MODEL | --selftest]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                if let Some(v) = other.strip_prefix("--model=") {
                    if !is_valid_model_id(v) {
                        eprintln!("[chief-guard] error: invalid --model value {v:?}");
                        return ExitCode::from(2);
                    }
                    cli_model = Some(v.trim().to_string());
                }
            }
        }
        i += 1;
    }

    ExitCode::from(run_guard(continue_mode, &prompt, cli_model.as_deref()) as u8)
}
