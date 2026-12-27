use pure_slim::{Mode, SlimConfig, default_spill_dir, now_epoch_secs, run_wrapped, slim_output};
use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: pure-slim [auto|git|cargo|tmux|systemd] [--max-lines N] [-- <cmd...>]\n\
         Reads stdin when no '-- <cmd...>' is given; preserves exact wrapped exit code."
    );
}

fn parse_mode(raw: &str) -> Option<Mode> {
    match raw {
        "auto" => Some(Mode::Auto),
        "git" => Some(Mode::Git),
        "cargo" => Some(Mode::Cargo),
        "tmux" => Some(Mode::Tmux),
        "systemd" => Some(Mode::Systemd),
        _ => None,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut mode = Mode::Auto;
    let mut mode_set = false;
    let mut max_lines: usize = 60;
    let mut cmd_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            cmd_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--max-lines" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("ERROR: --max-lines requires a non-negative integer");
                    return ExitCode::from(2);
                };
                let Ok(n) = val.parse::<usize>() else {
                    eprintln!("ERROR: invalid --max-lines '{val}'");
                    return ExitCode::from(2);
                };
                max_lines = n;
                i += 1;
            }
            s if s.starts_with("--max-lines=") => {
                let val = &s["--max-lines=".len()..];
                let Ok(n) = val.parse::<usize>() else {
                    eprintln!("ERROR: invalid --max-lines '{val}'");
                    return ExitCode::from(2);
                };
                max_lines = n;
            }
            other => {
                if !mode_set
                    && let Some(m) = parse_mode(other)
                {
                    mode = m;
                    mode_set = true;
                } else {
                    eprintln!("ERROR: unknown argument '{other}'");
                    print_usage();
                    return ExitCode::from(2);
                }
            }
        }
        i += 1;
    }

    let cfg = SlimConfig {
        mode,
        max_lines,
        spill_dir: default_spill_dir(),
        now_epoch_s: now_epoch_secs(),
    };

    let (raw, exit_code) = if !cmd_args.is_empty() {
        run_wrapped(&cmd_args)
    } else {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("ERROR: failed reading stdin: {err}");
            return ExitCode::from(1);
        }
        (buf, 0)
    };

    let res = slim_output(&raw, &cmd_args, &cfg);
    let mut out = io::stdout().lock();
    let _ = out.write_all(res.output.as_bytes());
    let _ = out.flush();
    ExitCode::from(exit_code.clamp(0, 255) as u8)
}
