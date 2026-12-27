use pure_hub::{assistant, doctor, run_selftest, urls, views, workspace};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let first = args.first().map(String::as_str).unwrap_or("");

    let rc = match first {
        "--selftest" => run_selftest(),
        "-h" | "--help" => {
            println!(
                "Usage: pure-hub [--workspace [--login|--popup] [--cmd-file=PATH] | --status [DIR] [WIDTH] | \
                 --live-board <kind> <target> | --assistant [client] | --assistant-boot | \
                 --ensure-chief | --ensure-assistant | --chief-popup | --memory | --init-projects | \
                 --usage [days] | --fleet | --fleet-remote | --quota | --urls [pane] [tty] | \
                 --urls-open [pane] [tty] | --urls-pick <file> [tty] | \
                 --urls-copy-latest [-L|-S|--socket SOCK] [pane] [tty] | --urls-extract | \
                 --doctor [--check|--fix] | --errors | --selftest]"
            );
            0
        }
        "--assistant" => {
            assistant::cmd_assistant(args.get(1).map(String::as_str).unwrap_or(""));
            0
        }
        "--assistant-boot" => {
            assistant::cmd_assistant_boot();
            0
        }
        "--ensure-chief" => {
            assistant::ensure_chief_server();
            0
        }
        "--ensure-assistant" => {
            assistant::ensure_assistant_session();
            0
        }
        "--chief-popup" => assistant::cmd_chief_popup(),
        "--memory" => {
            assistant::cmd_memory();
            0
        }
        "--init-projects" => {
            assistant::cmd_init_projects();
            0
        }
        "--status" => {
            let dir = args.get(1).map(String::as_str).unwrap_or("");
            let width = args.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(120);
            print!("{}", views::get_status(dir, width));
            0
        }
        "--live-board" => {
            let kind = args.get(1).map(String::as_str).unwrap_or("sess");
            let target = args.get(2).map(String::as_str).unwrap_or("");
            print!("{}", workspace::render_live_board(kind, target));
            0
        }
        "--usage" => {
            let days = args.get(1).map(String::as_str).unwrap_or("7");
            views::cmd_usage(days);
            0
        }
        "--fleet" => {
            views::cmd_fleet_view(false);
            0
        }
        "--fleet-remote" => {
            views::cmd_fleet_view(true);
            0
        }
        "--quota" => {
            views::cmd_quota_view();
            0
        }
        "--urls" => {
            urls::cmd_urls(
                args.get(1).map(String::as_str).unwrap_or(""),
                args.get(2).map(String::as_str).unwrap_or(""),
            );
            0
        }
        "--urls-open" => {
            urls::cmd_urls_open(
                args.get(1).map(String::as_str).unwrap_or(""),
                args.get(2).map(String::as_str).unwrap_or(""),
            );
            0
        }
        "--urls-pick" => {
            urls::cmd_urls_pick(
                args.get(1).map(String::as_str).unwrap_or(""),
                args.get(2).map(String::as_str).unwrap_or(""),
            );
            0
        }
        "--urls-copy-latest" => {
            urls::cmd_urls_copy_latest(&args[1..]);
            0
        }
        "--urls-extract" => {
            urls::cmd_extract_urls_stdin();
            0
        }
        "--doctor" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("interactive");
            doctor::cmd_doctor(sub)
        }
        "--errors" => {
            views::cmd_errors();
            0
        }
        "--workspace" | "" => {
            let mut mode = String::new();
            let mut cmd_file = String::new();
            let start = usize::from(first == "--workspace");
            for a in &args[start..] {
                match a.as_str() {
                    "--login" | "--popup" => mode = a.clone(),
                    s if s.starts_with("--cmd-file=") => {
                        cmd_file = s["--cmd-file=".len()..].to_string();
                    }
                    other => {
                        eprintln!("[pure-hub] Unknown workspace option: {other}");
                        return ExitCode::from(2);
                    }
                }
            }
            if mode.is_empty() {
                mode = if env::var("TMUX").is_ok_and(|t| !t.is_empty()) {
                    "--popup".to_string()
                } else {
                    "--login".to_string()
                };
            }
            workspace::cmd_workspace(&mode, &cmd_file)
        }
        other => {
            eprintln!("[pure-hub] Unknown option: {other}");
            2
        }
    };

    ExitCode::from(rc as u8)
}
