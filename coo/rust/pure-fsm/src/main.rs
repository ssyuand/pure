use pure_fsm::{
    ChatSnapshot, ChatState, build_mermaid, conformance_report_json, finish_task, redact_secrets,
    replay_events, start_task, task_fsm, verify_model, verify_specs,
};
use std::env;
use std::path::Path;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: pure-fsm <verify|verify-specs [--repo <path>]|mermaid|demo|conformance|task-verify <path> [--now <epoch>]|task-conformance>"
    );
}

fn run_demo() -> Result<(), Box<dyn std::error::Error>> {
    let mut snap = ChatSnapshot::default();
    let mut events = Vec::new();

    let steps: Vec<(String, ChatSnapshot, Vec<_>)> = {
        let mut out = Vec::new();
        let (s1, e1) = start_task(
            &snap,
            "deploy",
            ChatState::Working,
            &format!("deploying release token={} {}.{}", "Bearer", "eyJhbGciOiJIUzI1NiJ9", "DEMO_SECRET"),
            1000.0,
            Some("msg-1"),
            "demo-1",
        )?;
        snap = s1.clone();
        events.extend(e1.iter().cloned());
        out.push(("start deploy (WORKING)".to_string(), s1, e1));

        let (s2, e2) = start_task(
            &snap,
            "audit",
            ChatState::Warn,
            &format!("latency spike key={}", ["sk", "proj", "DEMO_SECRET_0123456789abcdef"].join("-")),
            1001.25,
            Some("msg-2"),
            "demo-2",
        )?;
        snap = s2.clone();
        events.extend(e2.iter().cloned());
        out.push(("start audit (WARN)".to_string(), s2, e2));

        let (s3, e3) = finish_task(
            &snap,
            "audit",
            ChatState::Done,
            "latency stabilized",
            1002.5,
            Some("msg-3"),
            "demo-3",
        )?;
        snap = s3.clone();
        events.extend(e3.iter().cloned());
        out.push(("finish audit (DONE, deploy still active)".to_string(), s3, e3));

        let (s4, e4) = finish_task(
            &snap,
            "deploy",
            ChatState::Done,
            "release live",
            1004.0,
            Some("msg-4"),
            "demo-4",
        )?;
        snap = s4.clone();
        events.extend(e4.iter().cloned());
        out.push(("finish deploy (DONE -> IDLE settle)".to_string(), s4, e4));
        out
    };

    for (label, state_snap, emitted) in steps {
        println!(
            "{label}: state={} active_tasks={} emitted={}",
            state_snap.state,
            state_snap.active_tasks.len(),
            emitted.len()
        );
    }

    let replayed = replay_events(&events)?;
    if replayed != snap {
        return Err("replay verification mismatch".into());
    }
    println!("replay_match=true events={}", events.len());
    println!("{}", snap.to_json());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(1);
    }

    if args[0] == "verify-specs" {
        let repo_arg: Option<&Path> = match args.as_slice() {
            [_] => None,
            [_, flag, val] if flag == "--repo" => Some(Path::new(val.as_str())),
            [_, combined] if combined.starts_with("--repo=") => {
                let Some(val) = combined.strip_prefix("--repo=").filter(|v| !v.is_empty()) else {
                    print_usage();
                    return ExitCode::from(1);
                };
                Some(Path::new(val))
            }
            _ => {
                print_usage();
                return ExitCode::from(1);
            }
        };
        return match verify_specs::verify_specs(repo_arg) {
            Ok(report) => {
                println!("{}", report.summary_line());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("verify-specs failed: {}", redact_secrets(&err));
                ExitCode::from(1)
            }
        };
    }

    if args[0] == "task-verify" {
        let parse_epoch_u64 = |raw: &str| -> Option<u64> {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            raw.parse::<u64>().ok().filter(|&v| v <= i64::MAX as u64)
        };
        let mut path_arg: Option<&str> = None;
        let mut now_opt: Option<u64> = None;
        let mut i = 1usize;
        while i < args.len() {
            if args[i] == "--now" {
                if now_opt.is_some() {
                    eprintln!("task-verify failed: duplicate --now flag");
                    return ExitCode::from(1);
                }
                let Some(raw) = args.get(i + 1) else {
                    print_usage();
                    return ExitCode::from(1);
                };
                match parse_epoch_u64(raw) {
                    Some(v) => now_opt = Some(v),
                    None => {
                        eprintln!("task-verify failed: invalid --now epoch");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            } else if let Some(raw) = args[i].strip_prefix("--now=") {
                if now_opt.is_some() {
                    eprintln!("task-verify failed: duplicate --now flag");
                    return ExitCode::from(1);
                }
                match parse_epoch_u64(raw) {
                    Some(v) => now_opt = Some(v),
                    None => {
                        eprintln!("task-verify failed: invalid --now epoch");
                        return ExitCode::from(1);
                    }
                }
                i += 1;
            } else if args[i].starts_with('-') || path_arg.is_some() {
                print_usage();
                return ExitCode::from(1);
            } else {
                path_arg = Some(args[i].as_str());
                i += 1;
            }
        }
        let Some(ledger_path) = path_arg else {
            print_usage();
            return ExitCode::from(1);
        };
        return match task_fsm::verify_jsonl_opt(Path::new(ledger_path), now_opt) {
            Ok(report) => {
                print!("{}", report.to_json());
                if report.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(err) => {
                eprintln!("task-verify failed: {}", redact_secrets(&err.to_string()));
                ExitCode::from(1)
            }
        };
    }

    if args.len() != 1 {
        print_usage();
        return ExitCode::from(1);
    }

    match args[0].as_str() {
        "verify" => match verify_model() {
            Ok(report) => {
                println!(
                    "ok={} states={} edges={} interleavings={}",
                    report.ok,
                    report.states_checked,
                    report.edges_checked,
                    report.interleavings_checked
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("verify failed: {err}");
                ExitCode::from(1)
            }
        },
        "mermaid" => {
            print!("{}", build_mermaid());
            ExitCode::SUCCESS
        }
        "demo" => match run_demo() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("demo failed: {err}");
                ExitCode::from(1)
            }
        },
        "conformance" => match conformance_report_json() {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("conformance failed: {err}");
                ExitCode::from(1)
            }
        },
        "task-conformance" => match task_fsm::task_conformance_report_json() {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("task-conformance failed: {}", redact_secrets(&err.to_string()));
                ExitCode::from(1)
            }
        },
        _ => {
            print_usage();
            ExitCode::from(1)
        }
    }
}
