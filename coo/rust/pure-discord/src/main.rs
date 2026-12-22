mod config;
mod json;
mod store;

use config::Config;
use pure_fsm::{build_mermaid, verify_model};
use std::env;
use std::process::ExitCode;
use store::{apply_status, read_snapshot_or_default, reconcile_presence};

fn print_usage() {
    eprintln!(
        "usage:\n  pure-discord state [--json|--mermaid]\n  pure-discord status <working|warn|done> [--reason TEXT]\n  pure-discord reconcile\n  pure-discord verify"
    );
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    State { as_json: bool, as_mermaid: bool },
    Status { status_key: String, reason: String },
    Reconcile,
    Verify,
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first() else {
        return Err("missing subcommand".to_string());
    };
    let rest = &args[1..];
    match sub.as_str() {
        "state" => {
            let mut as_json = false;
            let mut as_mermaid = false;
            for arg in rest {
                match arg.as_str() {
                    "--json" => as_json = true,
                    "--mermaid" => as_mermaid = true,
                    other => {
                        return Err(format!(
                            "unknown state flag '{other}' (expected [--json | --mermaid])"
                        ));
                    }
                }
            }
            if as_json && as_mermaid {
                return Err("--json and --mermaid are mutually exclusive".to_string());
            }
            Ok(Command::State {
                as_json,
                as_mermaid,
            })
        }
        "status" => {
            let mut reason = String::new();
            let mut positional = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--reason" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--reason requires a value".to_string());
                    };
                    reason = val.clone();
                    i += 2;
                } else if arg.starts_with('-') {
                    return Err(format!(
                        "unknown status flag '{arg}' (expected [--reason TEXT])"
                    ));
                } else {
                    positional.push(arg.to_string());
                    i += 1;
                }
            }
            if positional.len() != 1 {
                return Err("status requires <working|warn|done> [--reason TEXT]".to_string());
            }
            let status_key = positional[0].trim().to_ascii_lowercase();
            if !matches!(status_key.as_str(), "working" | "warn" | "done") {
                return Err(format!(
                    "invalid status '{}' (expected working|warn|done)",
                    positional[0]
                ));
            }
            Ok(Command::Status { status_key, reason })
        }
        "reconcile" => {
            if !rest.is_empty() {
                return Err(format!("unexpected argument '{}' for reconcile", rest[0]));
            }
            Ok(Command::Reconcile)
        }
        "verify" => {
            if !rest.is_empty() {
                return Err(format!("unexpected argument '{}' for verify", rest[0]));
            }
            Ok(Command::Verify)
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn format_state_human(snap: &pure_fsm::ChatSnapshot) -> String {
    let prev_s = snap.prev_state.map_or("-", pure_fsm::ChatState::as_str);
    let mid_s = if snap.message_id.is_empty() {
        "-"
    } else {
        &snap.message_id
    };
    let why_s = if snap.reason.is_empty() {
        "-"
    } else {
        &snap.reason
    };
    let tasks_s = if snap.active_tasks.is_empty() {
        "0".to_string()
    } else {
        let ids: Vec<&str> = snap.active_tasks.keys().map(String::as_str).collect();
        format!("{} [{}]", ids.len(), ids.join(","))
    };

    let mut out = format!(
        "state={} prev={} seq={} active_tasks={} msg={} ts={} reason={}\n",
        snap.state, prev_s, snap.seq, tasks_s, mid_s, snap.ts, why_s
    );
    let start = snap.history.len().saturating_sub(8);
    for ent in snap.history.iter().skip(start) {
        let e_mid = if ent.message_id.is_empty() {
            "-"
        } else {
            &ent.message_id
        };
        let e_why = if ent.reason.is_empty() {
            "-"
        } else {
            &ent.reason
        };
        out.push_str(&format!(
            "  #{} {} -> {} ({}) msg={} ts={}\n",
            ent.seq, ent.from, ent.to, e_why, e_mid, ent.ts
        ));
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            return ExitCode::from(1);
        }
    };

    let cfg = Config::load();
    match cmd {
        Command::State {
            as_json,
            as_mermaid,
        } => {
            if as_mermaid {
                print!("{}", build_mermaid());
                return ExitCode::SUCCESS;
            }
            let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
            if as_json {
                println!("{}", snap.to_json());
            } else {
                print!("{}", format_state_human(&snap));
            }
            ExitCode::SUCCESS
        }
        Command::Status { status_key, reason } => match apply_status(&cfg, &status_key, &reason) {
            Ok(res) => {
                println!("{}", res.to_json());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(1)
            }
        },
        Command::Reconcile => {
            let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
            match reconcile_presence(&snap, &cfg.presence_file) {
                Ok(res) => {
                    println!("{}", res.to_json());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Verify => match verify_model() {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parse_valid_cli_commands() {
        assert_eq!(
            parse_args(&s(&["state"])).unwrap(),
            Command::State {
                as_json: false,
                as_mermaid: false
            }
        );
        assert_eq!(
            parse_args(&s(&["state", "--json"])).unwrap(),
            Command::State {
                as_json: true,
                as_mermaid: false
            }
        );
        assert_eq!(
            parse_args(&s(&["state", "--mermaid"])).unwrap(),
            Command::State {
                as_json: false,
                as_mermaid: true
            }
        );
        assert_eq!(
            parse_args(&s(&["status", "working", "--reason", "fix bug"])).unwrap(),
            Command::Status {
                status_key: "working".to_string(),
                reason: "fix bug".to_string(),
            }
        );
        assert_eq!(
            parse_args(&s(&["status", "--reason", "ok", "DONE"])).unwrap(),
            Command::Status {
                status_key: "done".to_string(),
                reason: "ok".to_string(),
            }
        );
        assert_eq!(parse_args(&s(&["reconcile"])).unwrap(), Command::Reconcile);
        assert_eq!(parse_args(&s(&["verify"])).unwrap(), Command::Verify);
    }

    #[test]
    fn parse_rejects_invalid_and_missing_flags() {
        for bad in [
            vec![],
            s(&["unknown"]),
            s(&["state", "--yaml"]),
            s(&["state", "--json", "--mermaid"]),
            s(&["status"]),
            s(&["status", "invalid"]),
            s(&["status", "working", "--reason"]),
            s(&["status", "working", "--bogus"]),
            s(&["status", "working", "warn"]),
            s(&["reconcile", "--extra"]),
            s(&["verify", "extra"]),
        ] {
            assert!(
                parse_args(&bad).is_err(),
                "expected parse_args to reject {bad:?}"
            );
        }
    }
}
