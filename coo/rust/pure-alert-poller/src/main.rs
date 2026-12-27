use pure_alert_poller::{json::push_json_str, run_selftest, run_ssh_poll};
use std::env;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: pure-alert-poller [--selftest] --ssh-target USER@HOST \
         [--lima-vm NAME] [--db-path PATH] [--source NAME] [--timeout SECS]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut ssh_target = env::var("PURE_ALERT_SSH_TARGET").ok().filter(|s| !s.is_empty());
    let mut lima_vm = env::var("PURE_ALERT_LIMA_VM").ok().filter(|s| !s.is_empty());
    let mut db_path = env::var("PURE_ALERT_DB_PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/lib/netlog/netlog.db".to_string());
    let mut source = "livepilot".to_string();
    let mut timeout_s = 12.0f64;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => return ExitCode::from(run_selftest() as u8),
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--ssh-target" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--ssh-target requires a value");
                    return ExitCode::from(2);
                };
                ssh_target = Some(v.clone());
                i += 1;
            }
            s if s.starts_with("--ssh-target=") => {
                ssh_target = Some(s["--ssh-target=".len()..].to_string());
            }
            "--lima-vm" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--lima-vm requires a value");
                    return ExitCode::from(2);
                };
                lima_vm = Some(v.clone());
                i += 1;
            }
            s if s.starts_with("--lima-vm=") => {
                lima_vm = Some(s["--lima-vm=".len()..].to_string());
            }
            "--db-path" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--db-path requires a value");
                    return ExitCode::from(2);
                };
                db_path = v.clone();
                i += 1;
            }
            s if s.starts_with("--db-path=") => {
                db_path = s["--db-path=".len()..].to_string();
            }
            "--source" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--source requires a value");
                    return ExitCode::from(2);
                };
                source = v.clone();
                i += 1;
            }
            s if s.starts_with("--source=") => {
                source = s["--source=".len()..].to_string();
            }
            "--timeout" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--timeout requires seconds");
                    return ExitCode::from(2);
                };
                let Ok(n) = v.parse::<f64>() else {
                    eprintln!("invalid --timeout '{v}'");
                    return ExitCode::from(2);
                };
                timeout_s = n;
                i += 1;
            }
            other => {
                eprintln!("unknown flag: {other}");
                print_usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(target) = ssh_target else {
        eprintln!("--ssh-target or PURE_ALERT_SSH_TARGET is required");
        print_usage();
        return ExitCode::from(2);
    };
    let cursor = env::var("WATCHDOG_ALERT_CURSOR").unwrap_or_default();
    let cursor = cursor.trim();

    match run_ssh_poll(&target, lima_vm.as_deref(), &db_path, &source, cursor, timeout_s) {
        Ok((new_cur, alerts, suppressed)) => {
            if suppressed > 0 {
                eprintln!(
                    "pure-alert-poller: suppressed {suppressed} superseded watch:*_offline alert(s)"
                );
            }
            let mut out = String::from("{\"cursor\":");
            push_json_str(&mut out, &new_cur);
            out.push_str(",\"alerts\":[");
            for (idx, a) in alerts.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&a.to_json());
            }
            out.push_str("]}");
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err((rc, msg)) => {
            eprintln!("{msg}");
            ExitCode::from((rc.clamp(1, 255)) as u8)
        }
    }
}
