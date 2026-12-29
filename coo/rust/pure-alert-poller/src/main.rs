use pure_alert_poller::{
    AlertRow, MAX_TIMEOUT_S, apply_alert_waivers, json::push_json_str, load_alert_waivers,
    parse_poll_payload, run_selftest, run_ssh_poll, today_utc_days,
};
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: pure-alert-poller [--selftest | --filter-stdin] --ssh-target USER@HOST \
         [--lima-vm NAME] [--db-path PATH] [--source NAME] [--timeout SECS]"
    );
}

fn emit_filtered(new_cur: &str, alerts: Vec<AlertRow>, suppressed: usize) {
    if suppressed > 0 {
        eprintln!(
            "pure-alert-poller: suppressed {suppressed} superseded watch:*_offline alert(s)"
        );
    }
    let (waivers, load_warnings) = load_alert_waivers();
    for w in load_warnings {
        eprintln!("pure-alert-poller: warning: {w}");
    }
    let (kept, waived, apply_warnings) = apply_alert_waivers(alerts, &waivers, today_utc_days());
    for w in apply_warnings {
        eprintln!("pure-alert-poller: warning: {w}");
    }
    if !waived.is_empty() {
        eprintln!("pure-alert-poller: waived {} alert(s)", waived.len());
        for (a, reason) in &waived {
            eprintln!(
                "pure-alert-poller: waived id={} key={} source={} | reason={reason}",
                a.id, a.key, a.source
            );
        }
    }
    let mut out = String::from("{\"cursor\":");
    push_json_str(&mut out, new_cur);
    out.push_str(",\"alerts\":[");
    for (idx, a) in kept.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&a.to_json());
    }
    out.push_str("]}");
    println!("{out}");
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
    let mut filter_stdin = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => return ExitCode::from(run_selftest() as u8),
            "--filter-stdin" => filter_stdin = true,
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
                if !n.is_finite()
                    || n <= 0.0
                    || n > MAX_TIMEOUT_S
                    || std::time::Duration::try_from_secs_f64(n.max(1.0)).is_err()
                {
                    eprintln!("invalid --timeout '{v}'");
                    return ExitCode::from(2);
                }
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

    if filter_stdin {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("pure-alert-poller: stdin: {err}");
            return ExitCode::from(2);
        }
        return match parse_poll_payload(&buf, &source) {
            Ok((new_cur, alerts, suppressed)) => {
                emit_filtered(&new_cur, alerts, suppressed);
                ExitCode::SUCCESS
            }
            Err((rc, msg)) => {
                eprintln!("{msg}");
                ExitCode::from((rc.clamp(1, 255)) as u8)
            }
        };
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
            emit_filtered(&new_cur, alerts, suppressed);
            ExitCode::SUCCESS
        }
        Err((rc, msg)) => {
            eprintln!("{msg}");
            ExitCode::from((rc.clamp(1, 255)) as u8)
        }
    }
}
