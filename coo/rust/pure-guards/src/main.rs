use std::env;
use std::path::Path;

fn main() {
    let mut all = env::args();
    let argv0 = all.next().unwrap_or_default();
    let rest: Vec<String> = all.collect();
    let base = Path::new(&argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pure-guards");

    let rc = match base {
        "ssh" | "ssh-guard" | "ssh-guard.sh" => pure_guards::run_ssh_guard(&rest),
        "scp" | "scp-guard" | "scp-guard.sh" => pure_guards::run_scp_guard(&rest),
        "sync-agent-rules" | "sync-agent-rules.sh" => pure_guards::run_sync_rules(&rest),
        _ => match rest.first().map(String::as_str) {
            Some("ssh") => pure_guards::run_ssh_guard(&rest[1..]),
            Some("scp") => pure_guards::run_scp_guard(&rest[1..]),
            Some("sync-rules") | Some("sync-agent-rules") => pure_guards::run_sync_rules(&rest[1..]),
            Some("--selftest") => pure_guards::run_selftest(),
            _ => {
                eprintln!("usage: pure-guards <ssh|scp|sync-rules|--selftest> [args...]");
                2
            }
        },
    };
    std::process::exit(rc);
}
