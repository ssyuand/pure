use std::env;
use std::path::Path;

fn main() {
    let mut all = env::args();
    let argv0 = all.next().unwrap_or_default();
    let rest: Vec<String> = all.collect();
    let base = Path::new(&argv0).file_name().and_then(|n| n.to_str()).unwrap_or("pure-portal");
    let rc = match base {
        "chief" => pure_portal::run_chief(&rest),
        "chief-portal" => pure_portal::run_chief_portal(&rest),
        "pure-sync" => pure_portal::run_pure_sync(),
        _ => match rest.first().map(String::as_str) {
            Some("chief") => pure_portal::run_chief(&rest[1..]),
            Some("chief-portal") => pure_portal::run_chief_portal(&rest[1..]),
            Some("pure-sync") => pure_portal::run_pure_sync(),
            Some("--selftest") => pure_portal::run_selftest(),
            _ => {
                eprintln!("usage: pure-portal <chief|chief-portal|pure-sync|--selftest> [args...]");
                2
            }
        },
    };
    std::process::exit(rc);
}
