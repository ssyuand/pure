use pure_backup::{
    default_antigravity_dir, default_assistant_dir, default_dest_dir, default_pinned_conv_path,
    default_remote_config_path, log, resolve_conv_id, resolve_retention,
    run_backup_with_retention, run_restore, run_selftest, show_status_json,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(s)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut conv_id: Option<String> = None;
    let mut dest = default_dest_dir();
    let mut remote: Option<String> = None;
    let mut no_remote = false;
    let mut retain_recent: Option<String> = None;
    let mut retain_days: Option<String> = None;
    let mut restore: Option<String> = None;
    let mut target_root: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut selftest = false;
    let mut status = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => selftest = true,
            "--status" => status = true,
            "--no-remote" => no_remote = true,
            "--dry-run" => dry_run = true,
            "--conv-id" => {
                if let Some(v) = args.get(i + 1) {
                    conv_id = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("ERROR: --conv-id requires a value");
                    return ExitCode::from(2);
                }
            }
            "--dest" => {
                if let Some(v) = args.get(i + 1) {
                    dest = expand_tilde(v);
                    i += 1;
                } else {
                    eprintln!("ERROR: --dest requires a path");
                    return ExitCode::from(2);
                }
            }
            "--remote" => {
                if let Some(v) = args.get(i + 1) {
                    remote = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("ERROR: --remote requires user@host:~/path");
                    return ExitCode::from(2);
                }
            }
            "--retain-recent" => {
                if let Some(v) = args.get(i + 1) {
                    retain_recent = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("ERROR: --retain-recent requires an integer >= 1");
                    return ExitCode::from(2);
                }
            }
            "--retain-days" => {
                if let Some(v) = args.get(i + 1) {
                    retain_days = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("ERROR: --retain-days requires an integer >= 0");
                    return ExitCode::from(2);
                }
            }
            "--restore" => {
                if let Some(v) = args.get(i + 1) {
                    restore = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("ERROR: --restore requires snapshot ID or 'latest'");
                    return ExitCode::from(2);
                }
            }
            "--target-root" => {
                if let Some(v) = args.get(i + 1) {
                    target_root = Some(expand_tilde(v));
                    i += 1;
                } else {
                    eprintln!("ERROR: --target-root requires a path");
                    return ExitCode::from(2);
                }
            }
            "-h" | "--help" => {
                println!(
                    "usage: chief-context-backup [--conv-id ID] [--dest DIR] [--remote SPEC] [--no-remote] [--retain-recent N] [--retain-days N] [--restore SNAPSHOT] [--target-root DIR] [--dry-run] [--status] [--selftest]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                if let Some(v) = other.strip_prefix("--retain-recent=") {
                    retain_recent = Some(v.to_string());
                } else if let Some(v) = other.strip_prefix("--retain-days=") {
                    retain_days = Some(v.to_string());
                } else {
                    eprintln!("ERROR: unknown flag '{other}'");
                    return ExitCode::from(2);
                }
            }
        }
        i += 1;
    }

    if selftest {
        return ExitCode::from(run_selftest() as u8);
    }
    if status {
        println!("{}", show_status_json(&dest));
        return ExitCode::SUCCESS;
    }
    if let Some(snap_ref) = restore {
        return match run_restore(&snap_ref, &dest, target_root.as_deref(), dry_run) {
            Ok(json_out) => {
                println!("{json_out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::from(1)
            }
        };
    }

    let (eff_retain_recent, eff_retain_days) =
        match resolve_retention(retain_recent.as_deref(), retain_days.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return ExitCode::from(2);
            }
        };
    let resolved_id = match resolve_conv_id(conv_id.as_deref(), &default_pinned_conv_path()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };
    match run_backup_with_retention(
        &resolved_id,
        &dest,
        &default_antigravity_dir(),
        &default_assistant_dir(),
        !no_remote,
        remote.as_deref(),
        &default_remote_config_path(),
        eff_retain_recent,
        eff_retain_days,
    ) {
        Ok(res) => {
            let cid_short = &res.conv_id[..res.conv_id.len().min(12)];
            let warn_suffix = if res.vanished_files {
                format!(" vanished_files=true warnings={}", res.warnings.len())
            } else {
                String::new()
            };
            log(&format!(
                "LOCAL OK snap={} conv={cid_short} conv_db={}B sum_db={}B brain={}files/{}B transcript_lines={} pruned={} duration={}s remote={}{warn_suffix}",
                res.snapshot_id,
                res.conv_db_bytes,
                res.sum_db_bytes,
                res.brain_files,
                res.brain_bytes,
                res.transcript_lines,
                res.pruned_count,
                res.duration_sec,
                res.remote_status
            ));
            if !res.remote_ok {
                log(&format!("REMOTE WARN ({})", res.remote_status));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::from(1)
        }
    }
}
