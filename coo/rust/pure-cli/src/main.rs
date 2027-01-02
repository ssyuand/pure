use pure_cli::{cmd_doctor, cmd_hygiene, cmd_setup, cmd_test, gather_status, resolve_tool, run_selftest};
use std::env;
use std::process::{Command, ExitCode};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

fn print_usage() {
    eprintln!(
        "usage:\n  \
         pure [status [--json] [--quota]]\n  \
         pure doctor [--fix]\n  \
         pure test [--fast] [--ci]\n  \
         pure hygiene [FILE...]\n  \
         pure setup [--check|--dry-run]\n  \
         pure chief <attach|status|logs|backup|restore|compact|restart> [OPTS]\n  \
         pure models <status|check|list>\n  \
         pure logs [--clear-stale] [--rotate] [--tail N]\n  \
         pure adr <init|new|render|check|lookup|context|--selftest> [OPTS]\n  \
         pure tasks <add|plan-waves|set|accept|link-msg|claim|promote|next|list|tree|show|check|mirror|--selftest> [OPTS]\n  \
         pure --selftest"
    );
}

fn is_exec_file(p: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_companion_bin(name: &str) -> Option<std::path::PathBuf> {
    let repo = pure_cli::detect_pure_repo();
    env::var("PURE_BIN_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|d| std::path::PathBuf::from(d).join(name))
        .filter(|p| is_exec_file(p))
        .or_else(|| {
            env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|dir| dir.join(name)))
                .filter(|p| is_exec_file(p))
        })
        .or_else(|| resolve_tool(name, false))
        .or_else(|| {
            let rel = repo.join("coo/rust/target/release").join(name);
            is_exec_file(&rel).then_some(rel)
        })
        .or_else(|| {
            let dbg = repo.join("coo/rust/target/debug").join(name);
            is_exec_file(&dbg).then_some(dbg)
        })
}

fn passthrough(prog: &str, args: &[String]) -> ExitCode {
    match Command::new(prog).args(args).status() {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("ERROR: failed running {prog}: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        gather_status(false).render();
        return ExitCode::SUCCESS;
    }
    match args[0].as_str() {
        "--selftest" => ExitCode::from(run_selftest() as u8),
        "-h" | "--help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "status" => {
            let as_json = args[1..].iter().any(|a| a == "--json");
            let quota = args[1..].iter().any(|a| a == "--quota");
            let st = gather_status(quota);
            if as_json {
                println!("{}", st.to_json());
            } else {
                st.render();
            }
            ExitCode::SUCCESS
        }
        "doctor" => {
            let fix = args[1..].iter().any(|a| a == "--fix");
            ExitCode::from(cmd_doctor(fix) as u8)
        }
        "test" => {
            let fast = args[1..].iter().any(|a| a == "--fast");
            let ci = args[1..].iter().any(|a| a == "--ci");
            ExitCode::from(cmd_test(fast, ci) as u8)
        }
        "hygiene" => ExitCode::from(cmd_hygiene(&args[1..]) as u8),
        "setup" => ExitCode::from(cmd_setup(&args[1..]) as u8),
        "chief" => {
            let Some(action) = args.get(1).map(String::as_str) else {
                print_usage();
                return ExitCode::from(2);
            };
            let rest = &args[2..];
            match action {
                "attach" => {
                    let Some(bin) = resolve_tool("chief", false) else {
                        eprintln!("ERROR: chief launcher not found");
                        return ExitCode::from(1);
                    };
                    let mut cmd = Command::new(bin);
                    if rest.iter().any(|a| a == "--direct") {
                        cmd.arg("--direct");
                    }
                    #[cfg(unix)]
                    {
                        let err = cmd.exec();
                        eprintln!("ERROR: exec failed: {err}");
                        ExitCode::from(1)
                    }
                    #[cfg(not(unix))]
                    {
                        let rc = cmd.status().ok().and_then(|s| s.code()).unwrap_or(1);
                        ExitCode::from(rc as u8)
                    }
                }
                "status" => {
                    let c = pure_cli::collect_chief();
                    let b = pure_cli::collect_backup();
                    println!("{{\"chief\":{},\"backup\":{}}}", c.to_json(), b.to_json());
                    ExitCode::SUCCESS
                }
                "logs" => {
                    let mut tail = "40".to_string();
                    let mut i = 0;
                    while i < rest.len() {
                        if rest[i] == "--tail"
                            && let Some(v) = rest.get(i + 1)
                        {
                            tail = v.clone();
                            i += 1;
                        }
                        i += 1;
                    }
                    passthrough(
                        "journalctl",
                        &["-u".into(), "chief-core.service".into(), "-n".into(), tail, "--no-pager".into()],
                    )
                }
                "backup" => {
                    let Some(bin) = resolve_tool("chief-context-backup", false) else {
                        eprintln!("ERROR: chief-context-backup not found");
                        return ExitCode::from(1);
                    };
                    passthrough(&bin.to_string_lossy(), rest)
                }
                "restore" => {
                    let Some(snap) = rest.first() else {
                        eprintln!("ERROR: pure chief restore requires <snapshot_id|latest>");
                        return ExitCode::from(2);
                    };
                    let Some(bin) = resolve_tool("chief-context-backup", false) else {
                        eprintln!("ERROR: chief-context-backup not found");
                        return ExitCode::from(1);
                    };
                    let mut pass = vec!["--restore".to_string(), snap.clone()];
                    pass.extend_from_slice(&rest[1..]);
                    passthrough(&bin.to_string_lossy(), &pass)
                }
                "compact" => {
                    let Some(bin) = resolve_tool("chief-auto-compact", false) else {
                        eprintln!("ERROR: chief-auto-compact not found");
                        return ExitCode::from(1);
                    };
                    let mut pass = Vec::new();
                    if !rest.iter().any(|a| a == "--dry-run" || a == "--run") {
                        pass.push("--run".to_string());
                    }
                    pass.extend_from_slice(rest);
                    passthrough(&bin.to_string_lossy(), &pass)
                }
                "restart" => {
                    if !rest.iter().any(|a| a == "--yes") {
                        eprintln!("REFUSED: 'pure chief restart' interrupts the live Chief supervisor. Re-run with --yes to confirm.");
                        return ExitCode::from(2);
                    }
                    let mut s_args = Vec::new();
                    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                        s_args.push("-n".into());
                    }
                    s_args.extend(["systemctl".into(), "restart".into(), "chief-core.service".into()]);
                    passthrough("sudo", &s_args)
                }
                other => {
                    eprintln!("ERROR: unknown chief action: {other}");
                    ExitCode::from(2)
                }
            }
        }
        "models" => {
            let Some(action) = args.get(1).map(String::as_str) else {
                print_usage();
                return ExitCode::from(2);
            };
            let Some(bin) = resolve_tool("agy-model-watch", false) else {
                eprintln!("ERROR: agy-model-watch not found");
                return ExitCode::from(1);
            };
            let bs = bin.to_string_lossy().into_owned();
            match action {
                "status" => passthrough(&bs, &["--status".into()]),
                "check" => passthrough(&bs, &["--check".into()]),
                "list" => {
                    let path = pure_cli::home_dir().join(".local/state/pure/known-models.json");
                    let Ok(raw) = std::fs::read_to_string(path) else {
                        eprintln!("ERROR: known-models.json not found");
                        return ExitCode::from(1);
                    };
                    if let Ok(pure_cli::json::JsonValue::Object(root)) = pure_cli::json::parse(&raw)
                        && let Some(pure_cli::json::JsonValue::Object(models)) = root.get("models")
                    {
                        for k in models.keys() {
                            println!("{k}");
                        }
                        return ExitCode::SUCCESS;
                    }
                    ExitCode::from(1)
                }
                other => {
                    eprintln!("ERROR: unknown models action: {other}");
                    ExitCode::from(2)
                }
            }
        }
        "logs" => {
            let (prog, prefix): (String, Vec<String>) = if let Some(rs) = resolve_tool("pure-engine", false) {
                (rs.to_string_lossy().into_owned(), Vec::new())
            } else if let Some(eng) = resolve_tool("tmux-ai-engine.py", true) {
                ("python3".to_string(), vec![eng.to_string_lossy().into_owned()])
            } else {
                eprintln!("ERROR: pure-engine / tmux-ai-engine.py not found");
                return ExitCode::from(1);
            };
            if args[1..].iter().any(|a| a == "--clear-stale") {
                let mut full = prefix.clone();
                full.push("errors-clear".into());
                return passthrough(&prog, &full);
            }
            if args[1..].iter().any(|a| a == "--rotate") {
                let mut full = prefix.clone();
                full.push("errors-rotate".into());
                return passthrough(&prog, &full);
            }
            let mut tail = 40usize;
            for i in 1..args.len() {
                if args[i] == "--tail"
                    && let Some(v) = args.get(i + 1)
                {
                    tail = v.parse().unwrap_or(40).max(1);
                }
            }
            let mut full = prefix;
            full.push("errors".into());
            let arg_refs: Vec<&str> = full.iter().map(String::as_str).collect();
            let (rc, out, err) = pure_cli::run_cmd_timeout(&prog, &arg_refs, 5.0, None);
            let lines: Vec<&str> = out.lines().collect();
            let start = lines.len().saturating_sub(tail);
            for ln in &lines[start..] {
                println!("{ln}");
            }
            if !err.is_empty() {
                eprint!("{err}");
            }
            ExitCode::from(rc as u8)
        }
        "adr" => {
            let Some(bin) = resolve_companion_bin("pure-adr") else {
                eprintln!("ERROR: pure-adr binary not found (build pure-adr or install to ~/.local/bin/pure-adr)");
                return ExitCode::from(1);
            };
            passthrough(&bin.to_string_lossy(), &args[1..])
        }
        "tasks" => {
            let Some(bin) = resolve_companion_bin("pure-tasks") else {
                eprintln!("ERROR: pure-tasks binary not found (build pure-tasks or install to ~/.local/bin/pure-tasks)");
                return ExitCode::from(1);
            };
            passthrough(&bin.to_string_lossy(), &args[1..])
        }
        other => {
            eprintln!("ERROR: unknown command: {other}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
