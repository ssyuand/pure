use pure_learn::{
    cmd_check, cmd_init, cmd_sync, default_config_path, default_out_path, default_state_path,
    expand_tilde, load_config, run_selftest,
};
use std::env;
use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Check,
    Sync,
    Init,
    Selftest,
}

fn print_usage() {
    eprintln!(
        "usage: pure-learn (--check | --sync | --init | --selftest) \
         [--config PATH] [--state PATH] [--out PATH] [--source PATH ...] [--force] [--allow-empty]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut mode: Option<Mode> = None;
    let mut config_path = default_config_path();
    let mut state_path = default_state_path();
    let mut out_override: Option<String> = None;
    let mut cli_sources: Vec<String> = Vec::new();
    let mut force = false;
    let mut allow_empty = false;

    let mut set_mode = |m: Mode| -> Result<(), String> {
        if mode.is_some() {
            return Err("only one of --check/--sync/--init/--selftest is allowed".to_string());
        }
        mode = Some(m);
        Ok(())
    };

    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--check" => set_mode(Mode::Check),
            "--sync" => set_mode(Mode::Sync),
            "--init" => set_mode(Mode::Init),
            "--selftest" => set_mode(Mode::Selftest),
            "--force" => {
                force = true;
                Ok(())
            }
            "--allow-empty" => {
                allow_empty = true;
                Ok(())
            }
            "--config" => match args.get(i + 1) {
                Some(v) => {
                    config_path = expand_tilde(v);
                    i += 1;
                    Ok(())
                }
                None => Err("--config requires a path".to_string()),
            },
            "--state" => match args.get(i + 1) {
                Some(v) => {
                    state_path = expand_tilde(v);
                    i += 1;
                    Ok(())
                }
                None => Err("--state requires a path".to_string()),
            },
            "--out" => match args.get(i + 1) {
                Some(v) => {
                    out_override = Some(v.clone());
                    i += 1;
                    Ok(())
                }
                None => Err("--out requires a path".to_string()),
            },
            "--source" => match args.get(i + 1) {
                Some(v) => {
                    cli_sources.push(v.clone());
                    i += 1;
                    Ok(())
                }
                None => Err("--source requires a path".to_string()),
            },
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(err) = res {
            eprintln!("error: {err}");
            print_usage();
            return ExitCode::from(2);
        }
        i += 1;
    }

    let Some(mode) = mode else {
        print_usage();
        return ExitCode::from(2);
    };
    if mode == Mode::Selftest {
        return ExitCode::from(run_selftest() as u8);
    }
    if mode == Mode::Init {
        return ExitCode::from(cmd_init(&config_path, force) as u8);
    }

    let config_missing = cli_sources.is_empty() && !config_path.exists();
    let (cfg_sources, cfg_out) = match load_config(&config_path) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };
    let sources = if !cli_sources.is_empty() {
        cli_sources
    } else {
        cfg_sources
    };
    let out_path = out_override
        .or(cfg_out)
        .map(|s| expand_tilde(&s))
        .unwrap_or_else(default_out_path);

    let rc = match mode {
        Mode::Check => cmd_check(&sources, &state_path, &out_path),
        Mode::Sync => cmd_sync(&sources, &state_path, &out_path, allow_empty, config_missing),
        Mode::Init | Mode::Selftest => 0,
    };
    ExitCode::from(rc as u8)
}
