//! Integration tests for `pure tasks` passthrough and retired legacy-script list.

use pure_cli::RETIRED_LEGACY_SCRIPTS;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn unique_tmp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn help_lists_tasks_subcommand_and_retired_list_covers_wave3b() {
    let exe = env!("CARGO_BIN_EXE_pure");
    let out = Command::new(exe).arg("--help").output().unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("pure tasks "), "usage missing 'pure tasks': {stderr}");

    for retired in [
        "coo/scripts/pure-tasks.py",
        "coo/scripts/pure-task-dispatcher.py",
        "coo/scripts/gen-task-fsm.py",
        "coo/scripts/task_fsm_spec_gen.py",
        "coo/scripts/gen-fsm.py",
        "coo/debian/chat_fsm_spec_gen.py",
        "coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py",
        "coo/scripts/check-ci-pins.py",
        "coo/scripts/check-worktree-isolation.py",
    ] {
        assert!(
            RETIRED_LEGACY_SCRIPTS.contains(&retired),
            "RETIRED_LEGACY_SCRIPTS missing {retired}"
        );
    }
}

#[cfg(unix)]
#[test]
fn tasks_passthrough_forwards_args_and_propagates_exit_codes() {
    let exe = env!("CARGO_BIN_EXE_pure");
    let dir = unique_tmp_dir("pure-cli-tasks-pass");
    let stub = dir.join("pure-tasks");
    fs::write(
        &stub,
        "#!/usr/bin/env bash\n\
         if [[ \"$1\" == \"fail-code\" ]]; then\n\
           echo \"ERR_BAD_ARG\" >&2\n\
           exit 2\n\
         fi\n\
         printf 'ARGS:%s\\n' \"$*\"\n\
         exit 0\n",
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    // Positive: forwards all arguments cleanly and returns exit 0
    let ok = Command::new(exe)
        .args(["tasks", "list", "--open", "--json"])
        .env("PURE_BIN_DIR", &dir)
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(
        String::from_utf8_lossy(&ok.stdout).trim(),
        "ARGS:list --open --json"
    );

    // Negative: preserves exact non-zero exit code (rc=2) and stderr
    let bad = Command::new(exe)
        .args(["tasks", "fail-code"])
        .env("PURE_BIN_DIR", &dir)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("ERR_BAD_ARG"));

    let _ = fs::remove_dir_all(&dir);
}
