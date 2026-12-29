use pure_alert_poller::{build_remote_cmd, build_ssh_args, run_ssh_poll};
use std::process::Command;

#[test]
fn build_remote_cmd_passes_db_path_and_source_via_sys_argv() {
    let hostile_db = "/tmp/x\");import os;os.system('echo PWN')#";
    let hostile_src = "src');print('PWN')#";
    let cmd = build_remote_cmd(None, hostile_db, hostile_src, "10");

    // Split out the Python script after `sudo -n python3 -c `
    let after_c = cmd
        .strip_prefix("sudo -n python3 -c '")
        .expect("expected sudo -n python3 -c '<script>' ...");
    let py_end = after_c.find("' '").expect("expected quoted trailing argv");
    let py_script = &after_c[..py_end];
    let argv_tail = &after_c[py_end + 2..];

    assert!(
        !py_script.contains("PWN"),
        "db_path/source must not be interpolated into python script: {py_script}"
    );
    assert!(
        py_script.contains("sys.argv[2]") && py_script.contains("sys.argv[3]"),
        "expected python script to read db_path and source from sys.argv: {py_script}"
    );
    assert!(
        argv_tail.contains("10") && argv_tail.contains("PWN"),
        "expected shell-quoted cursor/db_path/source in argv tail: {argv_tail}"
    );
}

#[test]
fn build_ssh_args_inserts_end_of_options_before_target() {
    let args = build_ssh_args("host-alias", "echo ok");
    let dd_pos = args
        .iter()
        .position(|a| a == "--")
        .expect("expected '--' separator before ssh target");
    assert_eq!(args.get(dd_pos + 1).map(String::as_str), Some("host-alias"));
    assert_eq!(args.get(dd_pos + 2).map(String::as_str), Some("echo ok"));
}

#[test]
fn run_ssh_poll_rejects_leading_dash_target_and_bad_timeouts() {
    let (rc, msg) = run_ssh_poll("-oProxyCommand=id", None, "/tmp/a.db", "src", "1", 5.0)
        .expect_err("target starting with '-' must be rejected");
    assert_eq!(rc, 2, "unexpected rc={rc}: {msg}");

    for bad_t in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -3.5, 1e18, 1e20, f64::MAX] {
        let (rc, msg) = run_ssh_poll("host-alias", None, "/tmp/a.db", "src", "1", bad_t)
            .expect_err("non-finite, non-positive, or oversized timeout must be rejected");
        assert_eq!(rc, 2, "bad timeout {bad_t} returned rc={rc}: {msg}");
    }

    for bad_vm in ["-flag", " -oProxy=id", "--shell=/bin/sh"] {
        let (rc, msg) = run_ssh_poll("host-alias", Some(bad_vm), "/tmp/a.db", "src", "1", 5.0)
            .expect_err("lima_vm starting with '-' must be rejected");
        assert_eq!(rc, 2, "bad lima_vm {bad_vm:?} returned rc={rc}: {msg}");
    }
}

#[test]
fn cli_rejects_non_finite_and_non_positive_timeout() {
    let bin = env!("CARGO_BIN_EXE_pure-alert-poller");
    for bad in ["nan", "inf", "-inf", "0", "-1", "1e18", "1e20", "1e308"] {
        let out = Command::new(bin)
            .args(["--ssh-target", "dummy@host", "--timeout", bad])
            .output()
            .expect("spawn pure-alert-poller");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for --timeout {bad}, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
