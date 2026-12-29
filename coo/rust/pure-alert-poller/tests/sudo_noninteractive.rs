use pure_alert_poller::{build_remote_cmd, build_ssh_args};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-alert-poller-sudo-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn build_remote_cmd_uses_sudo_noninteractive() {
    let direct = build_remote_cmd(None, "/var/lib/netlog/netlog.db", "node-a", "10");
    assert!(
        direct.starts_with("sudo -n "),
        "expected non-interactive sudo -n prefix, got: {direct}"
    );
    assert!(
        !direct.contains("sudo python3"),
        "must not invoke bare interactive sudo python3: {direct}"
    );

    let lima = build_remote_cmd(Some("vm-a"), "/var/lib/netlog/netlog.db", "node-a", "10");
    assert!(
        lima.contains("-- sudo -n python3"),
        "expected lima shell to use sudo -n python3, got: {lima}"
    );
    assert!(
        !lima.contains("sudo python3"),
        "lima shell must not invoke bare interactive sudo python3: {lima}"
    );
}

#[test]
#[cfg(unix)]
fn ssh_poll_uses_null_stdin_and_sudo_noninteractive() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("stdin");
    let fake_ssh = dir.join("ssh");
    let args_log = dir.join("args.log");
    let stdin_log = dir.join("stdin.bin");

    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\ncat > \"{}\"\nprintf '{{\"cursor\":\"5\",\"alerts\":[]}}\\n'\n",
        args_log.display(),
        stdin_log.display()
    );
    fs::write(&fake_ssh, script).unwrap();
    fs::set_permissions(&fake_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", dir.display());

    let bin = env!("CARGO_BIN_EXE_pure-alert-poller");
    let mut child = Command::new(bin)
        .args(["--ssh-target", "dummy@host", "--source", "test", "--timeout", "5"])
        .env("PATH", test_path)
        .env("HOME", &dir)
        .env("PURE_ALERT_WAIVERS_FILE", "")
        .env("WATCHDOG_ALERT_CURSOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"SHOULD_NOT_REACH_CHILD\n");
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "poller failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let captured_stdin = fs::read(&stdin_log).unwrap();
    assert!(
        captured_stdin.is_empty(),
        "ssh child inherited stdin instead of Stdio::null(): {:?}",
        String::from_utf8_lossy(&captured_stdin)
    );

    let captured_args = fs::read_to_string(&args_log).unwrap();
    assert!(
        captured_args.contains("sudo -n python3"),
        "expected ssh remote command to use sudo -n python3: {captured_args}"
    );
    assert!(
        !captured_args.contains("sudo python3"),
        "ssh remote command must not use interactive sudo python3: {captured_args}"
    );

    // Confirm ControlMaster policy stays intact.
    let built_args = build_ssh_args("dummy@host", "echo ok").join(" ");
    let forbidden = ["ControlMaster", "=no"].concat();
    assert!(!built_args.contains(&forbidden));

    let _ = fs::remove_dir_all(&dir);
}
