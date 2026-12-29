use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-engine-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn errors_clear_writes_patrol_state_atomically_0600_preserving_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = temp_dir("errors-clear-sym");
    let state_dir = home.join(".local/state/tmux-ai");
    fs::create_dir_all(&state_dir).unwrap();
    let real_patrol = state_dir.join("real-patrol.json");
    fs::write(&real_patrol, br#"{"sig":"old","ts":99}"#).unwrap();
    fs::set_permissions(&real_patrol, fs::Permissions::from_mode(0o644)).unwrap();
    let link = state_dir.join("patrol-state.json");
    symlink(&real_patrol, &link).unwrap();

    let bin = env!("CARGO_BIN_EXE_pure-engine");
    let out = Command::new(bin)
        .args(["errors-clear"])
        .env("HOME", &home)
        .output()
        .expect("spawn pure-engine");

    let is_sym = fs::symlink_metadata(&link).unwrap().file_type().is_symlink();
    let body = fs::read_to_string(&real_patrol).unwrap();
    let mode = fs::metadata(&real_patrol).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&home);

    assert_eq!(out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(is_sym, "patrol-state.json symlink must be preserved");
    assert_eq!(body, r#"{"sig":"","ts":0}"#);
    assert_eq!(mode, 0o600, "patrol-state.json must be written 0600");
}

#[test]
fn errors_clear_fails_when_patrol_state_unwritable() {
    let home = temp_dir("errors-clear-err");
    let state_dir = home.join(".local/state/tmux-ai");
    fs::create_dir_all(state_dir.join("patrol-state.json")).unwrap();

    let bin = env!("CARGO_BIN_EXE_pure-engine");
    let out = Command::new(bin)
        .args(["errors-clear"])
        .env("HOME", &home)
        .output()
        .expect("spawn pure-engine");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let _ = fs::remove_dir_all(&home);

    assert_ne!(out.status.code(), Some(0), "errors-clear must surface patrol-state write failure");
    assert!(!stderr.trim().is_empty(), "expected error diagnostic on stderr");
}

#[cfg(unix)]
#[test]
fn chief_notify_fails_when_unread_file_unwritable() {
    use std::os::unix::fs::PermissionsExt;

    let home = temp_dir("chief-notify-err");
    let state_dir = home.join(".local/state/tmux-ai");
    fs::create_dir_all(state_dir.join("chief-unread.json")).unwrap();
    let fake_bin = home.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_tmux = fake_bin.join("tmux");
    fs::write(&fake_tmux, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_tmux, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let bin = env!("CARGO_BIN_EXE_pure-engine");
    let out = Command::new(bin)
        .args(["chief-notify", "hello"])
        .env("HOME", &home)
        .env("PATH", format!("{}:{orig_path}", fake_bin.display()))
        .output()
        .expect("spawn pure-engine");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let _ = fs::remove_dir_all(&home);

    assert_ne!(out.status.code(), Some(0), "chief-notify must fail when chief-unread.json write fails");
    assert!(!stderr.trim().is_empty(), "expected error diagnostic on stderr");
}

#[test]
fn log_surfaces_error_when_errors_log_is_unwritable() {
    let home = temp_dir("log-err");
    let state_dir = home.join(".local/state/tmux-ai");
    fs::create_dir_all(state_dir.join("errors.log")).unwrap();

    let bin = env!("CARGO_BIN_EXE_pure-engine");
    let out = Command::new(bin)
        .args(["log", "test-src", "boom"])
        .env("HOME", &home)
        .output()
        .expect("spawn pure-engine");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let _ = fs::remove_dir_all(&home);

    assert!(!stderr.trim().is_empty(), "pure-engine log must report append failure to stderr");
}
