use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
#[test]
fn verify_rejects_malformed_tmux_pane_info_without_panicking() {
    use std::os::unix::fs::PermissionsExt;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "pure-engine-w2a-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let fake_tmux = dir.join("tmux");
    fs::write(&fake_tmux, "#!/bin/sh\nprintf '%%1\\tonly-two\\n'\n").unwrap();
    fs::set_permissions(&fake_tmux, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let bin = env!("CARGO_BIN_EXE_pure-engine");
    let out = Command::new(bin)
        .args(["verify", "%1"])
        .env("PATH", format!("{}:{orig_path}", dir.display()))
        .output()
        .expect("spawn pure-engine");
    let _ = fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "pure-engine verify panicked on malformed pane info: {stderr}"
    );
    assert_eq!(out.status.code(), Some(1), "expected rc=1, stderr={stderr}");
}
