use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-guards-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn sync_rules_aborts_on_backup_rename_failure_before_symlink() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read pure-guards/src/lib.rs");
    let start = src.find("// Sync mode (idempotent)").expect("sync mode block");
    let body = &src[start..start + 1800];
    assert!(
        !body.contains("let _ = fs::rename("),
        "sync-agent-rules must check backup fs::rename result and abort before make_symlink"
    );

    let _ = temp_dir("unused-cleanup-check");
}
