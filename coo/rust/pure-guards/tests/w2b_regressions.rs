use std::fs;
use std::path::PathBuf;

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
}
