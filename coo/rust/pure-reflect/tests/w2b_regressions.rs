use std::fs;
use std::path::PathBuf;

#[test]
fn rollback_paths_surface_append_jsonl_errors() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read pure-reflect/src/lib.rs");
    assert!(
        !src.contains("let _ = append_jsonl_0600(archive_path,"),
        "rollback_prune must surface archive append_jsonl_0600 error"
    );
    assert!(
        !src.contains("let _ = append_jsonl_0600(proposals_path,"),
        "rollback_proposal must surface proposals append_jsonl_0600 error"
    );
}
