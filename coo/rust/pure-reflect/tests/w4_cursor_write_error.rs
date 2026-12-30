use std::fs;
use std::path::PathBuf;

#[test]
fn in_flight_guard_handles_save_cursor_errors_instead_of_discarding() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read pure-reflect/src/lib.rs");
    assert!(
        !src.contains("let _ = save_cursor("),
        "InFlightGuard::drop must handle save_cursor errors instead of discarding them"
    );
    assert!(
        src.contains("WARN:") && src.contains("cursor_write_error"),
        "pure-reflect must log a WARN and surface cursor_write_error on save_cursor failure"
    );
}
