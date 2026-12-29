use pure_upstream_watch::make_event_id;

#[test]
fn make_event_id_handles_multibyte_sha_without_panicking() {
    let id = make_event_id("owner/repo", "a中中中中中");
    assert!(id.starts_with("upstream-watch:"));
}
