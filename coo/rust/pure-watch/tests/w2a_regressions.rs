use pure_watch::format_discord_batch_compact;

#[test]
fn compact_batch_extract_hhmmss_handles_multibyte_utf8_without_panicking() {
    let lines = vec![
        r#"{"id":"1","ts":"1234567中x","author":"a","content":"hi"}"#.to_string(),
        r#"{"id":"2","ts":"2026-12-29T12:34:5中","author":"a","content":"hi"}"#.to_string(),
        r#"{"id":"3","ts":"2026-12-29T12:34:56+08:00","author":"a","content":"ok"}"#.to_string(),
    ];
    let out = format_discord_batch_compact(&lines);
    assert!(out.contains(r#""at":"12:34:56""#), "unexpected output: {out}");
    assert!(out.contains(r#""at":"1234567中x""#), "unexpected output: {out}");
}
