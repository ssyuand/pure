use pure_agy_safe::parse_iso_timestamp;

#[test]
fn parse_iso_timestamp_rejects_utf8_signed_trailing_dot_and_bad_leap() {
    assert_eq!(parse_iso_timestamp("2026-12-28T11:00:中Z"), None);
    assert_eq!(parse_iso_timestamp("2026-+1-+1T-0:+5:-0"), None);
    assert_eq!(parse_iso_timestamp("2026-12-28T11:00:00."), None);
    assert_eq!(parse_iso_timestamp("1900-02-29T00:00:00Z"), None);
    assert!(parse_iso_timestamp("2000-02-29T00:00:00Z").is_some());
}
