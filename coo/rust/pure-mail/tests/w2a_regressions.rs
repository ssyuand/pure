use pure_mail::parse_iso_epoch;

#[test]
fn parse_iso_epoch_rejects_utf8_signed_and_invalid_dates() {
    assert_eq!(parse_iso_epoch("2026-12-28T11:00:中Z"), None);
    assert_eq!(parse_iso_epoch("2026-+1-+1T-0:+5:-0"), None);
    assert_eq!(parse_iso_epoch("2026-12-28T11:00:00."), None);
    assert_eq!(parse_iso_epoch("1900-02-29T00:00:00Z"), None);
    assert_eq!(parse_iso_epoch("2026-02-29T00:00:00Z"), None);
    assert!(parse_iso_epoch("2000-02-29T00:00:00Z").is_some());
}
