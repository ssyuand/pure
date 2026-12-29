use pure_common::time::{parse_iso_date_days, parse_iso_epoch};

#[test]
fn rejects_signed_and_non_digit_fields() {
    assert_eq!(parse_iso_date_days("+026-+1-+1"), None);
    assert_eq!(parse_iso_date_days("2026-+1-+1"), None);
    assert_eq!(parse_iso_epoch("2026-+1-+1T-0:+5:-0++1:+0"), None);
    assert_eq!(parse_iso_epoch("+026-01-01T00:00:00Z"), None);
    assert_eq!(parse_iso_epoch("2026-12-28T11:00:00++8:00"), None);
}

#[test]
fn rejects_bare_trailing_dot_without_fractional_digits() {
    assert_eq!(parse_iso_epoch("2026-12-28T11:00:00."), None);
    assert_eq!(parse_iso_epoch("2026-12-28T11:00:00.Z"), None);
    assert_eq!(parse_iso_epoch("2026-12-28T11:00:00.+08:00"), None);
    assert!(parse_iso_epoch("2026-12-28T11:00:00.1Z").is_some());
}

#[test]
fn enforces_century_leap_years() {
    assert_eq!(parse_iso_date_days("1900-02-29"), None);
    assert_eq!(parse_iso_epoch("1900-02-29T00:00:00Z"), None);
    assert!(parse_iso_date_days("2000-02-29").is_some());
    assert!(parse_iso_epoch("2000-02-29T00:00:00Z").is_some());
}
