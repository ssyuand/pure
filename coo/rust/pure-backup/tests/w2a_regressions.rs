use pure_backup::parse_snapshot_days_secs;

#[test]
fn parse_snapshot_days_secs_rejects_utf8_and_signed_fields() {
    assert_eq!(parse_snapshot_days_secs("20261227-10000中"), None);
    assert_eq!(parse_snapshot_days_secs("202中1227-100000"), None);
    assert_eq!(parse_snapshot_days_secs("+0261227-100000"), None);
    assert_eq!(parse_snapshot_days_secs("20261227-+00000"), None);
    assert_eq!(parse_snapshot_days_secs("20261227-100000-中"), None);
    assert!(parse_snapshot_days_secs("20261227-100000").is_some());
    assert!(parse_snapshot_days_secs("20261227-100000-1").is_some());
}

#[test]
fn parse_snapshot_days_secs_enforces_calendar_and_time_bounds() {
    assert_eq!(parse_snapshot_days_secs("20260300-000000"), None);
    assert_eq!(parse_snapshot_days_secs("20260001-000000"), None);
    assert_eq!(parse_snapshot_days_secs("20269999-999999"), None);
    assert_eq!(parse_snapshot_days_secs("20261227-240000"), None);
    assert_eq!(parse_snapshot_days_secs("20261227-106000"), None);
    assert_eq!(parse_snapshot_days_secs("20261227-100060"), None);
    assert_eq!(parse_snapshot_days_secs("19000229-000000"), None);
    assert_eq!(parse_snapshot_days_secs("20260229-000000"), None);
    assert!(parse_snapshot_days_secs("20000229-235959").is_some());
    assert!(parse_snapshot_days_secs("20240229-120000").is_some());
}
