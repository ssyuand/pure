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
