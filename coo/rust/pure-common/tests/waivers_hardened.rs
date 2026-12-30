use pure_common::time::parse_iso_date_days;
use pure_common::waivers::{
    MAX_WAIVER_FILE_BYTES, MAX_WAIVER_HORIZON_DAYS, load_alert_waivers_from,
    parse_alert_waivers_json_with_today, today_utc_days,
};
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-common-waivers-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn matches_alert_checks_key_source_level_and_expiry() {
    let today = parse_iso_date_days("2026-12-30").unwrap();
    let mut warns = Vec::new();
    let waivers = parse_alert_waivers_json_with_today(
        r#"[
  {"key":"temp:cpu","source":"node-a","reason":"Known cooling limit","expires_at":"2026-12-30"},
  {"key":"disk:warn","levels":["WARN","bad"],"reason":"Scoped multi-level","expires_at":"2027-01-15"},
  {"key":"old:key","source":"node-a","reason":"Expired yesterday","expires_at":"2026-12-29"},
  {"key":"too:far","reason":"Exceeds horizon","expires_at":"2027-12-31"},
  {"key":"no:reason","expires_at":"2027-01-15"}
]"#,
        &mut warns,
        today,
    )
    .unwrap();

    assert_eq!(MAX_WAIVER_HORIZON_DAYS, 365);
    assert_eq!(waivers.len(), 3);
    assert_eq!(warns.len(), 2);

    // Active waiver with omitted levels matches only "warn" (case-insensitive) and exact source.
    assert!(waivers[0].matches_alert_with_today("temp:cpu", "node-a", "warn", today));
    assert!(waivers[0].matches_alert_with_today("temp:cpu", "node-a", "WARN", today));
    assert!(!waivers[0].matches_alert_with_today("temp:cpu", "node-a", "bad", today));
    assert!(!waivers[0].matches_alert_with_today("temp:cpu", "node-a", "error", today));
    assert!(!waivers[0].matches_alert_with_today("temp:cpu", "node-a", "critical", today));
    assert!(!waivers[0].matches_alert_with_today("temp:cpu", "node-b", "warn", today));
    assert!(!waivers[0].matches_alert_with_today("temp:gpu", "node-a", "warn", today));
    // Boundary: expires_at < today -> no longer matches.
    assert!(!waivers[0].matches_alert_with_today("temp:cpu", "node-a", "warn", today + 1));

    // Explicit multi-level waiver without source matches any source.
    assert!(waivers[1].matches_alert_with_today("disk:warn", "any-host", "warn", today));
    assert!(waivers[1].matches_alert_with_today("disk:warn", "any-host", "BaD", today));
    assert!(!waivers[1].matches_alert_with_today("disk:warn", "any-host", "critical", today));

    // Expired waiver must not match.
    assert!(waivers[2].is_expired(today));
    assert!(!waivers[2].matches_alert_with_today("old:key", "node-a", "warn", today));

    // Live clock helper sanity: matches_alert uses today_utc_days().
    let live_today = today_utc_days();
    let live_waivers = parse_alert_waivers_json_with_today(
        &format!(
            r#"[{{"key":"live:k","reason":"live test","expires_at":"{}"}}]"#,
            {
                let (y, m, d) = pure_common::time::civil_from_days(live_today);
                format!("{y:04}-{m:02}-{d:02}")
            }
        ),
        &mut Vec::new(),
        live_today,
    )
    .unwrap();
    assert!(live_waivers[0].matches_alert("live:k", "src", "warn"));
    assert!(!live_waivers[0].matches_alert("live:k", "src", "critical"));
}

#[test]
fn load_alert_waivers_from_handles_valid_absent_malformed_and_oversized() {
    let dir = temp_dir("io");

    let (abs_w, abs_warn) = load_alert_waivers_from(&dir.join("missing.json"));
    assert!(abs_w.is_empty());
    assert!(abs_warn.is_empty());

    let bad = dir.join("bad.json");
    fs::write(&bad, "{invalid").unwrap();
    let (bad_w, bad_warn) = load_alert_waivers_from(&bad);
    assert!(bad_w.is_empty());
    assert!(bad_warn.iter().any(|w| w.contains("fail-open")));

    let dir_path = dir.join("subdir");
    fs::create_dir_all(&dir_path).unwrap();
    let (dir_w, dir_warn) = load_alert_waivers_from(&dir_path);
    assert!(dir_w.is_empty());
    assert!(dir_warn.iter().any(|w| w.contains("fail-open")));

    let huge = dir.join("huge.json");
    let content = format!("[{}]", " ".repeat(MAX_WAIVER_FILE_BYTES + 16));
    fs::write(&huge, content).unwrap();
    let (huge_w, huge_warn) = load_alert_waivers_from(&huge);
    assert!(huge_w.is_empty());
    assert!(huge_warn.iter().any(|w| w.contains("fail-open")));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn load_alert_waivers_from_refuses_symlink_and_fifo_without_blocking() {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = temp_dir("hardened");
    let real = dir.join("real.json");
    let today = today_utc_days();
    let (y, m, d) = pure_common::time::civil_from_days(today);
    fs::write(
        &real,
        format!(
            r#"[{{"key":"k","reason":"valid","expires_at":"{y:04}-{m:02}-{d:02}"}}]"#
        ),
    )
    .unwrap();

    // Positive: regular file loads cleanly.
    let (ok_w, ok_warn) = load_alert_waivers_from(&real);
    assert_eq!(ok_w.len(), 1);
    assert!(ok_warn.is_empty());

    // Negative: symlink is refused (O_NOFOLLOW) and fails open with warning.
    let link = dir.join("link.json");
    symlink(&real, &link).unwrap();
    let (sym_w, sym_warn) = load_alert_waivers_from(&link);
    assert!(sym_w.is_empty());
    assert!(
        sym_warn.iter().any(|w| w.contains("fail-open")),
        "expected fail-open warning for symlink, got {sym_warn:?}"
    );

    // Negative: FIFO does not block (O_NONBLOCK) and is refused with fail-open warning.
    let fifo = dir.join("fifo.json");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("spawn mkfifo");
    assert!(status.success(), "mkfifo failed for {}", fifo.display());
    let (tx, rx) = mpsc::channel();
    let fifo_c = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(load_alert_waivers_from(&fifo_c));
    });
    let (fifo_w, fifo_warn) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("load_alert_waivers_from blocked on FIFO without reader");
    assert!(fifo_w.is_empty());
    assert!(
        fifo_warn.iter().any(|w| w.contains("fail-open")),
        "expected fail-open warning for FIFO, got {fifo_warn:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
