use pure_watch::{WatchConfig, compute_patrol_fingerprint, wait_for_event};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-watch-patrol-dedup-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn append_line(path: &Path, line: &str) {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{line}").unwrap();
    f.flush().unwrap();
}

fn base_cfg(dir: &Path) -> WatchConfig {
    WatchConfig {
        timeout_s: 0.15,
        interval_s: 0.05,
        coalesce_s: 0.0,
        coalesce_max_s: 0.0,
        discord_inbox: dir.join("d.jsonl"),
        discord_cursor: dir.join("d.cursor"),
        report_inbox: dir.join("r.jsonl"),
        report_cursor: dir.join("r.cursor"),
        events_file: dir.join("chief-events.jsonl"),
        events_cursor: dir.join("chief-events.cursor"),
        mail_dir: dir.join("mail"),
        mail_cursor: dir.join("mail.cursor"),
        waivers_file: None,
        no_filter: false,
        no_mail: true,
        compact: false,
    }
}

#[test]
fn patrol_alert_dedups_by_producer_fingerprint_even_when_age_min_changes() {
    let dir = temp_dir("producer-fp");
    let cfg = base_cfg(&dir);
    let fp_a = "deadbeef0123456789abcdef0123456789abcdef";
    let fp_b = "1111111122222222333333334444444455555555";

    // Alert #1 with age_min=15.0m -> fires.
    append_line(
        &cfg.events_file,
        &format!(
            r#"{{"event":"PATROL_ALERT","event_id":"patrol:a:100","fingerprint":"{fp_a}","issues":[{{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (15.0m): check timer"]}}]}}"#
        ),
    );
    let ev1 = wait_for_event(&cfg).expect("first PATROL_ALERT must fire");
    assert!(ev1.contains("patrol:a:100"));

    // Alert #2 has SAME producer fingerprint, different event_id, and drifted age_min=25.0m in samples -> MUST dedup!
    append_line(
        &cfg.events_file,
        &format!(
            r#"{{"event":"PATROL_ALERT","event_id":"patrol:a:700","fingerprint":"{fp_a}","issues":[{{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (25.0m): check timer"]}}]}}"#
        ),
    );
    assert!(
        wait_for_event(&cfg).is_none(),
        "PATROL_ALERT with identical producer fingerprint must be suppressed even when samples age_min changes"
    );

    // Alert #3 has NEW producer fingerprint -> MUST fire!
    append_line(
        &cfg.events_file,
        &format!(
            r#"{{"event":"PATROL_ALERT","event_id":"patrol:b:1300","fingerprint":"{fp_b}","issues":[{{"kind":"unlogged_owner_task","msg_ids":["m1","m2"],"samples":["m2 (15.0m): new task"]}}]}}"#
        ),
    );
    let ev3 = wait_for_event(&cfg).expect("new producer fingerprint must fire");
    assert!(ev3.contains("patrol:b:1300"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patrol_alert_falls_back_to_fnv1a_when_producer_fingerprint_is_missing() {
    let dir = temp_dir("legacy-fnv1a");
    let cfg = base_cfg(&dir);

    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"legacy:1","issues":[{"kind":"lag","n":1}]}"#,
    );
    let ev1 = wait_for_event(&cfg).expect("first legacy PATROL_ALERT must fire");
    assert!(ev1.contains("legacy:1"));

    // Duplicate legacy row without fingerprint must still be deduped via FNV-1a fallback.
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"legacy:2","issues":[{"n":1,"kind":"lag"}]}"#,
    );
    assert!(
        wait_for_event(&cfg).is_none(),
        "duplicate legacy PATROL_ALERT without fingerprint must be suppressed"
    );

    // Empty fingerprint string also falls back cleanly and fires on changed issues.
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"legacy:3","fingerprint":"","issues":[{"kind":"lag","n":2}]}"#,
    );
    let ev3 = wait_for_event(&cfg).expect("changed legacy PATROL_ALERT must fire");
    assert!(ev3.contains("legacy:3"));

    // Verify public compute_patrol_fingerprint remains deterministic 16-char hex.
    let parsed = pure_watch::json::parse(r#"[{"kind":"lag","n":2}]"#).unwrap();
    let fp = compute_patrol_fingerprint(Some(&parsed));
    assert_eq!(fp.len(), 16);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patrol_alert_cursor_transitions_cleanly_from_legacy_fnv1a_to_sha1_fingerprint() {
    let dir = temp_dir("legacy-to-sha1");
    let cfg = base_cfg(&dir);
    let sha1_fp = "abcdef0123456789abcdef0123456789abcdef01";

    // 1. Legacy row without fingerprint populates cursor.last_patrol_fp with 16-char FNV-1a.
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"leg:1","issues":[{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (15.0m): task"]}]}"#,
    );
    let ev1 = wait_for_event(&cfg).expect("legacy alert must fire");
    assert!(ev1.contains("leg:1"));
    let cur1 = pure_watch::JsonlCursor::load(&cfg.events_cursor);
    assert_eq!(cur1.last_patrol_fp.len(), 16);

    // 2. Next row upgrades to 40-char SHA-1 producer fingerprint -> passes once and updates cursor.
    append_line(
        &cfg.events_file,
        &format!(
            r#"{{"event":"PATROL_ALERT","event_id":"sha1:1","fingerprint":"{sha1_fp}","issues":[{{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (25.0m): task"]}}]}}"#
        ),
    );
    let ev2 = wait_for_event(&cfg).expect("transition from 16-char FNV-1a to 40-char SHA-1 must pass once");
    assert!(ev2.contains("sha1:1"));
    let cur2 = pure_watch::JsonlCursor::load(&cfg.events_cursor);
    assert_eq!(cur2.last_patrol_fp, sha1_fp);

    // 3. Subsequent repeat with the same 40-char SHA-1 fingerprint (even with drifted age_min) dedups cleanly.
    append_line(
        &cfg.events_file,
        &format!(
            r#"{{"event":"PATROL_ALERT","event_id":"sha1:2","fingerprint":"{sha1_fp}","issues":[{{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (35.0m): task"]}}]}}"#
        ),
    );
    assert!(
        wait_for_event(&cfg).is_none(),
        "subsequent alert with matching 40-char SHA-1 fingerprint must be deduped"
    );

    let _ = fs::remove_dir_all(&dir);
}
