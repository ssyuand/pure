use pure_watchdog::emit_chief_alert;
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-watchdog-events-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
#[cfg(unix)]
fn emit_chief_alert_uses_symlink_resolved_flock_and_0600() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("lock");
    let real_dir = dir.join("real");
    let link_dir = dir.join("link");
    fs::create_dir_all(&real_dir).unwrap();
    fs::create_dir_all(&link_dir).unwrap();

    let real_events = real_dir.join("chief-events.jsonl");
    let link_events = link_dir.join("alias-events.jsonl");
    symlink(&real_events, &link_events).unwrap();

    emit_chief_alert(
        Some(&link_events),
        "pure-watchdog",
        "svc:demo",
        "bad",
        "demo down",
        "rc=1",
        1_700_000_000.25,
        None,
    );

    assert!(real_events.exists());
    assert!(real_dir.join("chief-events.jsonl.lock").exists());
    assert!(!link_dir.join("alias-events.jsonl.lock").exists());
    let mode = fs::metadata(&real_events).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let line = fs::read_to_string(&real_events).unwrap();
    let parsed = pure_watchdog::json::parse(line.trim()).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(
        obj.get("event").and_then(|v| v.as_str()),
        Some("SYSTEM_ALERT")
    );
    assert_eq!(
        obj.get("event_id").and_then(|v| v.as_str()).map(str::len),
        Some(16)
    );
    assert_eq!(
        obj.get("ts").and_then(|v| v.as_f64()),
        Some(1_700_000_000.25)
    );

    let _ = fs::remove_dir_all(&dir);
}
