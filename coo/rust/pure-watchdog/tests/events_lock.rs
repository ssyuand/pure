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

#[test]
fn emit_chief_alert_returns_bool_and_does_not_count_failed_append() {
    let dir = temp_dir("append-err");
    let events_dir = dir.join("events-is-a-dir");
    fs::create_dir_all(&events_dir).unwrap();

    // Direct negative checks: None path and directory path must return false.
    assert!(!emit_chief_alert(
        None,
        "pure-watchdog",
        "svc:none",
        "bad",
        "none",
        "none",
        1_700_000_000.0,
        None,
    ));
    assert!(!emit_chief_alert(
        Some(&events_dir),
        "pure-watchdog",
        "svc:dir",
        "bad",
        "dir failure",
        "rc=1",
        1_700_000_000.0,
        None,
    ));

    // Positive check: regular file path returns true.
    let good_events = dir.join("good-events.jsonl");
    assert!(emit_chief_alert(
        Some(&good_events),
        "pure-watchdog",
        "svc:ok",
        "warn",
        "ok",
        "detail",
        1_700_000_000.0,
        None,
    ));

    // End-to-end run_check with failing chief_events_path (directory) must NOT increment alerted or bridge_emitted.
    let bridge_script = dir.join("bridge.sh");
    fs::write(
        &bridge_script,
        "#!/bin/sh\nprintf '{\"cursor\":\"1\",\"alerts\":[{\"id\":\"1\",\"key\":\"sys:b1\",\"level\":\"warn\",\"title\":\"init\"}]}'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bridge_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cfg_p = dir.join("wd.json");
    let st_p = dir.join("st.json");
    fs::write(
        &cfg_p,
        format!(
            r#"{{
                "defaults": {{
                    "debounce": 1,
                    "alert_cmd": "",
                    "chief_events_path": "{}"
                }},
                "targets": [
                    {{
                        "name": "fail-target",
                        "enabled": true,
                        "checks": [{{"type": "probe", "cmd": "exit 1"}}]
                    }}
                ],
                "alert_bridges": [
                    {{
                        "name": "fail-bridge",
                        "enabled": true,
                        "cmd": "{}",
                        "allowed_levels": ["warn"]
                    }}
                ]
            }}"#,
            events_dir.display(),
            bridge_script.display(),
        ),
    )
    .unwrap();

    // Run #1: target fails alerting write -> alerted must stay 0; bridge bootstraps cursor=1.
    let sum1 = pure_watchdog::run_check(&cfg_p, &st_p, false).unwrap();
    assert_eq!(sum1.unhealthy, 1);
    assert_eq!(sum1.alerted, 0);
    assert_eq!(sum1.bridge_emitted, 0);

    // Run #2: bridge emits id=2 against directory events path -> bridge_emitted must stay 0.
    fs::write(
        &bridge_script,
        "#!/bin/sh\nprintf '{\"cursor\":\"2\",\"alerts\":[{\"id\":\"2\",\"key\":\"sys:b2\",\"level\":\"warn\",\"title\":\"boom\"}]}'\n",
    )
    .unwrap();
    let sum2 = pure_watchdog::run_check(&cfg_p, &st_p, false).unwrap();
    assert_eq!(sum2.bridge_emitted, 0);

    let _ = fs::remove_dir_all(&dir);
}
