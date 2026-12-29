use pure_patrol::json::{self, JsonValue};
use pure_patrol::{PulseOptions, evaluate_proactive_pulse, parse_iso_epoch, run_proactive_pulse};
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-patrol-events-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn proactive_pulse_emits_event_id_and_epoch_via_symlink_locked_append() {
    let now = parse_iso_epoch("2026-12-28T15:00:00+08:00").unwrap();
    let expected_epoch = now as i64;

    let (emitted, reason, ev) =
        evaluate_proactive_pulse(now, Some(now - 3600.0), Some(now - 3600.0), None, 30.0, 45.0, false);
    assert!(emitted);
    assert_eq!(reason, "eligible");
    let obj = ev.as_object().unwrap();
    assert_eq!(
        obj.get("event").and_then(JsonValue::as_str),
        Some("PROACTIVE_PULSE")
    );
    assert_eq!(
        obj.get("event_id").and_then(JsonValue::as_str),
        Some(format!("pulse:{expected_epoch}").as_str())
    );
    assert_eq!(
        obj.get("epoch").and_then(JsonValue::as_i64_exact),
        Some(expected_epoch)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = temp_dir("pulse-symlink");
        let real_dir = dir.join("real");
        let link_dir = dir.join("link");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&link_dir).unwrap();

        let real_events = real_dir.join("chief-events.jsonl");
        let link_events = link_dir.join("events-link.jsonl");
        symlink(&real_events, &link_events).unwrap();

        let hist = dir.join("history.jsonl");
        let inbox = dir.join("inbox.jsonl");
        let typing = dir.join("typing-stop.ts");
        let state = dir.join("proactive-state.json");
        fs::write(&hist, "{\"ts\":\"2026-12-28T13:00:00+08:00\",\"is_bot\":false}\n").unwrap();
        fs::write(&inbox, "{\"ts\":\"2026-12-28T14:00:00+08:00\",\"author\":\"owner\"}\n").unwrap();
        fs::write(&typing, format!("{}\n", now - 3600.0)).unwrap();

        let res = run_proactive_pulse(&PulseOptions {
            events_file: link_events,
            history_file: hist,
            inbox_file: Some(inbox),
            typing_stop_file: Some(typing),
            state_file: state,
            min_idle_min: 30.0,
            min_gap_min: 45.0,
            force: false,
            no_write: false,
            now_epoch: Some(now),
        });
        assert_eq!(
            res.as_object().unwrap().get("emitted").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(real_dir.join("chief-events.jsonl.lock").exists());
        assert!(!link_dir.join("events-link.jsonl.lock").exists());
        let mode = fs::metadata(&real_events).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let line = fs::read_to_string(&real_events).unwrap();
        let parsed = json::parse(line.trim()).unwrap();
        let pobj = parsed.as_object().unwrap();
        assert_eq!(
            pobj.get("event_id").and_then(JsonValue::as_str),
            Some(format!("pulse:{expected_epoch}").as_str())
        );
        assert_eq!(
            pobj.get("epoch").and_then(JsonValue::as_i64_exact),
            Some(expected_epoch)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn proactive_pulse_append_error_does_not_write_state_and_returns_error() {
    let now = parse_iso_epoch("2026-12-28T15:00:00+08:00").unwrap();
    let dir = temp_dir("pulse-append-err");
    let events_dir = dir.join("events-is-a-dir");
    fs::create_dir_all(&events_dir).unwrap();

    let hist = dir.join("history.jsonl");
    let inbox = dir.join("inbox.jsonl");
    let typing = dir.join("typing-stop.ts");
    let state = dir.join("proactive-state.json");
    fs::write(&hist, "{\"ts\":\"2026-12-28T13:00:00+08:00\",\"is_bot\":false}\n").unwrap();
    fs::write(&inbox, "{\"ts\":\"2026-12-28T14:00:00+08:00\",\"author\":\"owner\"}\n").unwrap();
    fs::write(&typing, format!("{}\n", now - 3600.0)).unwrap();

    let res = run_proactive_pulse(&PulseOptions {
        events_file: events_dir,
        history_file: hist,
        inbox_file: Some(inbox),
        typing_stop_file: Some(typing),
        state_file: state.clone(),
        min_idle_min: 30.0,
        min_gap_min: 45.0,
        force: false,
        no_write: false,
        now_epoch: Some(now),
    });
    let obj = res.as_object().unwrap();
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("emitted").and_then(JsonValue::as_bool), Some(false));
    assert!(
        obj.get("error")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty()),
        "expected non-empty error field on append failure, got {res:?}"
    );
    assert!(
        !state.exists(),
        "state_file must not be written when PROACTIVE_PULSE append fails"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patrol_check_append_error_does_not_write_state_and_returns_error() {
    let dir = temp_dir("patrol-append-err");
    let events_dir = dir.join("events-is-a-dir");
    fs::create_dir_all(&events_dir).unwrap();

    let state = dir.join("patrol-state.json");
    let error_log = dir.join("errors.log");
    let (now_iso, _) = pure_patrol::format_taipei_iso(pure_patrol::now_ts());
    // Strip timezone and replace 'T' with space to match `[YYYY-MM-DD HH:MM:SS]` format.
    let ts_bracket = now_iso[..19].replace('T', " ");
    fs::write(&error_log, format!("[{ts_bracket}] synthetic patrol append failure test\n")).unwrap();

    let repos_cfg = dir.join("patrol.json");
    fs::write(&repos_cfg, "{\"repos\":[]}\n").unwrap();

    let (_rc, res) = pure_patrol::run_patrol_check(&pure_patrol::PatrolOptions {
        events_file: events_dir,
        events_cursor: dir.join("chief-events.cursor"),
        state_file: state.clone(),
        error_log,
        repos_file: Some(repos_cfg),
        inbox_file: Some(dir.join("missing-inbox.jsonl")),
        tasks_file: Some(dir.join("missing-tasks.jsonl")),
        cooldown_s: None,
        no_write: false,
    });
    let obj = res.as_object().unwrap();
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("emitted").and_then(JsonValue::as_bool), Some(false));
    assert!(
        obj.get("error")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty()),
        "expected non-empty error field on PATROL_ALERT append failure, got {res:?}"
    );
    assert!(
        !state.exists(),
        "state_file must not be written when PATROL_ALERT append fails"
    );

    let _ = fs::remove_dir_all(&dir);
}
