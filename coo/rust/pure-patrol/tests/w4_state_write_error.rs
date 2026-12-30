use pure_patrol::json::JsonValue;
use pure_patrol::{PatrolOptions, PulseOptions, format_taipei_iso, now_ts, parse_iso_epoch, run_patrol_check, run_proactive_pulse};
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-patrol-w4-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn patrol_check_surfaces_state_write_error_when_state_is_directory() {
    let dir = temp_dir("patrol-state-dir");
    let state_dir = dir.join("state-is-a-dir");
    fs::create_dir_all(&state_dir).unwrap();

    let error_log = dir.join("errors.log");
    let (now_iso, _) = format_taipei_iso(now_ts());
    let ts_bracket = now_iso[..19].replace('T', " ");
    fs::write(&error_log, format!("[{ts_bracket}] synthetic state write failure\n")).unwrap();

    let clean_repo = dir.join("clean-repo");
    fs::create_dir_all(&clean_repo).unwrap();
    fs::write(clean_repo.join(".keep"), b"").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&clean_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args(["-c", "user.email=test@example.com", "-c", "user.name=test", "add", ".keep"])
            .current_dir(&clean_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args(["-c", "user.email=test@example.com", "-c", "user.name=test", "commit", "-qm", "init"])
            .current_dir(&clean_repo)
            .status()
            .unwrap()
            .success()
    );
    let repos_cfg = dir.join("patrol.json");
    fs::write(
        &repos_cfg,
        format!("{{\"repos\":[{{\"name\":\"clean\",\"path\":\"{}\"}}]}}\n", clean_repo.display()),
    )
    .unwrap();

    let (_rc, res) = run_patrol_check(&PatrolOptions {
        events_file: dir.join("chief-events.jsonl"),
        events_cursor: dir.join("chief-events.cursor"),
        state_file: state_dir,
        error_log,
        repos_file: Some(repos_cfg),
        inbox_file: Some(dir.join("missing-inbox.jsonl")),
        tasks_file: Some(dir.join("missing-tasks.jsonl")),
        cooldown_s: None,
        no_write: false,
    });
    let obj = res.as_object().unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        obj.get("state_write_error")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty()),
        "expected non-empty state_write_error on patrol state write failure, got {res:?}"
    );
}

#[test]
fn proactive_pulse_surfaces_state_write_error_when_state_is_directory() {
    let now = parse_iso_epoch("2026-12-28T15:00:00+08:00").unwrap();
    let dir = temp_dir("pulse-state-dir");
    let state_dir = dir.join("state-is-a-dir");
    fs::create_dir_all(&state_dir).unwrap();

    let hist = dir.join("history.jsonl");
    let inbox = dir.join("inbox.jsonl");
    let typing = dir.join("typing-stop.ts");
    fs::write(&hist, "{\"ts\":\"2026-12-28T13:00:00+08:00\",\"is_bot\":false}\n").unwrap();
    fs::write(&inbox, "{\"ts\":\"2026-12-28T14:00:00+08:00\",\"author\":\"owner\"}\n").unwrap();
    fs::write(&typing, format!("{}\n", now - 3600.0)).unwrap();

    let res = run_proactive_pulse(&PulseOptions {
        events_file: dir.join("chief-events.jsonl"),
        history_file: hist,
        inbox_file: Some(inbox),
        typing_stop_file: Some(typing),
        state_file: state_dir,
        min_idle_min: 30.0,
        min_gap_min: 45.0,
        force: false,
        no_write: false,
        now_epoch: Some(now),
    });
    let obj = res.as_object().unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        obj.get("state_write_error")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty()),
        "expected non-empty state_write_error on pulse state write failure, got {res:?}"
    );
}

#[cfg(unix)]
#[test]
fn patrol_check_surfaces_state_write_error_when_clearing_in_readonly_dir() {
    use std::os::unix::fs::PermissionsExt;

    if pure_common::fs::current_euid() == 0 {
        return;
    }

    let dir = temp_dir("patrol-clear-ro");
    let ro_dir = dir.join("ro");
    fs::create_dir_all(&ro_dir).unwrap();
    let state_file = ro_dir.join("patrol-state.json");
    fs::write(&state_file, "{\"sig\":\"old\",\"ts\":1}").unwrap();
    let clean_repo = dir.join("clean-repo");
    fs::create_dir_all(&clean_repo).unwrap();
    fs::write(clean_repo.join(".keep"), b"").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&clean_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args(["-c", "user.email=test@example.com", "-c", "user.name=test", "add", ".keep"])
            .current_dir(&clean_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args(["-c", "user.email=test@example.com", "-c", "user.name=test", "commit", "-qm", "init"])
            .current_dir(&clean_repo)
            .status()
            .unwrap()
            .success()
    );
    let repos_cfg = dir.join("patrol.json");
    fs::write(
        &repos_cfg,
        format!("{{\"repos\":[{{\"name\":\"clean\",\"path\":\"{}\"}}]}}\n", clean_repo.display()),
    )
    .unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let (_rc, res) = run_patrol_check(&PatrolOptions {
        events_file: dir.join("chief-events.jsonl"),
        events_cursor: dir.join("chief-events.cursor"),
        state_file,
        error_log: dir.join("missing-errors.log"),
        repos_file: Some(repos_cfg),
        inbox_file: Some(dir.join("missing-inbox.jsonl")),
        tasks_file: Some(dir.join("missing-tasks.jsonl")),
        cooldown_s: None,
        no_write: false,
    });
    let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::remove_dir_all(&dir);

    let obj = res.as_object().unwrap();
    assert!(
        obj.get("state_write_error")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty()),
        "expected non-empty state_write_error when clearing patrol state fails, got {res:?}"
    );
}
