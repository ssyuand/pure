use pure_upstream_watch::{CommitInfo, run_once_with};
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-upstream-events-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
#[cfg(unix)]
fn upstream_watch_resolves_symlink_lock_on_alert_append() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("lock");
    let cfg = dir.join("repos.json");
    let state = dir.join("state.json");
    let real_dir = dir.join("real");
    let link_dir = dir.join("link");
    fs::create_dir_all(&real_dir).unwrap();
    fs::create_dir_all(&link_dir).unwrap();

    let real_events = real_dir.join("chief-events.jsonl");
    let link_events = link_dir.join("alias-events.jsonl");
    symlink(&real_events, &link_events).unwrap();

    fs::write(&cfg, "[\"owner/repo\"]").unwrap();
    let sha1 = "1111111111111111111111111111111111111111";
    let sha2 = "2222222222222222222222222222222222222222";

    // Seed baseline.
    let s1 = run_once_with(
        &cfg,
        &state,
        &link_events,
        |_| {
            Ok(CommitInfo {
                sha: sha1.into(),
                title: "init".into(),
                url: String::new(),
            })
        },
        Some(1_700_000_000.0),
    )
    .unwrap();
    assert_eq!(s1.seeded, 1);

    // Trigger alert through symlink.
    let s2 = run_once_with(
        &cfg,
        &state,
        &link_events,
        |_| {
            Ok(CommitInfo {
                sha: sha2.into(),
                title: "feat: next".into(),
                url: String::new(),
            })
        },
        Some(1_700_000_100.0),
    )
    .unwrap();
    assert_eq!(s2.alerted, 1);
    assert!(real_events.exists());
    assert!(real_dir.join("chief-events.jsonl.lock").exists());
    assert!(!link_dir.join("alias-events.jsonl.lock").exists());
    let mode = fs::metadata(&real_events).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let _ = fs::remove_dir_all(&dir);
}
