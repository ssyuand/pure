use pure_discord::discord::{pick_from_pool_persisted, pick_from_pool_with_extras_persisted};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-rxlock-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn pick_from_pool_persisted_refuses_unlocked_write_when_lock_fails() {
    let dir = temp_dir("existing");
    let state_path = dir.join("reaction-state.json");
    let sentinel = "{\"_intake_quiet\": \"keep-me\"}\n";
    fs::write(&state_path, sentinel).unwrap();

    // Force FileLock::acquire to fail deterministically with EISDIR while state_path stays writable.
    fs::create_dir(dir.join("reaction-state.json.lock")).unwrap();

    let pool = ["👀", "⚡", "✅"];
    let picked = pick_from_pool_persisted(&dir, "_intake_quiet", &pool, 7);
    assert!(pool.contains(&picked));

    let after = fs::read_to_string(&state_path).unwrap();
    assert_eq!(
        after, sentinel,
        "pick_from_pool_persisted mutated reaction-state.json without holding FileLock!"
    );

    // Also verify it does not create a new state file when lock acquisition fails.
    let dir_new = temp_dir("absent");
    fs::create_dir(dir_new.join("reaction-state.json.lock")).unwrap();
    let picked2 = pick_from_pool_persisted(&dir_new, "_intake_quiet", &pool, 3);
    assert!(pool.contains(&picked2));
    assert!(
        !dir_new.join("reaction-state.json").exists(),
        "pick_from_pool_persisted created reaction-state.json without holding FileLock!"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_new);
}

#[test]
fn pick_from_pool_with_extras_persisted_refuses_unlocked_write_when_lock_fails() {
    let dir = temp_dir("extras-existing");
    let state_path = dir.join("reaction-state.json");
    let sentinel = "{\"mood\": \"keep-me\"}\n";
    fs::write(&state_path, sentinel).unwrap();

    fs::create_dir(dir.join("reaction-state.json.lock")).unwrap();

    let base = ["👀", "⚡"];
    let extras = vec!["✨".to_string()];
    let picked = pick_from_pool_with_extras_persisted(&dir, "mood", &base, &extras, 5);
    assert!(base.contains(&picked.as_str()) || extras.iter().any(|e| e == &picked));

    let after = fs::read_to_string(&state_path).unwrap();
    assert_eq!(
        after, sentinel,
        "pick_from_pool_with_extras_persisted mutated reaction-state.json without holding FileLock!"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn pick_from_pool_persisted_writes_under_lock_when_available() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("ok");
    let pool = ["👀", "⚡", "✅"];
    let picked = pick_from_pool_persisted(&dir, "_intake_quiet", &pool, 1);
    assert!(pool.contains(&picked));

    let state_path = dir.join("reaction-state.json");
    let lock_path = dir.join("reaction-state.json.lock");
    assert!(state_path.exists());
    assert!(lock_path.exists());
    let content = fs::read_to_string(&state_path).unwrap();
    assert!(content.contains(picked));
    let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let _ = fs::remove_dir_all(&dir);
}
