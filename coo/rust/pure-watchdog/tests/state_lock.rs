use pure_watchdog::{json, run_check};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-watchdog-statelock-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_cfg(path: &PathBuf, target_name: &str, sleep_s: &str) {
    fs::write(
        path,
        format!(
            r#"{{
                "defaults": {{"debounce": 1}},
                "targets": [
                    {{
                        "name": "{target_name}",
                        "enabled": true,
                        "checks": [{{"type": "probe", "cmd": "sleep {sleep_s}; echo ok", "expect_equals": "ok"}}]
                    }}
                ]
            }}"#
        ),
    )
    .unwrap();
}

#[test]
#[cfg(unix)]
fn run_check_uses_symlink_resolved_state_flock_and_0600() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("symlink");
    let real_dir = dir.join("real");
    let link_dir = dir.join("link");
    fs::create_dir_all(&real_dir).unwrap();
    fs::create_dir_all(&link_dir).unwrap();

    let real_state = real_dir.join("watchdog-state.json");
    let link_state = link_dir.join("alias-state.json");
    fs::write(&real_state, "{}\n").unwrap();
    symlink(&real_state, &link_state).unwrap();

    let cfg = dir.join("wd.json");
    write_cfg(&cfg, "sym-target", "0");

    // Dry run must not create a lock file on a fresh path.
    let dry_state = dir.join("dry-state.json");
    let dry_sum = run_check(&cfg, &dry_state, true).unwrap();
    assert_eq!(dry_sum.checked, 1);
    assert!(!dir.join("dry-state.json.lock").exists());

    let sum = run_check(&cfg, &link_state, false).unwrap();
    assert_eq!(sum.checked, 1);
    assert_eq!(sum.healthy, 1);

    let real_lock = real_dir.join("watchdog-state.json.lock");
    let link_lock = link_dir.join("alias-state.json.lock");
    assert!(real_lock.exists(), "expected symlink-resolved lock at {}", real_lock.display());
    assert!(!link_lock.exists(), "must not create lock beside symlink at {}", link_lock.display());

    let mode = fs::metadata(&real_lock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "state lock must be 0600, got {mode:o}");

    assert!(
        fs::symlink_metadata(&link_state).unwrap().file_type().is_symlink(),
        "run_check must preserve symlink at {} instead of replacing it via rename",
        link_state.display()
    );
    let target_raw = fs::read_to_string(&real_state).unwrap();
    assert!(
        target_raw.contains("\"sym-target\""),
        "expected symlink target {} to contain sym-target, got: {target_raw}",
        real_state.display()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_check_serializes_concurrent_state_updates_without_lost_updates() {
    let dir = temp_dir("concurrent");
    let state_p = dir.join("watchdog-state.json");
    let cfg_a = dir.join("wd-a.json");
    let cfg_b = dir.join("wd-b.json");
    write_cfg(&cfg_a, "target-a", "0.2");
    write_cfg(&cfg_b, "target-b", "0.2");

    let barrier = Arc::new(Barrier::new(2));
    let (ba, bb) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let (sa, sb) = (state_p.clone(), state_p.clone());

    let ha = thread::spawn(move || {
        ba.wait();
        run_check(&cfg_a, &sa, false).unwrap()
    });
    let hb = thread::spawn(move || {
        bb.wait();
        run_check(&cfg_b, &sb, false).unwrap()
    });

    assert_eq!(ha.join().unwrap().healthy, 1);
    assert_eq!(hb.join().unwrap().healthy, 1);

    let raw = fs::read_to_string(&state_p).unwrap();
    let parsed = json::parse(&raw).unwrap();
    let targets = parsed
        .as_object()
        .and_then(|o| o.get("targets"))
        .and_then(json::JsonValue::as_object)
        .unwrap();
    assert!(
        targets.contains_key("target-a"),
        "lost target-a update under concurrency: {raw}"
    );
    assert!(
        targets.contains_key("target-b"),
        "lost target-b update under concurrency: {raw}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn run_check_blocks_while_external_state_flock_is_held() {
    use std::ffi::c_int;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;
    use std::sync::mpsc;

    const LOCK_EX: c_int = 2;
    const LOCK_UN: c_int = 8;
    unsafe extern "C" {
        fn flock(fd: c_int, operation: c_int) -> c_int;
    }

    let dir = temp_dir("blocked");
    let state_p = dir.join("watchdog-state.json");
    let lock_p = dir.join("watchdog-state.json.lock");
    let cfg = dir.join("wd.json");
    write_cfg(&cfg, "wait-target", "0");

    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_p)
        .unwrap();
    assert_eq!(unsafe { flock(lock_file.as_raw_fd(), LOCK_EX) }, 0);

    let (tx, rx) = mpsc::channel();
    let state_thread = state_p.clone();
    let handle = thread::spawn(move || {
        let sum = run_check(&cfg, &state_thread, false).unwrap();
        tx.send(sum.healthy).unwrap();
    });

    // While LOCK_EX is held, run_check must block instead of reading/writing unlocked.
    let early = rx.recv_timeout(Duration::from_millis(200));
    assert!(early.is_err(), "run_check completed while external flock was held");
    assert!(!state_p.exists(), "state file was written while external flock was held");

    assert_eq!(unsafe { flock(lock_file.as_raw_fd(), LOCK_UN) }, 0);
    drop(lock_file);

    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
    handle.join().unwrap();
    assert!(state_p.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_check_fails_closed_when_state_lock_cannot_be_acquired() {
    let dir = temp_dir("lock-err");
    let state_p = dir.join("watchdog-state.json");
    let sentinel = "{\"targets\":{\"keep\":{\"state\":\"HEALTHY\"}}}\n";
    fs::write(&state_p, sentinel).unwrap();

    // Place a directory at watchdog-state.json.lock to force EISDIR on lock acquisition.
    fs::create_dir(dir.join("watchdog-state.json.lock")).unwrap();

    let cfg = dir.join("wd.json");
    write_cfg(&cfg, "new-target", "0");

    let err = run_check(&cfg, &state_p, false).unwrap_err();
    assert!(
        err.contains("failed locking state"),
        "expected lock failure error, got: {err}"
    );
    let after = fs::read_to_string(&state_p).unwrap();
    assert_eq!(
        after, sentinel,
        "state file was mutated despite lock acquisition failure"
    );

    let _ = fs::remove_dir_all(&dir);
}
