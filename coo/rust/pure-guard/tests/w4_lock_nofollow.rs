use pure_guard::GuardLock;
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-guard-w4-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn guard_lock_refuses_symlink_without_chmodding_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("sym-lock");
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let lock_link = dir.join("chief-guard.lock");
    symlink(&decoy, &lock_link).unwrap();

    let res = GuardLock::try_acquire(&lock_link);
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let body = fs::read_to_string(&decoy).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "GuardLock::try_acquire must refuse symlink lockfile");
    assert_eq!(mode, 0o644, "decoy permissions must not change");
    assert_eq!(body, "untouched");
}

#[cfg(unix)]
#[test]
fn guard_lock_refuses_fifo_without_blocking() {
    let dir = temp_dir("fifo-lock");
    let lock_fifo = dir.join("chief-guard.lock");
    let status = std::process::Command::new("mkfifo")
        .arg(&lock_fifo)
        .status()
        .expect("mkfifo");
    assert!(status.success());

    let (tx, rx) = mpsc::channel();
    let path_c = lock_fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(GuardLock::try_acquire(&path_c));
    });
    let res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("GuardLock::try_acquire blocked on FIFO");
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "GuardLock::try_acquire must refuse FIFO lockfile");
}
