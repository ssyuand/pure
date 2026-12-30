use std::fs;
use std::path::PathBuf;

#[test]
fn backup_lock_guard_opens_with_nofollow() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read pure-backup/src/lib.rs");
    let start = src
        .find("impl LockGuard")
        .expect("LockGuard impl must exist");
    let end = src[start..]
        .find("impl Drop for LockGuard")
        .expect("Drop for LockGuard must exist");
    let body = &src[start..start + end];
    assert!(
        body.contains("O_NOFOLLOW"),
        "LockGuard::try_acquire must open lockfile with O_NOFOLLOW"
    );
    assert!(
        body.contains("is_file()"),
        "LockGuard::try_acquire must verify lockfile is a regular file"
    );
}

#[cfg(unix)]
#[test]
fn run_backup_refuses_symlink_lockfile_without_chmodding_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-backup-w4-lock-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let dest = dir.join("backups");
    let ag = dir.join("ag");
    let asst = dir.join("asst");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&ag).unwrap();
    fs::create_dir_all(&asst).unwrap();
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&decoy, dest.join(".backup.lock")).unwrap();

    let res = pure_backup::run_backup("conv-w4", &dest, &ag, &asst, true, None, &dir.join("no-cfg"));
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let body = fs::read_to_string(&decoy).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "run_backup must refuse symlink .backup.lock");
    assert_eq!(mode, 0o644, "decoy permissions must not change");
    assert_eq!(body, "untouched");
}
