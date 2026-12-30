use pure_common::fs::{
    FlockGuard, current_euid, open_dir_nofollow_chain, read_file_nofollow_owned,
    write_atomic_0600_owned,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();
    let base = fs::canonicalize(&base).unwrap_or(base);
    let dir = base.join(format!(
        "pure-common-w4r-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn read_file_nofollow_owned_refuses_spoofed_enoent_symlink_ancestor() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let dir = temp_dir("spoof-enoent");
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.ts"), "1700000000\n").unwrap();

    let spoof = dir.join("No such file or directory");
    symlink(&outside, &spoof).unwrap();
    let target = spoof.join("secret.ts");
    let uid = current_euid();
    let gid = fs::metadata(&outside).unwrap().gid();

    let res = read_file_nofollow_owned(&target, Some((uid, gid)), 4096);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        res.is_err(),
        "symlink ancestor named 'No such file or directory' must return Err, got {res:?}"
    );
}

#[cfg(unix)]
#[test]
fn acquire_read_and_write_refuse_hardlink_without_chmodding_target() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = temp_dir("hardlink");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let uid = current_euid();
    let gid = fs::metadata(&state).unwrap().gid();

    let decoy_data = dir.join("decoy-data.txt");
    fs::write(&decoy_data, "untouched\n").unwrap();
    fs::set_permissions(&decoy_data, fs::Permissions::from_mode(0o644)).unwrap();
    let target = state.join("target.ts");
    fs::hard_link(&decoy_data, &target).unwrap();

    let decoy_lock = dir.join("decoy-lock.txt");
    fs::write(&decoy_lock, "lock-untouched\n").unwrap();
    fs::set_permissions(&decoy_lock, fs::Permissions::from_mode(0o644)).unwrap();
    let lock_path = state.join("target.ts.lock");
    fs::hard_link(&decoy_lock, &lock_path).unwrap();

    let read_res = read_file_nofollow_owned(&target, Some((uid, gid)), 4096);
    let write_res = write_atomic_0600_owned(&target, b"pwned\n", Some((uid, gid)));
    let lock_res = FlockGuard::acquire_nofollow_owned(&target, true, Some((uid, gid)));

    let data_body = fs::read_to_string(&decoy_data).unwrap();
    let data_mode = fs::metadata(&decoy_data).unwrap().permissions().mode() & 0o777;
    let lock_body = fs::read_to_string(&decoy_lock).unwrap();
    let lock_mode = fs::metadata(&decoy_lock).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert!(read_res.is_err(), "read_file_nofollow_owned must refuse hardlink");
    assert!(write_res.is_err(), "write_atomic_0600_owned must refuse hardlink");
    assert!(lock_res.is_err(), "acquire_nofollow_owned must refuse hardlink lockfile");
    assert_eq!(data_body, "untouched\n");
    assert_eq!(data_mode, 0o644);
    assert_eq!(lock_body, "lock-untouched\n");
    assert_eq!(lock_mode, 0o644);
}

#[cfg(unix)]
#[test]
fn owner_scoped_helpers_reject_relative_paths() {
    use std::path::Path;

    let uid = current_euid();
    let owner = Some((uid, uid));

    let dir_res = open_dir_nofollow_chain(Path::new("rel/sub"), owner, false);
    let read_res = read_file_nofollow_owned(Path::new("rel/file.ts"), owner, 4096);
    let write_res = write_atomic_0600_owned(Path::new("rel/file.ts"), b"1\n", owner);
    let lock_res = FlockGuard::acquire_nofollow_owned(Path::new("rel/file.ts"), true, owner);

    assert!(dir_res.is_err(), "open_dir_nofollow_chain must reject relative path with owner");
    assert!(read_res.is_err(), "read_file_nofollow_owned must reject relative path with owner");
    assert!(write_res.is_err(), "write_atomic_0600_owned must reject relative path with owner");
    assert!(lock_res.is_err(), "acquire_nofollow_owned must reject relative path with owner");
}
