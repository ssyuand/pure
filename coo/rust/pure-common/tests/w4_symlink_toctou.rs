use pure_common::fs::{current_euid, ensure_private_dir_owned, write_atomic_0600_owned};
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
        "pure-common-w4-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn write_atomic_0600_owned_refuses_symlink_leaf_and_preserves_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("owned-sym-leaf");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "outside-untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let link = state.join("target.ts");
    symlink(&decoy, &link).unwrap();

    let uid = current_euid();
    let res = write_atomic_0600_owned(&link, b"overwritten\n", Some((uid, uid)));
    let body = fs::read_to_string(&decoy).unwrap();
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let is_sym = fs::symlink_metadata(&link).unwrap().file_type().is_symlink();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "owned write must refuse symlink leaf");
    assert_eq!(body, "outside-untouched", "decoy must not be overwritten");
    assert_eq!(mode, 0o644, "decoy mode must not change");
    assert!(is_sym, "symlink leaf must remain untouched");
}

#[cfg(unix)]
#[test]
fn write_atomic_0600_owned_refuses_symlink_ancestor_and_preserves_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("owned-sym-ancestor");
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let decoy = outside.join("target.ts");
    fs::write(&decoy, "outside-untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let sym_parent = dir.join("sym-parent");
    symlink(&outside, &sym_parent).unwrap();
    let target = sym_parent.join("target.ts");

    let uid = current_euid();
    let res = write_atomic_0600_owned(&target, b"overwritten\n", Some((uid, uid)));
    let body = fs::read_to_string(&decoy).unwrap();
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let lock_exists = outside.join("target.ts.lock").exists();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "owned write must refuse symlink ancestor directory");
    assert_eq!(body, "outside-untouched", "outside target must not be overwritten");
    assert_eq!(mode, 0o644, "outside target mode must not change");
    assert!(!lock_exists, "must not create lockfile through symlink ancestor");
}

#[cfg(unix)]
#[test]
fn ensure_private_dir_owned_refuses_symlink_ancestor() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("dir-sym-ancestor");
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let sym_parent = dir.join("sym-parent");
    symlink(&outside, &sym_parent).unwrap();
    let nested = sym_parent.join("nested");

    let uid = current_euid();
    let res = ensure_private_dir_owned(&nested, Some((uid, uid)));
    let created = outside.join("nested").exists();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "ensure_private_dir_owned must refuse symlink ancestor");
    assert!(!created, "must not create directory through symlink ancestor");
}

#[cfg(unix)]
#[test]
fn write_atomic_0600_owned_refuses_wrong_owner_uid() {
    let dir = temp_dir("owned-wrong-uid");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let target = state.join("target.ts");
    let wrong_uid = current_euid().wrapping_add(1);

    let res = write_atomic_0600_owned(&target, b"123\n", Some((wrong_uid, wrong_uid)));
    let exists = target.exists();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "owned write must reject mismatched parent uid");
    assert!(!exists, "target must not be created under mismatched owner dir");
}

#[cfg(unix)]
#[test]
fn write_atomic_0600_owned_succeeds_for_matching_owner_regular_dir() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = temp_dir("owned-ok");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let target = state.join("target.ts");
    let uid = current_euid();
    let gid = fs::metadata(&state).unwrap().gid();

    write_atomic_0600_owned(&target, b"1700000000\n", Some((uid, gid)))
        .expect("matching owner regular dir should succeed");
    let body = fs::read_to_string(&target).unwrap();
    let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(body, "1700000000\n");
    assert_eq!(mode, 0o600);
}
