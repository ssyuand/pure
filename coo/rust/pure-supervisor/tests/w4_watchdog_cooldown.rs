use pure_supervisor::{try_claim_auto_arm_cooldown, try_write_cooldown_ts_atomic_0600};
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
        "pure-supervisor-w4-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn try_claim_auto_arm_cooldown_refuses_symlink_leaf_with_owner() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let dir = temp_dir("claim-sym-leaf");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "untouched\n").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let cd_link = state.join("last-auto-arm.ts");
    symlink(&decoy, &cd_link).unwrap();
    let uid = pure_common::fs::current_euid();
    let gid = fs::metadata(&state).unwrap().gid();

    let res = try_claim_auto_arm_cooldown(&cd_link, 1_700_000_000, 45, Some((uid, gid)));
    let body = fs::read_to_string(&decoy).unwrap();
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let decoy_lock = dir.join("decoy.txt.lock").exists();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "owned cooldown claim must refuse symlink leaf");
    assert_eq!(body, "untouched\n");
    assert_eq!(mode, 0o644);
    assert!(!decoy_lock, "must not create lockfile next to symlink target");
}

#[cfg(unix)]
#[test]
fn try_claim_auto_arm_cooldown_refuses_symlink_ancestor_with_owner() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let dir = temp_dir("claim-sym-ancestor");
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let decoy = outside.join("last-auto-arm.ts");
    fs::write(&decoy, "untouched\n").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let sym_parent = dir.join("tmux-ai");
    symlink(&outside, &sym_parent).unwrap();
    let cd_path = sym_parent.join("last-auto-arm.ts");
    let uid = pure_common::fs::current_euid();
    let gid = fs::metadata(&outside).unwrap().gid();

    let claim_res = try_claim_auto_arm_cooldown(&cd_path, 1_700_000_000, 45, Some((uid, gid)));
    let write_res = try_write_cooldown_ts_atomic_0600(&cd_path, 1_700_000_000, Some((uid, gid)));
    let body = fs::read_to_string(&decoy).unwrap();
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let lock_exists = outside.join("last-auto-arm.ts.lock").exists();
    let _ = fs::remove_dir_all(&dir);

    assert!(claim_res.is_err(), "owned cooldown claim must refuse symlink ancestor");
    assert!(write_res.is_err(), "owned cooldown write must refuse symlink ancestor");
    assert_eq!(body, "untouched\n");
    assert_eq!(mode, 0o644);
    assert!(!lock_exists, "must not create lockfile through symlink ancestor");
}

#[test]
fn chief_watchdog_delegates_cooldown_claim_to_run_as_user_when_root() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/chief-watchdog.rs"),
    )
    .expect("read chief-watchdog.rs");
    assert!(
        src.contains("--claim-cooldown"),
        "chief-watchdog must support running cooldown claim inside run_as_user"
    );
    assert!(
        src.contains("run_as_user(&user_name, &user_home, user_uid, &[&self_exe, \"--claim-cooldown\""),
        "chief-watchdog must execute cooldown claim via run_as_user when running as root"
    );
    assert!(
        !src.contains("try_claim_auto_arm_cooldown(&cd_file, now, cd_sec, owner)"),
        "chief-watchdog must not call try_claim_auto_arm_cooldown with root owner directly"
    );
}
