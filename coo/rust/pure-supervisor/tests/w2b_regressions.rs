use pure_supervisor::{read_cooldown_ts, write_cooldown_ts_atomic_0600};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-supervisor-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn write_cooldown_ts_does_not_clobber_predictable_tmp_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("cd-tmp-symlink");
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "decoy").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let cd_file = dir.join("last-auto-arm.ts");
    let predictable_tmp = dir.join(format!("last-auto-arm.ts.tmp.{}", std::process::id()));
    symlink(&decoy, &predictable_tmp).unwrap();

    write_cooldown_ts_atomic_0600(&cd_file, 1_700_000_123);

    let decoy_body = fs::read_to_string(&decoy).unwrap();
    let decoy_mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let cd_val = read_cooldown_ts(&cd_file);
    let cd_mode = fs::metadata(&cd_file).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(decoy_body, "decoy", "predictable .tmp.<pid> symlink was clobbered");
    assert_eq!(decoy_mode, 0o644, "decoy file mode was changed");
    assert_eq!(cd_val, 1_700_000_123);
    assert_eq!(cd_mode, 0o600);
}

#[cfg(unix)]
#[test]
fn write_cooldown_ts_preserves_target_symlink_and_writes_0600() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("cd-symlink-target");
    let real_cd = dir.join("real-cooldown.ts");
    fs::write(&real_cd, "100\n").unwrap();
    fs::set_permissions(&real_cd, fs::Permissions::from_mode(0o644)).unwrap();
    let cd_link = dir.join("last-auto-arm.ts");
    symlink(&real_cd, &cd_link).unwrap();

    write_cooldown_ts_atomic_0600(&cd_link, 1_700_000_456);

    let is_sym = fs::symlink_metadata(&cd_link).unwrap().file_type().is_symlink();
    let real_val = read_cooldown_ts(&real_cd);
    let real_mode = fs::metadata(&real_cd).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert!(is_sym, "cooldown symlink must be preserved via resolve_real_path");
    assert_eq!(real_val, 1_700_000_456);
    assert_eq!(real_mode, 0o600);
}

#[test]
fn watchdog_source_handles_root_cooldown_ownership_and_errors() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/chief-watchdog.rs"),
    )
    .expect("read chief-watchdog.rs");
    assert!(
        !src.contains("write_cooldown_ts_atomic_0600(&cd_file, now);"),
        "chief-watchdog must not ignore ownership/errors when writing cooldown as root"
    );
}
