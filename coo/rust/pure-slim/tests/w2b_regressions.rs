use pure_slim::write_spill_file;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-slim-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn write_spill_file_refuses_symlink_spill_dir_without_chmodding_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("spill-sym-dir");
    let real_target = dir.join("real");
    fs::create_dir_all(&real_target).unwrap();
    fs::set_permissions(&real_target, fs::Permissions::from_mode(0o755)).unwrap();
    let sym_dir = dir.join("spills");
    symlink(&real_target, &sym_dir).unwrap();

    let res = write_spill_file(&sym_dir, "secret raw output", 1_700_000_000);
    let mode = fs::metadata(&real_target).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "write_spill_file must reject symlink spill dir");
    assert_eq!(mode, 0o755, "symlink target dir mode must remain unchanged");
}

#[cfg(unix)]
#[test]
fn write_spill_file_creates_0600_and_avoids_existing_collision() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("spill-collision");
    let p1 = write_spill_file(&dir, "first", 1_700_000_001).unwrap();
    let p2 = write_spill_file(&dir, "second", 1_700_000_001).unwrap();
    let m1 = fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
    let m2 = fs::metadata(&p2).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert_ne!(p1, p2);
    assert_eq!(m1, 0o600);
    assert_eq!(m2, 0o600);
}
