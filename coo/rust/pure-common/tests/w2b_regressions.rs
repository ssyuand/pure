use pure_common::fs::{FlockGuard, append_jsonl_0600};
use pure_common::json::{JsonValue, to_json_compact};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-common-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn flock_guard_refuses_symlink_lock_without_chmodding_target() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;

    let dir = temp_dir("flock-symlink");
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let lock_link = dir.join("target.lock");
    symlink(&decoy, &lock_link).unwrap();

    let res = FlockGuard::acquire(&lock_link, true);
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let body = fs::read_to_string(&decoy).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(res.is_err(), "FlockGuard::acquire must refuse symlink lock path");
    assert_eq!(mode, 0o644, "decoy permissions must not be changed to 0600");
    assert_eq!(body, "untouched");
}

#[cfg(unix)]
#[test]
fn append_jsonl_0600_appends_to_resolved_symlink_target_with_0600() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;

    let dir = temp_dir("append-symlink");
    let real_log = dir.join("real.jsonl");
    fs::write(&real_log, "").unwrap();
    fs::set_permissions(&real_log, fs::Permissions::from_mode(0o644)).unwrap();
    let link = dir.join("alias.jsonl");
    symlink(&real_log, &link).unwrap();

    let mut rec = BTreeMap::new();
    rec.insert("k".to_string(), JsonValue::String("v".to_string()));
    let val = JsonValue::Object(rec);
    append_jsonl_0600(&link, &val).expect("append_jsonl_0600 should follow resolved path");

    let mode = fs::metadata(&real_log).unwrap().permissions().mode() & 0o777;
    let txt = fs::read_to_string(&real_log).unwrap();
    let is_sym = fs::symlink_metadata(&link).unwrap().file_type().is_symlink();
    let _ = fs::remove_dir_all(&dir);

    assert!(is_sym);
    assert_eq!(mode, 0o600);
    assert_eq!(txt, format!("{}\n", to_json_compact(&val)));
}

#[cfg(unix)]
#[test]
fn ensure_private_dir_owned_rejects_file_and_symlink() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("dir-owned");
    let reg = dir.join("regular-file");
    fs::write(&reg, "x").unwrap();
    let real_d = dir.join("real-dir");
    fs::create_dir_all(&real_d).unwrap();
    let sym_d = dir.join("sym-dir");
    symlink(&real_d, &sym_d).unwrap();

    let reg_res = pure_common::fs::ensure_private_dir_owned(&reg, None);
    let sym_res = pure_common::fs::ensure_private_dir_owned(&sym_d, None);
    let ok_res = pure_common::fs::ensure_private_dir_owned(&real_d, None);
    let _ = fs::remove_dir_all(&dir);

    assert!(reg_res.is_err(), "ensure_private_dir_owned must reject regular file");
    assert!(sym_res.is_err(), "ensure_private_dir_owned must reject symlink dir");
    assert!(ok_res.is_ok(), "ensure_private_dir_owned should accept existing real dir");
}
