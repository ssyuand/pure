use pure_fsm::write_atomic_private;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-fsm-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn write_atomic_private_resolves_symlink_and_preserves_link() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("symlink");
    let real_target = dir.join("real.json");
    fs::write(&real_target, b"old").unwrap();
    fs::set_permissions(&real_target, fs::Permissions::from_mode(0o644)).unwrap();
    let link = dir.join("link.json");
    symlink(&real_target, &link).unwrap();

    write_atomic_private(&link, b"new-payload").expect("write_atomic_private should succeed");

    let is_sym = fs::symlink_metadata(&link).unwrap().file_type().is_symlink();
    let real_content = fs::read_to_string(&real_target).unwrap();
    let real_mode = fs::metadata(&real_target).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert!(is_sym, "write_atomic_private must resolve symlink rather than replacing it");
    assert_eq!(real_content, "new-payload");
    assert_eq!(real_mode, 0o600);
}
