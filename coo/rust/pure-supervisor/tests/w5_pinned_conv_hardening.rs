use pure_supervisor::{PINNED_CONV_ID_MAX_BYTES, read_pinned_conv_id, read_pinned_conv_id_owned};
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PIN_A: &str = "fd9b16a7-d71c-42ac-b419-2d18bb4309f3";

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();
    let base = fs::canonicalize(&base).unwrap_or(base);
    let dir = base.join(format!(
        "pure-supervisor-w5-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn read_pinned_conv_id_rejects_symlink_fifo_oversize_and_wrong_owner() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let dir = temp_dir("pinned-hard");
    let uid = pure_common::fs::current_euid();
    let gid = fs::metadata(&dir).unwrap().gid();

    // Valid baseline
    let valid = dir.join("valid");
    fs::write(&valid, format!("{PIN_A}\n")).unwrap();
    assert_eq!(read_pinned_conv_id(&valid).as_deref(), Some(PIN_A));
    assert_eq!(
        read_pinned_conv_id_owned(&valid, Some((uid, gid))).unwrap().as_deref(),
        Some(PIN_A)
    );

    // Symlink leaf refused
    let link = dir.join("conv-link");
    symlink(&valid, &link).unwrap();
    assert_eq!(read_pinned_conv_id(&link), None);
    assert!(
        read_pinned_conv_id_owned(&link, Some((uid, gid))).is_err(),
        "owned read must reject symlink leaf"
    );

    // Symlink ancestor refused when owner is specified
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("conv"), format!("{PIN_A}\n")).unwrap();
    let sym_dir = dir.join("sym-dir");
    symlink(&outside, &sym_dir).unwrap();
    assert!(
        read_pinned_conv_id_owned(&sym_dir.join("conv"), Some((uid, gid))).is_err(),
        "owned read must reject symlink ancestor"
    );

    // FIFO refused without blocking
    let fifo = dir.join("conv-fifo");
    let st = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(st.success());
    let (tx, rx) = mpsc::channel();
    let fifo_c = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_pinned_conv_id_owned(&fifo_c, Some((uid, gid))));
    });
    let fifo_res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("read_pinned_conv_id_owned blocked on FIFO");
    assert!(fifo_res.is_err(), "FIFO must be rejected");
    assert_eq!(read_pinned_conv_id(&fifo), None);

    // Oversize file rejected (even if first line is a valid conv id!)
    let big = dir.join("conv-big");
    let mut content = format!("{PIN_A}\n");
    content.push_str(&"x".repeat(PINNED_CONV_ID_MAX_BYTES));
    fs::write(&big, content).unwrap();
    assert!(
        read_pinned_conv_id_owned(&big, Some((uid, gid))).is_err(),
        "oversize file must be rejected"
    );
    assert_eq!(read_pinned_conv_id(&big), None);

    // Wrong owner rejected
    let wrong_uid = uid.wrapping_add(1);
    assert!(
        read_pinned_conv_id_owned(&valid, Some((wrong_uid, gid))).is_err(),
        "wrong owner must be rejected"
    );

    // Relative path with owner constraint rejected
    assert!(
        read_pinned_conv_id_owned(std::path::Path::new("rel/conv"), Some((uid, gid))).is_err(),
        "relative path with owner must be rejected"
    );

    // Hardlink (st_nlink > 1) rejected when owner is specified
    let hardlink = dir.join("conv-hardlink");
    fs::hard_link(&valid, &hardlink).unwrap();
    let hl_err = read_pinned_conv_id_owned(&hardlink, Some((uid, gid)))
        .expect_err("owned read must reject hardlinked conv id file");
    assert!(
        hl_err.contains("hardlink"),
        "expected hardlink rejection error, got: {hl_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn chief_watchdog_uses_read_pinned_conv_id_owned() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/chief-watchdog.rs"),
    )
    .expect("read chief-watchdog.rs");
    assert!(
        src.contains("read_pinned_conv_id_owned(&conv_file"),
        "chief-watchdog must call read_pinned_conv_id_owned for pinned conv file"
    );
    assert!(
        !src.contains("let pinned = read_pinned_conv_id(&conv_file);"),
        "chief-watchdog must not use un-owned read_pinned_conv_id"
    );
}
