use pure_cli::{PINNED_CONV_ID_MAX_BYTES, read_pinned_conv_id_from};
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
        "pure-cli-w6-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn read_pinned_conv_id_rejects_symlink_fifo_dir_and_oversize() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("pinned-hard");

    // Valid baseline
    let valid = dir.join("valid");
    fs::write(&valid, format!("{PIN_A}\n")).unwrap();
    assert_eq!(read_pinned_conv_id_from(&valid).as_deref(), Some(PIN_A));

    // Symlink leaf refused
    let link = dir.join("conv-link");
    symlink(&valid, &link).unwrap();
    assert_eq!(read_pinned_conv_id_from(&link), None);

    // Directory refused
    let subdir = dir.join("conv-dir");
    fs::create_dir_all(&subdir).unwrap();
    assert_eq!(read_pinned_conv_id_from(&subdir), None);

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
        let _ = tx.send(read_pinned_conv_id_from(&fifo_c));
    });
    let fifo_res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("read_pinned_conv_id_from blocked on FIFO");
    assert_eq!(fifo_res, None);

    // Oversize file (> 256 bytes) rejected
    let big = dir.join("conv-big");
    let mut content = format!("{PIN_A}\n");
    content.push_str(&"x".repeat(PINNED_CONV_ID_MAX_BYTES));
    fs::write(&big, content).unwrap();
    assert_eq!(read_pinned_conv_id_from(&big), None);

    // Exact 256-byte boundary accepted
    let exact = dir.join("conv-exact");
    let mut exact_content = format!("{PIN_A}\n");
    let pad = PINNED_CONV_ID_MAX_BYTES - exact_content.len();
    exact_content.push_str(&"a".repeat(pad));
    assert_eq!(exact_content.len(), PINNED_CONV_ID_MAX_BYTES);
    fs::write(&exact, &exact_content).unwrap();
    assert_eq!(
        read_pinned_conv_id_from(&exact).as_deref(),
        Some(exact_content.trim())
    );

    let _ = fs::remove_dir_all(&dir);
}
