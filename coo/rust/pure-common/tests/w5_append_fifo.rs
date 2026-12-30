use pure_common::fs::append_jsonl_0600;
use pure_common::json::JsonValue;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();
    let base = fs::canonicalize(&base).unwrap_or(base);
    let dir = base.join(format!(
        "pure-common-w5-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn mkfifo(path: &std::path::Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

fn sample_record() -> JsonValue {
    let mut rec = BTreeMap::new();
    rec.insert("k".to_string(), JsonValue::String("v".to_string()));
    JsonValue::Object(rec)
}

#[cfg(unix)]
#[test]
fn append_jsonl_0600_refuses_fifo_without_blocking() {
    let dir = temp_dir("fifo-no-reader");
    let fifo = dir.join("events.jsonl");
    mkfifo(&fifo);

    let (tx, rx) = mpsc::channel();
    let fifo_c = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(append_jsonl_0600(&fifo_c, &sample_record()));
    });

    let res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("append_jsonl_0600 blocked on FIFO without reader");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        res.is_err(),
        "append_jsonl_0600 must refuse FIFO without reader, got {res:?}"
    );
}

#[cfg(unix)]
#[test]
fn append_jsonl_0600_refuses_fifo_even_with_open_reader_without_chmodding() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let dir = temp_dir("fifo-with-reader");
    let fifo = dir.join("events.jsonl");
    mkfifo(&fifo);
    fs::set_permissions(&fifo, fs::Permissions::from_mode(0o644)).unwrap();

    // Keep a non-blocking read end open so opening the write end succeeds even with O_NONBLOCK.
    let mut reader = fs::OpenOptions::new()
        .read(true)
        .custom_flags(pure_common::fs::O_NONBLOCK)
        .open(&fifo)
        .expect("open FIFO reader");

    let (tx, rx) = mpsc::channel();
    let fifo_c = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(append_jsonl_0600(&fifo_c, &sample_record()));
    });

    let res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("append_jsonl_0600 blocked on FIFO with reader");

    let mut got = Vec::new();
    let _ = reader.read_to_end(&mut got);
    let mode = fs::symlink_metadata(&fifo).unwrap().permissions().mode() & 0o777;
    drop(reader);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        res.is_err(),
        "append_jsonl_0600 must refuse FIFO even when a reader is open, got {res:?}"
    );
    assert!(
        got.is_empty(),
        "append_jsonl_0600 must not write payload to FIFO, wrote {:?}",
        String::from_utf8_lossy(&got)
    );
    assert_eq!(mode, 0o644, "append_jsonl_0600 must not chmod FIFO to 0600");
}

#[test]
fn append_jsonl_0600_refuses_directory() {
    let dir = temp_dir("dir-target");
    let sub = dir.join("subdir");
    fs::create_dir_all(&sub).unwrap();
    let res = append_jsonl_0600(&sub, &sample_record());
    let _ = fs::remove_dir_all(&dir);
    assert!(res.is_err(), "append_jsonl_0600 must refuse directory");
}

#[test]
fn append_jsonl_0600_appends_regular_file_0600() {
    let dir = temp_dir("regular-ok");
    let path = dir.join("ok.jsonl");
    File::create(&path).unwrap();
    append_jsonl_0600(&path, &sample_record()).expect("regular file append");
    let body = fs::read_to_string(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(body, "{\"k\":\"v\"}\n");
}
