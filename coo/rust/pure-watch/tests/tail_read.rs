use pure_watch::{JsonlCursor, read_persistent_jsonl_unread};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-watch-it-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn append_line(path: &Path, line: &str) {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{line}").unwrap();
    f.flush().unwrap();
}

#[cfg(unix)]
fn file_inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).unwrap().ino()
}

#[test]
#[cfg(unix)]
fn tail_read_skips_corrupt_non_utf8_prefix_past_offset() {
    let dir = temp_dir("tail-prefix");
    let log = dir.join("in.jsonl");
    let cur = dir.join("in.cursor");

    let mut prefix = Vec::with_capacity(1_572_864);
    prefix.extend_from_slice(br#"{"id":"old_prefix","v":0}"#);
    prefix.push(b'\n');
    while prefix.len() < 1_500_000 {
        prefix.extend_from_slice(&[0xff, 0xfe, b'{', b'b', b'a', b'd', b'\n']);
    }
    let tail = b"{\"id\":\"new_1\",\"v\":1}\n{\"id\":\"new_2\",\"v\":2}\n";
    let mut full = prefix.clone();
    full.extend_from_slice(tail);
    fs::write(&log, &full).unwrap();

    let initial_cur = JsonlCursor {
        inode: Some(file_inode(&log)),
        offset: prefix.len() as u64,
        seen_ids: Vec::new(),
        last_patrol_fp: String::new(),
        unlogged_seen: Default::default(),
    };
    initial_cur.save(&cur).unwrap();

    let got = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    let ids: Vec<&str> = got
        .iter()
        .filter_map(|(_, v)| v.as_object()?.get("id")?.as_str())
        .collect();
    assert_eq!(ids, vec!["new_1", "new_2"]);
    assert_eq!(JsonlCursor::load(&cur).offset, full.len() as u64);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tail_read_bounds_single_call_and_continues() {
    let dir = temp_dir("tail-bounded");
    let log = dir.join("big.jsonl");
    let cur = dir.join("big.cursor");

    let pad = "p".repeat(1000);
    let total = 1250usize;
    let mut f = fs::File::create(&log).unwrap();
    for i in 0..total {
        writeln!(f, r#"{{"id":"m{i:04}","pad":"{pad}"}}"#).unwrap();
    }
    f.flush().unwrap();
    let file_len = fs::metadata(&log).unwrap().len();
    assert!(file_len > 1_200_000);

    let r1 = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    assert!(
        !r1.is_empty() && r1.len() < total,
        "expected bounded first read, got {}",
        r1.len()
    );
    let off1 = JsonlCursor::load(&cur).offset;
    assert!(off1 > 0 && off1 < file_len, "offset={off1} file_len={file_len}");

    let r2 = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    assert_eq!(r1.len() + r2.len(), total);
    assert_eq!(JsonlCursor::load(&cur).offset, file_len);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tail_read_resets_on_truncation_and_inode_change() {
    let dir = temp_dir("tail-trunc");
    let log = dir.join("in.jsonl");
    let cur = dir.join("in.cursor");

    append_line(&log, r#"{"id":"x1","v":1}"#);
    append_line(&log, r#"{"id":"x2","v":2}"#);
    assert_eq!(read_persistent_jsonl_unread(&log, &cur, "id", 0).len(), 2);
    assert!(JsonlCursor::load(&cur).offset > 0);

    // Same-inode truncate to 0 bytes must reset persisted cursor offset to 0.
    let f = fs::OpenOptions::new().write(true).open(&log).unwrap();
    f.set_len(0).unwrap();
    drop(f);
    assert!(read_persistent_jsonl_unread(&log, &cur, "id", 0).is_empty());
    assert_eq!(JsonlCursor::load(&cur).offset, 0);

    // Same-inode truncate to shorter valid line reads cleanly.
    append_line(&log, r#"{"id":"x3","v":3}"#);
    append_line(&log, r#"{"id":"x4","v":4}"#);
    assert_eq!(read_persistent_jsonl_unread(&log, &cur, "id", 0).len(), 2);
    let shorter = "{\"id\":\"t1\",\"v\":9}\n";
    fs::write(&log, shorter).unwrap();
    let r_short = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    assert_eq!(r_short.len(), 1);
    assert!(r_short[0].0.contains("\"t1\""));
    assert_eq!(JsonlCursor::load(&cur).offset, shorter.len() as u64);

    // Atomic rename (inode change) resets offset to 0.
    let rotated = dir.join("rot.jsonl");
    append_line(&rotated, r#"{"id":"rot1","v":10}"#);
    fs::rename(&rotated, &log).unwrap();
    let r_rot = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    assert_eq!(r_rot.len(), 1);
    assert!(r_rot[0].0.contains("\"rot1\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tail_read_holds_partial_line_until_newline() {
    let dir = temp_dir("tail-partial");
    let log = dir.join("in.jsonl");
    let cur = dir.join("in.cursor");

    append_line(&log, r#"{"id":"first"}"#);
    assert_eq!(read_persistent_jsonl_unread(&log, &cur, "id", 0).len(), 1);
    let off_after_first = JsonlCursor::load(&cur).offset;

    let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(br#"{"id":"partial","txt":"half"}"#).unwrap();
    f.flush().unwrap();

    assert!(read_persistent_jsonl_unread(&log, &cur, "id", 0).is_empty());
    assert_eq!(JsonlCursor::load(&cur).offset, off_after_first);

    f.write_all(b"\n").unwrap();
    f.flush().unwrap();

    let got = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    assert_eq!(got.len(), 1);
    assert!(got[0].0.contains("\"partial\""));
    assert_eq!(
        JsonlCursor::load(&cur).offset,
        fs::metadata(&log).unwrap().len()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tail_read_skips_corrupt_json_without_stalling() {
    let dir = temp_dir("tail-corrupt");
    let log = dir.join("in.jsonl");
    let cur = dir.join("in.cursor");

    let mut raw = Vec::new();
    raw.extend_from_slice(b"{not-json}\n");
    raw.extend_from_slice(b"{\"id\":\"ok1\"}\n");
    raw.extend_from_slice(&[0xff, 0xfe, b'\n']);
    raw.extend_from_slice(b"{\"id\":\"ok2\"}\n");
    fs::write(&log, &raw).unwrap();

    let got = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    let ids: Vec<&str> = got
        .iter()
        .filter_map(|(_, v)| v.as_object()?.get("id")?.as_str())
        .collect();
    assert_eq!(ids, vec!["ok1", "ok2"]);
    assert_eq!(JsonlCursor::load(&cur).offset, raw.len() as u64);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tail_read_skips_oversized_line_and_delivers_next_event() {
    let dir = temp_dir("tail-oversized");
    let log = dir.join("bigline.jsonl");
    let cur = dir.join("bigline.cursor");

    // 1 MiB + 128 B without newline must hold cursor at 0 until newline arrives.
    let mut f = fs::File::create(&log).unwrap();
    let payload = "a".repeat(1024 * 1024 + 128);
    write!(f, r#"{{"id":"huge","pad":"{payload}"}}"#).unwrap();
    f.flush().unwrap();

    assert!(read_persistent_jsonl_unread(&log, &cur, "id", 0).is_empty());
    assert_eq!(JsonlCursor::load(&cur).offset, 0);

    // Once terminated by '\n' and followed by a valid line, skip huge line and deliver next event.
    writeln!(f).unwrap();
    writeln!(f, r#"{{"id":"after_huge","ok":true}}"#).unwrap();
    f.flush().unwrap();

    let got = read_persistent_jsonl_unread(&log, &cur, "id", 0);
    let ids: Vec<&str> = got
        .iter()
        .filter_map(|(_, v)| v.as_object()?.get("id")?.as_str())
        .collect();
    assert_eq!(ids, vec!["after_huge"]);
    assert_eq!(
        JsonlCursor::load(&cur).offset,
        fs::metadata(&log).unwrap().len()
    );

    let _ = fs::remove_dir_all(&dir);
}
