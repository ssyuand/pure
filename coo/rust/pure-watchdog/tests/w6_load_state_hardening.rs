use pure_watchdog::{MAX_STATE_BYTES, load_state, run_check};
use std::fs::{self, File};
use std::io::Write;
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
        "pure-watchdog-w6-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn load_state_refuses_fifo_symlink_dir_and_oversize_without_blocking() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("state-hard");

    // Valid baseline
    let valid = dir.join("state.json");
    let sample = "{\"targets\":{\"svc\":{\"state\":\"HEALTHY\"}},\"bridges\":{}}\n";
    fs::write(&valid, sample).unwrap();
    let (ts, bs) = load_state(&valid);
    assert!(ts.contains_key("svc"));
    assert!(bs.is_empty());

    // Direct leaf symlink refused by load_state (run_check resolves symlinks before calling load_state)
    let link = dir.join("state-link.json");
    symlink(&valid, &link).unwrap();
    let (ts_l, bs_l) = load_state(&link);
    assert!(ts_l.is_empty() && bs_l.is_empty());

    // Directory refused
    let subdir = dir.join("state-dir");
    fs::create_dir_all(&subdir).unwrap();
    let (ts_d, bs_d) = load_state(&subdir);
    assert!(ts_d.is_empty() && bs_d.is_empty());

    // FIFO refused without blocking in both load_state and run_check(dry_run=true)
    let fifo = dir.join("state-fifo.json");
    let st = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(st.success());
    let (tx, rx) = mpsc::channel();
    let fifo_c = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(load_state(&fifo_c));
    });
    let (ts_f, bs_f) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("load_state blocked on FIFO");
    assert!(ts_f.is_empty() && bs_f.is_empty());

    let cfg = dir.join("wd.json");
    fs::write(&cfg, "{\"defaults\":{},\"targets\":[]}").unwrap();
    let (tx2, rx2) = mpsc::channel();
    let cfg_c = cfg.clone();
    let fifo_c2 = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx2.send(run_check(&cfg_c, &fifo_c2, true));
    });
    let wd_res = rx2
        .recv_timeout(Duration::from_secs(2))
        .expect("run_check blocked on FIFO state");
    assert!(wd_res.is_ok());

    // Oversize file (> 1 MiB) rejected without loading full body
    let big = dir.join("state-big.json");
    let mut f = File::create(&big).unwrap();
    let prefix = "{\"targets\":{\"svc\":{\"state\":\"HEALTHY\"}},\"pad\":\"";
    let suffix = "\"}";
    f.write_all(prefix.as_bytes()).unwrap();
    let pad_len = MAX_STATE_BYTES + 16 - prefix.len() - suffix.len();
    let chunk = vec![b'x'; 4096];
    let mut rem = pad_len;
    while rem > 0 {
        let n = rem.min(chunk.len());
        f.write_all(&chunk[..n]).unwrap();
        rem -= n;
    }
    f.write_all(suffix.as_bytes()).unwrap();
    drop(f);
    let (ts_b, bs_b) = load_state(&big);
    assert!(ts_b.is_empty() && bs_b.is_empty(), "oversize state must be refused");

    let _ = fs::remove_dir_all(&dir);
}
