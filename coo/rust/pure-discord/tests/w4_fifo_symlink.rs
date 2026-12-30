use pure_discord::daemon::{InboxRecord, append_inbox_record};
use pure_discord::lock::FileLock;
use pure_discord::quick_cmd::{LedgerRead, load_tasks_ledger, render_alerts_at};
use pure_discord::store::append_event_jsonl_bounded;
use pure_fsm::{CHAT_STATE_VERSION, ChatState, TransitionEvent};
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-w4-{label}-{}-{nanos}",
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

fn sample_event() -> TransitionEvent {
    TransitionEvent {
        version: CHAT_STATE_VERSION,
        seq: 1,
        event_id: "ev-w4".to_string(),
        from: ChatState::Idle,
        to: ChatState::Working,
        reason: "w4_test".to_string(),
        ts: 1_700_000_000.0,
        message_id: "msg-w4".to_string(),
        task_op: None,
        task_id: String::new(),
        task_state: None,
    }
}

fn sample_inbox() -> InboxRecord {
    InboxRecord {
        id: "m-w4".to_string(),
        ts: "2026-12-30T00:00:00Z".to_string(),
        author: "owner".to_string(),
        content: "hello".to_string(),
        images: Vec::new(),
        audio: Vec::new(),
        files: Vec::new(),
    }
}

fn run_with_timeout<T: Send + 'static>(
    label: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("{label} blocked instead of returning promptly"))
}

#[cfg(unix)]
#[test]
fn quick_cmd_reads_refuse_fifo_without_blocking() {
    let dir = temp_dir("fifo-read");
    let ledger_fifo = dir.join("tasks.jsonl");
    let patrol_fifo = dir.join("patrol-state.json");
    mkfifo(&ledger_fifo);
    mkfifo(&patrol_fifo);

    let ledger_c = ledger_fifo.clone();
    let ledger_res = run_with_timeout("load_tasks_ledger(fifo)", move || {
        load_tasks_ledger(&ledger_c)
    });
    let patrol_c = patrol_fifo.clone();
    let ledger_empty = dir.join("absent.jsonl");
    let patrol_out = run_with_timeout("render_alerts_at(fifo)", move || {
        render_alerts_at(&patrol_c, &ledger_empty, 1_700_000_000.0)
    });
    let _ = fs::remove_dir_all(&dir);

    assert!(
        matches!(ledger_res, LedgerRead::Error(_)),
        "expected FIFO ledger refusal, got {ledger_res:?}"
    );
    assert!(
        patrol_out.contains("讀取狀態失敗"),
        "expected FIFO patrol refusal, got {patrol_out}"
    );
}

#[cfg(unix)]
#[test]
fn quick_cmd_reads_refuse_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("sym-read");
    let real_ledger = dir.join("real-tasks.jsonl");
    fs::write(&real_ledger, "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"x\",\"status\":\"open\"}\n").unwrap();
    let sym_ledger = dir.join("tasks.jsonl");
    symlink(&real_ledger, &sym_ledger).unwrap();

    let real_patrol = dir.join("real-patrol.json");
    fs::write(&real_patrol, "{\"sig\":\"abc\",\"ts\":1700000000}\n").unwrap();
    let sym_patrol = dir.join("patrol-state.json");
    symlink(&real_patrol, &sym_patrol).unwrap();

    let ledger_res = load_tasks_ledger(&sym_ledger);
    let patrol_out = render_alerts_at(&sym_patrol, &dir.join("absent.jsonl"), 1_700_000_000.0);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        matches!(ledger_res, LedgerRead::Error(_)),
        "expected symlink ledger refusal, got {ledger_res:?}"
    );
    assert!(
        patrol_out.contains("讀取狀態失敗"),
        "expected symlink patrol refusal, got {patrol_out}"
    );
}

#[cfg(unix)]
#[test]
fn lock_and_append_paths_refuse_symlinks_without_clobbering_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("lock-append-sym");
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    // FileLock symlink refusal
    let target_for_lock = dir.join("state.json");
    let lock_link = dir.join("state.json.lock");
    symlink(&decoy, &lock_link).unwrap();
    let lock_res = FileLock::acquire(&target_for_lock);

    // append_event_jsonl_bounded symlink refusal
    let ev_link = dir.join("events.jsonl");
    symlink(&decoy, &ev_link).unwrap();
    let ev_res = append_event_jsonl_bounded(&ev_link, &sample_event(), 10, 20, 4096);

    // append_inbox_record symlink refusal
    let inbox_link = dir.join("inbox.jsonl");
    symlink(&decoy, &inbox_link).unwrap();
    let inbox_res = append_inbox_record(&inbox_link, &sample_inbox());

    let body = fs::read_to_string(&decoy).unwrap();
    let mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&dir);

    assert!(lock_res.is_err(), "FileLock must refuse symlink lockfile");
    assert!(ev_res.is_err(), "append_event_jsonl_bounded must refuse symlink");
    assert!(inbox_res.is_err(), "append_inbox_record must refuse symlink");
    assert_eq!(body, "untouched", "decoy must not be modified");
    assert_eq!(mode, 0o644, "decoy permissions must not change");
}
