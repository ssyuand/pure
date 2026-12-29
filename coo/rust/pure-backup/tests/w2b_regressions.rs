use pure_backup::sqlite::SqliteApi;
use pure_backup::{run_backup, run_restore};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-backup-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn run_backup_surfaces_last_status_json_write_error() {
    let sq = SqliteApi::load().expect("libsqlite3 required for backup test");
    let dir = temp_dir("status-err");
    let ag = dir.join("ag");
    let asst = dir.join("assistant");
    let dest = dir.join("backups");
    let conv_id = "test-conv-w2b";
    fs::create_dir_all(ag.join("conversations")).unwrap();
    fs::create_dir_all(ag.join("brain").join(conv_id).join(".system_generated/logs")).unwrap();
    fs::create_dir_all(&asst).unwrap();
    fs::create_dir_all(dest.join("last_status.json")).unwrap();
    fs::write(
        ag.join("brain")
            .join(conv_id)
            .join(".system_generated/logs/transcript.jsonl"),
        "{}\n",
    )
    .unwrap();
    fs::write(asst.join("MEMORY.md"), "mem").unwrap();
    sq.exec_sql(
        &ag.join("conversations").join(format!("{conv_id}.db")),
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t(v) VALUES('x');",
    )
    .unwrap();
    sq.exec_sql(
        &ag.join("conversation_summaries.db"),
        "PRAGMA journal_mode=WAL; CREATE TABLE s(k TEXT, v TEXT); INSERT INTO s VALUES('a','b');",
    )
    .unwrap();

    let no_cfg = dir.join("no-remote-cfg");
    let res = run_backup(conv_id, &dest, &ag, &asst, true, None, &no_cfg);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        res.is_err(),
        "run_backup must surface last_status.json write failure instead of swallowing it"
    );
}

#[test]
fn run_restore_moves_sidecars_brain_and_assistant_without_swallowing_rename_errors() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .expect("read pure-backup/src/lib.rs");
    let start = src.find("pub fn run_restore(").expect("run_restore exists");
    let end = src[start..].find("pub fn show_status_json(").expect("end of run_restore");
    let body = &src[start..start + end];
    assert!(
        !body.contains("let _ = fs::rename("),
        "run_restore must propagate fs::rename errors instead of swallowing them"
    );

    let sq = SqliteApi::load().expect("libsqlite3 required for restore test");
    let dir = temp_dir("restore-sidecars");
    let ag = dir.join("ag");
    let asst = dir.join("assistant");
    let dest = dir.join("backups");
    let conv_id = "test-conv-rst";
    fs::create_dir_all(ag.join("conversations")).unwrap();
    fs::create_dir_all(ag.join("brain").join(conv_id).join(".system_generated/logs")).unwrap();
    fs::create_dir_all(&asst).unwrap();
    fs::write(
        ag.join("brain")
            .join(conv_id)
            .join(".system_generated/logs/transcript.jsonl"),
        "{}\n",
    )
    .unwrap();
    fs::write(asst.join("MEMORY.md"), "new-mem").unwrap();
    sq.exec_sql(
        &ag.join("conversations").join(format!("{conv_id}.db")),
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t(v) VALUES('new');",
    )
    .unwrap();
    sq.exec_sql(
        &ag.join("conversation_summaries.db"),
        "PRAGMA journal_mode=WAL; CREATE TABLE s(k TEXT, v TEXT); INSERT INTO s VALUES('a','new');",
    )
    .unwrap();

    let no_cfg = dir.join("no-remote-cfg");
    run_backup(conv_id, &dest, &ag, &asst, true, None, &no_cfg).unwrap();

    let alt_root = dir.join("alt");
    let dst_db = alt_root
        .join(".gemini/antigravity-cli/conversations")
        .join(format!("{conv_id}.db"));
    let dst_brain = alt_root.join(".gemini/antigravity-cli/brain").join(conv_id);
    let dst_asst = alt_root.join(".local/state/assistant");
    fs::create_dir_all(dst_db.parent().unwrap()).unwrap();
    fs::create_dir_all(&dst_brain).unwrap();
    fs::create_dir_all(&dst_asst).unwrap();
    fs::write(&dst_db, b"old-db").unwrap();
    fs::write(format!("{}-wal", dst_db.display()), b"old-wal").unwrap();
    fs::write(format!("{}-shm", dst_db.display()), b"old-shm").unwrap();
    fs::write(dst_brain.join("old.txt"), b"old-brain").unwrap();
    fs::write(dst_asst.join("MEMORY.md"), b"old-mem").unwrap();

    run_restore("latest", &dest, Some(&alt_root), false).expect("offline restore should succeed");
    let wal_bak = PathBuf::from(format!("{}-wal.pre-restore", dst_db.display())).exists();
    let shm_bak = PathBuf::from(format!("{}-shm.pre-restore", dst_db.display())).exists();
    let brain_bak = dst_brain.with_file_name(format!("{conv_id}.pre-restore")).exists();
    let asst_bak = dst_asst.with_file_name("assistant.pre-restore").exists();
    let _ = fs::remove_dir_all(&dir);

    assert!(wal_bak && shm_bak && brain_bak && asst_bak);
}
