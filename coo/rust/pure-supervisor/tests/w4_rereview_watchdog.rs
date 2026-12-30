use pure_supervisor::{read_cooldown_ts, try_claim_auto_arm_cooldown};
use std::fs;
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
        "pure-supervisor-w4r-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn read_cooldown_ts_and_try_claim_refuse_fifo_without_blocking() {
    use std::os::unix::fs::MetadataExt;

    let dir = temp_dir("fifo-cd");
    let fifo = dir.join("last-auto-arm.ts");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(status.success());

    let uid = pure_common::fs::current_euid();
    let gid = fs::metadata(&dir).unwrap().gid();

    let (tx1, rx1) = mpsc::channel();
    let f1 = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx1.send(read_cooldown_ts(&f1));
    });
    let ts = rx1
        .recv_timeout(Duration::from_secs(2))
        .expect("read_cooldown_ts blocked on FIFO");

    let (tx2, rx2) = mpsc::channel();
    let f2 = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx2.send(try_claim_auto_arm_cooldown(&f2, 1_700_000_000, 45, Some((uid, gid))));
    });
    let claim_res = rx2
        .recv_timeout(Duration::from_secs(2))
        .expect("try_claim_auto_arm_cooldown blocked on FIFO");
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(ts, 0, "read_cooldown_ts must fail closed (0) on FIFO");
    assert!(claim_res.is_err(), "owned cooldown claim must refuse FIFO");
}

#[test]
fn chief_watchdog_hardens_root_read_double_dash_and_now_flag() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/chief-watchdog.rs"),
    )
    .expect("read chief-watchdog.rs");

    assert!(
        src.contains("read_file_nofollow_owned(&cd_file"),
        "chief-watchdog must use read_file_nofollow_owned when reading cooldown as root"
    );

    let run_as_start = src.find("fn run_as_user(").expect("run_as_user exists");
    let run_as_end = src[run_as_start..].find("fn run_systemctl_sys(").expect("end of run_as_user");
    let run_as_body = &src[run_as_start..run_as_start + run_as_end];
    assert!(
        run_as_body.contains("build_run_as_user_env_args("),
        "run_as_user must build env args via build_run_as_user_env_args"
    );
    assert!(
        !run_as_body.contains("args.push(\"--\");"),
        "run_as_user must not append '--' after env NAME=VALUE assignments"
    );

    assert!(
        src.contains("\"--now\" => { if let Some(v) = args.get(i + 1) { claim_now = Some(match v.parse::<i64>()"),
        "--now parse failure must return exit code 2"
    );
}
