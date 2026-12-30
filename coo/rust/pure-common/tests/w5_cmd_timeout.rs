use pure_common::cmd::run_cmd_timeout;
use std::time::{Duration, Instant};

#[cfg(unix)]
#[test]
fn run_cmd_timeout_kills_and_reaps_slow_command() {
    let start = Instant::now();
    let out = run_cmd_timeout("sh", &["-c", "sleep 10"], None, Duration::from_millis(250))
        .expect("spawn sh");
    let elapsed = start.elapsed();
    assert!(out.timed_out, "expected timed_out=true, got {out:?}");
    assert_eq!(out.code, 124);
    assert!(
        elapsed < Duration::from_secs(3),
        "timeout did not return promptly: {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn run_cmd_timeout_does_not_block_on_grandchild_pipes() {
    let start = Instant::now();
    let out = run_cmd_timeout(
        "sh",
        &["-c", "sleep 5 & sleep 10"],
        None,
        Duration::from_millis(250),
    )
    .expect("spawn sh");
    let elapsed = start.elapsed();
    assert!(out.timed_out, "expected timed_out=true");
    assert!(
        elapsed < Duration::from_secs(3),
        "blocked on grandchild pipes: {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn run_cmd_timeout_nulls_stdin() {
    let out = run_cmd_timeout("sh", &["-c", "cat"], None, Duration::from_secs(2))
        .expect("spawn cat");
    assert!(!out.timed_out);
    assert_eq!(out.code, 0);
    assert!(out.stdout.is_empty(), "stdin must be /dev/null");
}

#[cfg(unix)]
#[test]
fn run_cmd_timeout_captures_large_stdout_and_stderr_without_deadlock() {
    let out = run_cmd_timeout(
        "sh",
        &[
            "-c",
            "dd if=/dev/zero bs=1024 count=200 2>/dev/null; (dd if=/dev/zero bs=1024 count=200 2>/dev/null) >&2",
        ],
        None,
        Duration::from_secs(5),
    )
    .expect("spawn dd");
    assert!(!out.timed_out);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout.len(), 200 * 1024);
    assert_eq!(out.stderr.len(), 200 * 1024);
}
