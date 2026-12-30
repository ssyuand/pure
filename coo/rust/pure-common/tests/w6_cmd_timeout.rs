use pure_common::cmd::run_cmd_timeout;
use std::time::{Duration, Instant};

#[cfg(unix)]
#[test]
fn run_cmd_timeout_handles_duration_max_without_panicking() {
    let out = run_cmd_timeout("true", &[], None, Duration::MAX)
        .expect("Duration::MAX must not panic or fail spawning true");
    assert!(!out.timed_out, "fast command must not time out");
    assert_eq!(out.code, 0);
}

#[cfg(unix)]
#[test]
fn run_cmd_timeout_bounds_pipe_drain_when_grandchild_holds_stdio_after_exit() {
    let start = Instant::now();
    let out = run_cmd_timeout(
        "sh",
        &["-c", "(sleep 4) & exit 0"],
        None,
        Duration::from_millis(250),
    )
    .expect("spawn sh");
    let elapsed = start.elapsed();
    assert!(out.timed_out, "expected timed_out=true when grandchild holds pipes");
    assert_eq!(out.code, 124);
    assert!(
        elapsed < Duration::from_secs(2),
        "blocked draining grandchild pipes after child exited: {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn run_cmd_timeout_bounds_stderr_drain_when_only_stderr_held_after_exit() {
    let start = Instant::now();
    let out = run_cmd_timeout(
        "sh",
        &["-c", "printf hello; (sleep 4) >/dev/null & exit 0"],
        None,
        Duration::from_millis(250),
    )
    .expect("spawn sh");
    let elapsed = start.elapsed();
    assert!(out.timed_out, "expected timed_out=true when grandchild holds stderr");
    assert_eq!(out.code, 124);
    assert_eq!(out.stdout, b"hello");
    assert!(
        elapsed < Duration::from_secs(2),
        "blocked draining grandchild stderr after child exited: {elapsed:?}"
    );
}
