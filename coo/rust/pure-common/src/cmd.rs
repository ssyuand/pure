//! Zero-dependency bounded subprocess runner with `Stdio::null()` stdin,
//! non-deadlocking stdout/stderr pipe draining, and deadline kill+reap.

use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct CmdOutput {
    pub status: Option<ExitStatus>,
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Runs `program` with `args` under `cwd`, forcing `stdin` to `Stdio::null()`,
/// draining stdout/stderr on background threads to avoid pipe deadlocks, and
/// killing + reaping the child if `timeout` elapses.
///
/// On timeout, reader threads are intentionally detached rather than joined so
/// a surviving grandchild holding a pipe descriptor cannot block the caller.
pub fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<CmdOutput, std::io::Error> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn()?;
    let out_h = child.stdout.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = p.read_to_end(&mut buf);
            buf
        })
    });
    let err_h = child.stderr.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = p.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    };
    if timed_out {
        return Ok(CmdOutput {
            status,
            code: 124,
            stdout: Vec::new(),
            stderr: format!("timeout after {:.2}s", timeout.as_secs_f64()).into_bytes(),
            timed_out: true,
        });
    }
    let stdout = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    Ok(CmdOutput {
        status,
        code,
        stdout,
        stderr,
        timed_out: false,
    })
}
