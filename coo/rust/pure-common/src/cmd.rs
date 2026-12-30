//! Zero-dependency bounded subprocess runner with `Stdio::null()` stdin,
//! non-deadlocking stdout/stderr pipe draining, and deadline kill+reap.

use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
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
/// Uses `Instant::now().checked_add(timeout)` so oversized durations such as
/// `Duration::MAX` do not panic; when overflow occurs, the command runs without
/// a wall-clock deadline. Errors from `child.try_wait()` are propagated after
/// best-effort kill/wait cleanup.
///
/// On timeout (either waiting for exit or draining pipes held open by surviving
/// grandchildren after exit), reader threads are intentionally detached rather
/// than joined so a surviving grandchild holding a pipe descriptor cannot block
/// the caller.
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
    let out_rx = child.stdout.take().map(|mut p| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = p.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    });
    let err_rx = child.stderr.take().map(|mut p| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = p.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    });
    let deadline = Instant::now().checked_add(timeout);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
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
    let drain = |rx_opt: Option<mpsc::Receiver<Vec<u8>>>| -> Result<Vec<u8>, ()> {
        let Some(rx) = rx_opt else {
            return Ok(Vec::new());
        };
        match deadline {
            None => Ok(rx.recv().unwrap_or_default()),
            Some(d) => {
                let rem = d.saturating_duration_since(Instant::now());
                match rx.recv_timeout(rem) {
                    Ok(buf) => Ok(buf),
                    Err(mpsc::RecvTimeoutError::Timeout) => Err(()),
                    Err(mpsc::RecvTimeoutError::Disconnected) => Ok(Vec::new()),
                }
            }
        }
    };
    let Ok(stdout) = drain(out_rx) else {
        return Ok(CmdOutput {
            status,
            code: 124,
            stdout: Vec::new(),
            stderr: format!("timeout after {:.2}s", timeout.as_secs_f64()).into_bytes(),
            timed_out: true,
        });
    };
    let Ok(stderr) = drain(err_rx) else {
        return Ok(CmdOutput {
            status,
            code: 124,
            stdout,
            stderr: format!("timeout after {:.2}s", timeout.as_secs_f64()).into_bytes(),
            timed_out: true,
        });
    };
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    Ok(CmdOutput {
        status,
        code,
        stdout,
        stderr,
        timed_out: false,
    })
}
