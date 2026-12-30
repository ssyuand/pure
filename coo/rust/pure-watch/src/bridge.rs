//! Persistent headless `agy` NDJSON bridge subcommand (`pure-watch bridge`).
//!
//! Drives a single long-lived `agy --input-format stream-json --output-format stream-json --print=`
//! process over stdin/stdout NDJSON, eliminating per-turn LLM `pure-watch` re-arming gaps.

use crate::json::{self, JsonValue, push_json_str};
use crate::{WatchConfig, peek_unread_events, wait_for_event_staged};
use pure_common::fs::write_atomic_0600;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::c_int;

#[cfg(unix)]
const SIGINT: c_int = 2;
#[cfg(unix)]
const SIGTERM: c_int = 15;

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_stop_signal(_sig: c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        let _ = signal(SIGTERM, handle_stop_signal);
        let _ = signal(SIGINT, handle_stop_signal);
    }
}

/// Configuration for `pure-watch bridge`.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub watch: WatchConfig,
    pub cmd: String,
    pub extra_args: Vec<String>,
    pub conversation: Option<String>,
    pub model: Option<String>,
    pub no_server: bool,
    pub skip_permissions: bool,
    pub turn_timeout_s: f64,
    pub max_turns: usize,
    pub max_restarts: usize,
    pub conv_out: Option<PathBuf>,
    pub dry_run: bool,
}

impl BridgeConfig {
    pub fn from_env() -> Self {
        let mut watch = WatchConfig::from_env();
        watch.interval_s = 0.15;
        Self {
            watch,
            cmd: "agy".to_string(),
            extra_args: Vec::new(),
            conversation: None,
            model: None,
            no_server: false,
            skip_permissions: false,
            turn_timeout_s: 300.0,
            max_turns: 0,
            max_restarts: 3,
            conv_out: None,
            dry_run: false,
        }
    }
}

/// Builds the child argv for the persistent stream-json session.
/// Note: `--print=` MUST use an attached `=`, never space-separated `--print ""`.
pub fn build_child_args(cfg: &BridgeConfig, resume_conv: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--input-format".to_string(),
        "stream-json".to_string(),
        "--output-format".to_string(),
        "stream-json".to_string(),
        "--print=".to_string(),
    ];
    let conv = cfg.conversation.as_deref().or(resume_conv);
    if let Some(cid) = conv.filter(|s| is_safe_conv_id(s)) {
        args.push("--conversation".to_string());
        args.push(cid.to_string());
    }
    if let Some(model) = cfg.model.as_deref().filter(|s| !s.is_empty()) {
        args.push("--model".to_string());
        args.push(model.to_string());
    }
    if cfg.skip_permissions {
        args.push("--dangerously-skip-permissions".to_string());
    }
    if cfg.no_server {
        args.push("--no-server".to_string());
    }
    args.extend(cfg.extra_args.iter().cloned());
    args
}

/// Formats a single event batch into one compact NDJSON `user` input line.
pub fn format_user_turn_ndjson(content: &str) -> String {
    let mut out = String::with_capacity(content.len() + 64);
    out.push_str(r#"{"event":"user","message":{"role":"user","content":"#);
    push_json_str(&mut out, content);
    out.push_str("}}\n");
    out
}

/// Formats the `--dry-run` preview JSON without spawning a child or touching cursors.
pub fn format_dry_run_json(cfg: &BridgeConfig, preview: &[String]) -> String {
    let args = build_child_args(cfg, None);
    let mut out = String::with_capacity(256);
    out.push_str(r#"{"cmd":"#);
    push_json_str(&mut out, &cfg.cmd);
    out.push_str(r#","args":["#);
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, a);
    }
    out.push_str(r#"],"unread_preview":["#);
    for (i, item) in preview.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, item);
    }
    out.push_str("]}");
    out
}

/// Validates a conversation ID for safe CLI argument passing and file persistence.
/// Rejects empty strings, leading `-` or `.` (option/path injection), whitespace, and control chars.
pub fn is_safe_conv_id(cid: &str) -> bool {
    let bytes = cid.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    cid.len() <= 256
        && (first.is_ascii_alphanumeric() || first == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

enum ChildLine {
    Line(String),
    Eof,
    Err(String),
}

enum TurnOutcome {
    Success,
    ErrorResult(String),
    ChildClosed(String),
    Timeout,
    Stopped,
}

struct BridgeChild {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<ChildLine>,
}

impl BridgeChild {
    fn spawn(cmd: &str, args: &[String]) -> Result<Self, String> {
        let mut child = Command::new(cmd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed to spawn '{cmd}': {e}"))?;

        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "child stdout pipe unavailable".to_string())?;
        let (tx, rx) = mpsc::channel();

        // Dedicated reader thread prevents stdout pipe deadlock; intentionally detached
        // so timeout/shutdown never blocks if a grandchild keeps stdout open.
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(ChildLine::Eof);
                        break;
                    }
                    Ok(_) => {
                        let owned = std::mem::take(&mut line);
                        if tx.send(ChildLine::Line(owned)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(ChildLine::Err(err.to_string()));
                        break;
                    }
                }
            }
        });

        Ok(Self { child, stdin, rx })
    }

    fn send_and_wait_result(
        &mut self,
        ndjson_line: &str,
        turn_timeout: Duration,
        conv_out: Option<&PathBuf>,
        discovered_conv: &mut Option<String>,
        persisted_conv: &mut Option<String>,
    ) -> TurnOutcome {
        let Some(stdin) = self.stdin.as_mut() else {
            return TurnOutcome::ChildClosed("child stdin already closed".to_string());
        };
        if let Err(err) = stdin
            .write_all(ndjson_line.as_bytes())
            .and_then(|()| stdin.flush())
        {
            return TurnOutcome::ChildClosed(format!("stdin write failed: {err}"));
        }

        let deadline = Instant::now() + turn_timeout;
        loop {
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                return TurnOutcome::Stopped;
            }
            let now = Instant::now();
            if now >= deadline {
                return TurnOutcome::Timeout;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(100));
            match self.rx.recv_timeout(wait) {
                Ok(ChildLine::Line(raw)) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(val) = json::parse(trimmed) else {
                        eprintln!("[pure-watch bridge] ignoring non-JSON stdout line");
                        continue;
                    };
                    let Some(obj) = val.as_object() else {
                        continue;
                    };
                    let ev = obj
                        .get("event")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    match ev {
                        "init" => {
                            if let Some(cid) =
                                obj.get("conversation_id").and_then(JsonValue::as_str)
                            {
                                maybe_record_conv_id(cid, conv_out, discovered_conv, persisted_conv);
                            }
                        }
                        "result" => {
                            let res_obj = obj.get("result").and_then(JsonValue::as_object);
                            if let Some(cid) = res_obj
                                .and_then(|o| o.get("conversation_id"))
                                .and_then(JsonValue::as_str)
                            {
                                maybe_record_conv_id(cid, conv_out, discovered_conv, persisted_conv);
                            }
                            let status = res_obj
                                .and_then(|o| o.get("status"))
                                .and_then(JsonValue::as_str)
                                .unwrap_or("");
                            if status.eq_ignore_ascii_case("ERROR") {
                                let err_msg = res_obj
                                    .and_then(|o| o.get("error"))
                                    .and_then(JsonValue::as_str)
                                    .unwrap_or(trimmed);
                                return TurnOutcome::ErrorResult(err_msg.to_string());
                            }
                            return TurnOutcome::Success;
                        }
                        _ => {}
                    }
                }
                Ok(ChildLine::Eof) => {
                    return TurnOutcome::ChildClosed("child closed stdout (EOF)".to_string());
                }
                Ok(ChildLine::Err(err)) => {
                    return TurnOutcome::ChildClosed(format!("child stdout error: {err}"));
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return TurnOutcome::ChildClosed("child reader disconnected".to_string());
                }
            }
        }
    }

    fn kill_and_reap(mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn shutdown_graceful(mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_millis(800);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(25));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }
}

fn maybe_record_conv_id(
    cid: &str,
    conv_out: Option<&PathBuf>,
    discovered_conv: &mut Option<String>,
    persisted_conv: &mut Option<String>,
) {
    if !is_safe_conv_id(cid) {
        eprintln!("[pure-watch bridge] ignoring unsafe conversation_id from child");
        return;
    }
    *discovered_conv = Some(cid.to_string());
    if let Some(path) = conv_out
        && persisted_conv.as_deref() != Some(cid)
    {
        match write_atomic_0600(path, format!("{cid}\n").as_bytes()) {
            Ok(()) => *persisted_conv = Some(cid.to_string()),
            Err(err) => eprintln!(
                "[pure-watch bridge] failed writing conv-out {}: {err}",
                path.display()
            ),
        }
    }
}

fn sleep_interruptible(dur: Duration) {
    let deadline = Instant::now() + dur;
    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep(deadline.saturating_duration_since(now).min(Duration::from_millis(50)));
    }
}

fn restart_backoff(attempt: usize) -> Duration {
    let shift = attempt.min(5) as u32;
    let ms = (200u64.saturating_mul(1u64 << shift)).min(5000);
    Duration::from_millis(ms)
}

/// Runs `pure-watch bridge`, returning the process `ExitCode`.
pub fn run_bridge(cfg: &BridgeConfig) -> ExitCode {
    if cfg.dry_run {
        let preview = peek_unread_events(&cfg.watch);
        println!("{}", format_dry_run_json(cfg, &preview));
        return ExitCode::SUCCESS;
    }

    install_signal_handlers();

    let turn_timeout = Duration::from_secs_f64(cfg.turn_timeout_s);
    let mut child: Option<BridgeChild> = None;
    let mut discovered_conv: Option<String> = None;
    let mut persisted_conv: Option<String> = None;
    let mut completed_turns: usize = 0;
    let mut restarts: usize = 0;

    let exit_code = loop {
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            break ExitCode::SUCCESS;
        }

        let Some(staged) = wait_for_event_staged(&cfg.watch, None, Some(&STOP_REQUESTED)) else {
            break ExitCode::SUCCESS;
        };
        let ndjson_line = format_user_turn_ndjson(&staged.payload);

        let turn_result = loop {
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                break TurnOutcome::Stopped;
            }
            if child.is_none() {
                let args = build_child_args(cfg, discovered_conv.as_deref());
                match BridgeChild::spawn(&cfg.cmd, &args) {
                    Ok(c) => child = Some(c),
                    Err(err) => {
                        eprintln!("[pure-watch bridge] {err}");
                        if restarts >= cfg.max_restarts {
                            break TurnOutcome::ChildClosed(err);
                        }
                        let backoff = restart_backoff(restarts);
                        restarts += 1;
                        sleep_interruptible(backoff);
                        continue;
                    }
                }
            }

            let active = child.as_mut().expect("child spawned");
            let outcome = active.send_and_wait_result(
                &ndjson_line,
                turn_timeout,
                cfg.conv_out.as_ref(),
                &mut discovered_conv,
                &mut persisted_conv,
            );
            match outcome {
                TurnOutcome::ChildClosed(reason) => {
                    eprintln!("[pure-watch bridge] {reason}");
                    if let Some(dead) = child.take() {
                        dead.kill_and_reap();
                    }
                    if restarts >= cfg.max_restarts {
                        eprintln!(
                            "[pure-watch bridge] max restarts ({}) exhausted; leaving unread event uncommitted",
                            cfg.max_restarts
                        );
                        break TurnOutcome::ChildClosed(reason);
                    }
                    let backoff = restart_backoff(restarts);
                    restarts += 1;
                    eprintln!(
                        "[pure-watch bridge] restarting child (attempt {}/{}) after {}ms",
                        restarts,
                        cfg.max_restarts,
                        backoff.as_millis()
                    );
                    sleep_interruptible(backoff);
                }
                other => break other,
            }
        };

        match turn_result {
            TurnOutcome::Success => {
                restarts = 0;
                staged.commit();
                completed_turns += 1;
            }
            TurnOutcome::ErrorResult(err_msg) => {
                eprintln!("[pure-watch bridge] turn ERROR result: {err_msg}");
                restarts = 0;
                staged.commit();
                completed_turns += 1;
            }
            TurnOutcome::Timeout => {
                eprintln!(
                    "[pure-watch bridge] turn timed out after {}s; killing child and leaving unread event uncommitted",
                    cfg.turn_timeout_s
                );
                if let Some(hung) = child.take() {
                    hung.kill_and_reap();
                }
                break ExitCode::from(124);
            }
            TurnOutcome::ChildClosed(_) => {
                break ExitCode::from(1);
            }
            TurnOutcome::Stopped => {
                break ExitCode::SUCCESS;
            }
        }

        if cfg.max_turns > 0 && completed_turns >= cfg.max_turns {
            break ExitCode::SUCCESS;
        }
    };

    if let Some(live) = child.take() {
        live.shutdown_graceful();
    }
    exit_code
}
