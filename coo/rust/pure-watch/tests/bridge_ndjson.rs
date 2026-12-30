use pure_watch::json::{self, JsonValue};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pure-watch")
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-watch-bridge-{label}-{}-{nanos}",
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

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    let content = format!("#!/usr/bin/env python3\n{body}");
    fs::write(&p, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

fn wait_for_lines(path: &Path, min_lines: usize, timeout: Duration) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = fs::read_to_string(path) {
            let lines: Vec<String> = raw
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(ToString::to_string)
                .collect();
            if lines.len() >= min_lines {
                return lines;
            }
        }
        if Instant::now() >= deadline {
            let actual = fs::read_to_string(path).unwrap_or_default();
            panic!(
                "timed out waiting for {min_lines} line(s) in {}; got:\n{actual}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn positive_two_batches_reuse_single_child_and_persist_conv_out_0600() {
    let dir = temp_dir("pos");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let events = dir.join("events.jsonl");
    let report = dir.join("report.jsonl");
    let conv_out = dir.join("conv.id");
    let pid_log = dir.join("pids.log");
    let recv_log = dir.join("recv.jsonl");

    let script = write_script(
        &dir,
        "fake_agy.py",
        r#"import json, os, sys
pid_log, recv_log = os.environ["TEST_PID_LOG"], os.environ["TEST_RECV_LOG"]
assert sys.argv[1:6] == ["--input-format", "stream-json", "--output-format", "stream-json", "--print="], sys.argv
with open(pid_log, "a") as f:
    f.write(f"{os.getpid()}\n")
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-persist-0001"}) + "\n")
sys.stdout.flush()
turn = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    turn += 1
    with open(recv_log, "a") as f:
        f.write(line + "\n")
    sys.stdout.write(json.dumps({"event": "step_update", "turn": turn}) + "\n")
    sys.stdout.write(json.dumps({
        "event": "result",
        "result": {
            "conversation_id": "conv-persist-0001",
            "status": "SUCCESS",
            "response": f"ack-{turn}",
            "duration_seconds": 0.01,
            "num_turns": turn,
        },
    }) + "\n")
    sys.stdout.flush()
"#,
    );

    append_line(
        &inbox,
        r#"{"id":"m1","author":"alice","content":"first batch"}"#,
    );

    let child = Command::new(bin())
        .env("TEST_PID_LOG", &pid_log)
        .env("TEST_RECV_LOG", &recv_log)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--conv-out",
            conv_out.to_str().unwrap(),
            "--max-turns",
            "2",
            "--interval",
            "0.05",
            "--coalesce",
            "0.05",
            "--coalesce-max",
            "0.15",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            report.to_str().unwrap(),
            "--events-file",
            events.to_str().unwrap(),
            "--no-mail",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pure-watch bridge");

    // Wait until turn 1 is received, then append batch 2.
    wait_for_lines(&recv_log, 1, Duration::from_secs(5));
    append_line(
        &inbox,
        r#"{"id":"m2","author":"bob","content":"second batch"}"#,
    );

    let out = child.wait_with_output().expect("wait bridge");
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    // Single persistent child process.
    let pids: Vec<String> = fs::read_to_string(&pid_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToString::to_string)
        .collect();
    assert_eq!(pids.len(), 1, "expected 1 child spawn, got {pids:?}");

    // 2 valid NDJSON user lines received.
    let received: Vec<String> = fs::read_to_string(&recv_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToString::to_string)
        .collect();
    assert_eq!(received.len(), 2, "expected 2 turns, got {received:?}");
    for (idx, needle) in ["first batch", "second batch"].iter().enumerate() {
        let parsed = json::parse(&received[idx]).expect("valid NDJSON line");
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.get("event").and_then(JsonValue::as_str), Some("user"));
        let msg = obj.get("message").and_then(JsonValue::as_object).unwrap();
        assert_eq!(msg.get("role").and_then(JsonValue::as_str), Some("user"));
        let content = msg.get("content").and_then(JsonValue::as_str).unwrap();
        assert!(
            content.contains(needle),
            "turn {} missing {needle:?}: {content}",
            idx + 1
        );
    }

    // conv-out persisted with mode 0600.
    let saved_conv = fs::read_to_string(&conv_out).expect("conv-out written");
    assert_eq!(saved_conv.trim(), "conv-persist-0001");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&conv_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "conv-out must be 0600, got {mode:o}");
    }

    // Cursor advanced past both messages (wait-event returns 124).
    let check = Command::new(bin())
        .args([
            "wait-event",
            "--timeout",
            "0.15",
            "--interval",
            "0.05",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            report.to_str().unwrap(),
            "--events-file",
            events.to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(124), "cursor should be caught up");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn coalescing_combines_rapid_inbox_messages_into_single_turn() {
    let dir = temp_dir("coalesce");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let recv_log = dir.join("recv.jsonl");

    let script = write_script(
        &dir,
        "fake_agy.py",
        r#"import json, os, sys
recv_log = os.environ["TEST_RECV_LOG"]
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-coalesce-01"}) + "\n")
sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    with open(recv_log, "a") as f:
        f.write(line + "\n")
    sys.stdout.write(json.dumps({
        "event": "result",
        "result": {"conversation_id": "conv-coalesce-01", "status": "SUCCESS", "response": "ok"},
    }) + "\n")
    sys.stdout.flush()
"#,
    );

    let child = Command::new(bin())
        .env("TEST_RECV_LOG", &recv_log)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--max-turns",
            "1",
            "--interval",
            "0.05",
            "--coalesce",
            "0.35",
            "--coalesce-max",
            "1.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    std::thread::sleep(Duration::from_millis(80));
    append_line(&inbox, r#"{"id":"c1","content":"rapid one"}"#);
    std::thread::sleep(Duration::from_millis(80));
    append_line(&inbox, r#"{"id":"c2","content":"rapid two"}"#);

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let received = fs::read_to_string(&recv_log).unwrap();
    let lines: Vec<&str> = received.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "expected 1 coalesced turn, got {lines:?}");
    let parsed = json::parse(lines[0]).unwrap();
    let content = parsed
        .as_object()
        .unwrap()
        .get("message")
        .and_then(JsonValue::as_object)
        .unwrap()
        .get("content")
        .and_then(JsonValue::as_str)
        .unwrap();
    assert!(content.contains("\"count\":2"), "got content: {content}");
    assert!(content.contains("rapid one"), "got content: {content}");
    assert!(content.contains("rapid two"), "got content: {content}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn crash_mid_batch_restarts_without_dropping_event_and_exits_nonzero_when_exhausted() {
    // Subcase A: crash on attempt 1, succeed on attempt 2 -> event delivered once, exit 0.
    let dir = temp_dir("crash-recover");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let attempts = dir.join("attempts.txt");
    let recv_log = dir.join("recv.jsonl");

    let script = write_script(
        &dir,
        "crash_once.py",
        r#"import json, os, sys
attempts_path, recv_log = os.environ["TEST_ATTEMPTS"], os.environ["TEST_RECV_LOG"]
n = 0
if os.path.exists(attempts_path):
    n = int(open(attempts_path).read().strip() or "0")
n += 1
with open(attempts_path, "w") as f:
    f.write(str(n))
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-crash-01"}) + "\n")
sys.stdout.flush()
line = sys.stdin.readline().strip()
if n == 1:
    sys.exit(1)
with open(recv_log, "a") as f:
    f.write(line + "\n")
sys.stdout.write(json.dumps({
    "event": "result",
    "result": {"conversation_id": "conv-crash-01", "status": "SUCCESS", "response": "recovered"},
}) + "\n")
sys.stdout.flush()
"#,
    );

    append_line(&inbox, r#"{"id":"x1","content":"must not drop"}"#);

    let out = Command::new(bin())
        .env("TEST_ATTEMPTS", &attempts)
        .env("TEST_RECV_LOG", &recv_log)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--max-turns",
            "1",
            "--max-restarts",
            "2",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected recovery exit 0, got {:?}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&attempts).unwrap().trim(), "2");
    let recv = fs::read_to_string(&recv_log).unwrap();
    assert!(recv.contains("must not drop"), "lost event on restart: {recv}");
    let _ = fs::remove_dir_all(&dir);

    // Subcase B: always crashes -> exhausts --max-restarts, exits non-zero, cursor NOT advanced.
    let dir2 = temp_dir("crash-exhaust");
    let inbox2 = dir2.join("discord.jsonl");
    let cursor2 = dir2.join("discord.cursor");
    let always_crash = write_script(
        &dir2,
        "always_crash.py",
        r#"import json, sys
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-dead-01"}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
sys.exit(2)
"#,
    );
    append_line(&inbox2, r#"{"id":"x2","content":"keep unread"}"#);

    let out2 = Command::new(bin())
        .args([
            "bridge",
            "--cmd",
            always_crash.to_str().unwrap(),
            "--max-turns",
            "1",
            "--max-restarts",
            "1",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox2.to_str().unwrap(),
            "--discord-cursor",
            cursor2.to_str().unwrap(),
            "--inbox",
            dir2.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir2.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    assert!(
        !out2.status.success(),
        "expected non-zero exit when restarts exhausted"
    );

    let check = Command::new(bin())
        .args([
            "wait-event",
            "--timeout",
            "0.5",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--discord-inbox",
            inbox2.to_str().unwrap(),
            "--discord-cursor",
            cursor2.to_str().unwrap(),
            "--inbox",
            dir2.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir2.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    assert!(check.status.success(), "unread event must survive crash");
    let preserved = String::from_utf8_lossy(&check.stdout);
    assert!(
        preserved.contains("keep unread"),
        "expected preserved event, got: {preserved}"
    );
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn error_result_logs_cleanly_and_continues_to_next_turn() {
    let dir = temp_dir("err-result");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let recv_log = dir.join("recv.jsonl");

    let script = write_script(
        &dir,
        "err_then_ok.py",
        r#"import json, os, sys
recv_log = os.environ["TEST_RECV_LOG"]
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-err-01"}) + "\n")
sys.stdout.flush()
turn = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    turn += 1
    with open(recv_log, "a") as f:
        f.write(line + "\n")
    if turn == 1:
        sys.stdout.write(json.dumps({
            "event": "result",
            "result": {"conversation_id": "conv-err-01", "status": "ERROR", "error": "synthetic boom"},
        }) + "\n")
    else:
        sys.stdout.write(json.dumps({
            "event": "result",
            "result": {"conversation_id": "conv-err-01", "status": "SUCCESS", "response": "ok"},
        }) + "\n")
    sys.stdout.flush()
"#,
    );

    append_line(&inbox, r#"{"id":"e1","content":"trigger error"}"#);

    let child = Command::new(bin())
        .env("TEST_RECV_LOG", &recv_log)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--max-turns",
            "2",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_lines(&recv_log, 1, Duration::from_secs(5));
    append_line(&inbox, r#"{"id":"e2","content":"after error"}"#);

    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "bridge should continue after ERROR result and exit 0, got {:?}\nstderr: {stderr}",
        out.status
    );
    assert!(
        stderr.contains("synthetic boom"),
        "expected ERROR message logged to stderr, got: {stderr}"
    );
    let recv = fs::read_to_string(&recv_log).unwrap();
    assert!(recv.contains("trigger error"));
    assert!(recv.contains("after error"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn turn_timeout_kills_hung_child_without_blocking_on_reader_join() {
    let dir = temp_dir("timeout");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let child_pid_file = dir.join("child.pid");

    let script = write_script(
        &dir,
        "hang_forever.py",
        r#"import json, os, subprocess, sys, time
pid_file = os.environ["TEST_CHILD_PID"]
with open(pid_file, "w") as f:
    f.write(str(os.getpid()))
# Spawn a grandchild holding stdout open (stderr detached) to prove bridge does not hang on reader join.
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(4.0)"], stderr=subprocess.DEVNULL)
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-hang-01"}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
time.sleep(30)
"#,
    );

    append_line(&inbox, r#"{"id":"h1","content":"hang turn"}"#);

    let t0 = Instant::now();
    let out = Command::new(bin())
        .env("TEST_CHILD_PID", &child_pid_file)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--max-turns",
            "1",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "0.4",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        !out.status.success(),
        "expected non-zero exit on turn timeout, got {:?}",
        out.status
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "turn timeout should return promptly without blocking on grandchild stdout; elapsed={elapsed:?}"
    );

    // Hung child must be killed and reaped (not alive / not zombie).
    #[cfg(target_os = "linux")]
    {
        if !child_pid_file.exists() {
            std::thread::sleep(Duration::from_millis(100));
        }
        let child_pid: i32 = fs::read_to_string(&child_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let proc_stat = PathBuf::from(format!("/proc/{child_pid}/stat"));
        if let Ok(stat_txt) = fs::read_to_string(&proc_stat) {
            let state = stat_txt
                .rfind(')')
                .and_then(|rp| stat_txt.get(rp + 2..rp + 3));
            assert_ne!(state, Some("Z"), "child {child_pid} left as zombie: {stat_txt}");
            panic!("child {child_pid} still alive after timeout: {stat_txt}");
        }
    }
    let _ = &child_pid_file;

    // Cursor must not advance past the timed-out batch.
    assert!(
        !cursor.exists(),
        "timed-out turn must not commit cursor before result"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_prints_args_and_preview_without_spawning_or_advancing_cursor() {
    let dir = temp_dir("dry-run");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let marker = dir.join("spawned.marker");

    append_line(&inbox, r#"{"id":"d1","content":"preview me"}"#);

    let out = Command::new(bin())
        .args([
            "bridge",
            "--dry-run",
            "--cmd",
            "/nonexistent/pure-watch-should-not-spawn",
            "--arg",
            marker.to_str().unwrap(),
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "dry-run failed: {:?}\nstderr: {stderr}",
        out.status
    );
    assert!(!marker.exists(), "dry-run must not spawn child");
    assert!(!cursor.exists(), "dry-run must not create/advance cursor");
    assert!(stdout.contains("--input-format"), "stdout: {stdout}");
    assert!(stdout.contains("stream-json"), "stdout: {stdout}");
    assert!(stdout.contains("--print="), "stdout: {stdout}");
    assert!(stdout.contains("preview me"), "stdout: {stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_validation_rejects_invalid_and_huge_turn_timeouts() {
    for bad in ["nan", "inf", "-1", "0", "86401", "1e20", "abc"] {
        let out = Command::new(bin())
            .args(["bridge", "--dry-run", "--turn-timeout", bad])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "expected --turn-timeout {bad} to be rejected, got stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            stderr.contains("turn-timeout"),
            "expected turn-timeout validation error for {bad}, got stderr={stderr}"
        );
    }
}

#[test]
fn arg_builder_uses_attached_print_equals_and_exact_ordering() {
    let dir = temp_dir("arg-builder");
    let out = Command::new(bin())
        .args([
            "bridge",
            "--dry-run",
            "--cmd",
            "fake-agy",
            "--conversation",
            "cid-42",
            "--model",
            "gemini-test",
            "--no-server",
            "--skip-permissions",
            "--arg",
            "--extra",
            "--arg",
            "val",
            "--discord-inbox",
            dir.join("discord.jsonl").to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dry-run failed: {:?}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = json::parse(&stdout).expect("dry-run stdout should be valid JSON");
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj.get("cmd").and_then(JsonValue::as_str), Some("fake-agy"));
    let args: Vec<&str> = obj
        .get("args")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        args,
        vec![
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--print=",
            "--conversation",
            "cid-42",
            "--model",
            "gemini-test",
            "--dangerously-skip-permissions",
            "--no-server",
            "--extra",
            "val",
        ]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn format_user_turn_ndjson_escapes_control_chars_and_utf8() {
    let mut raw = String::from("line1\nline2\r\t\"quoted\"\\slash\u{0000}\u{001f} 中文🚀");
    raw.push('\u{0008}');
    let line = pure_watch::bridge::format_user_turn_ndjson(&raw);
    assert!(line.ends_with('\n'), "must end with single newline");
    let body = line.strip_suffix('\n').unwrap();
    assert!(!body.contains('\n'), "must stay single-line NDJSON: {body:?}");
    assert!(!body.contains('\r'), "must escape CR: {body:?}");
    let parsed = json::parse(body).expect("escaped NDJSON must parse cleanly");
    let content = parsed
        .as_object()
        .unwrap()
        .get("message")
        .and_then(JsonValue::as_object)
        .unwrap()
        .get("content")
        .and_then(JsonValue::as_str)
        .unwrap();
    assert_eq!(content, raw);
}

#[test]
fn malformed_non_json_stdout_line_is_ignored_without_dropping_turn() {
    let dir = temp_dir("malformed-stdout");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let recv_log = dir.join("recv.jsonl");

    let script = write_script(
        &dir,
        "noisy_agy.py",
        r#"import json, os, sys
recv_log = os.environ["TEST_RECV_LOG"]
sys.stdout.write("WARN: stray non-json startup banner\n")
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-noisy-01"}) + "\n")
sys.stdout.flush()
line = sys.stdin.readline().strip()
with open(recv_log, "a") as f:
    f.write(line + "\n")
sys.stdout.write("{not valid json at all\n")
sys.stdout.write(json.dumps({"event": "result", "result": {"status": "SUCCESS", "response": "ok"}}) + "\n")
sys.stdout.flush()
"#,
    );

    append_line(&inbox, r#"{"id":"n1","content":"survive noise"}"#);

    let out = Command::new(bin())
        .env("TEST_RECV_LOG", &recv_log)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--max-turns",
            "1",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "expected exit 0, stderr: {stderr}");
    assert!(stderr.contains("non-JSON"), "expected non-JSON warning in stderr: {stderr}");
    let recv = fs::read_to_string(&recv_log).unwrap();
    assert!(recv.contains("survive noise"), "got recv: {recv}");
    assert!(cursor.exists(), "cursor must advance after valid result");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unsafe_conversation_id_rejected_and_restart_passes_and_refreshes_conv_out() {
    // 1) CLI --conversation rejects empty, leading '-' / '.', whitespace, and control chars.
    for bad in ["", "-evil", "--danger", ".hidden", "has space", "bad\nid", "bad/slash"] {
        let out = Command::new(bin())
            .args(["bridge", "--dry-run", "--conversation", bad, "--no-mail"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "expected --conversation {bad:?} to be rejected, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            stderr.contains("conversation"),
            "expected conversation validation error for {bad:?}, got stderr={stderr}"
        );
    }

    // 2) Child-emitted unsafe conversation_id is ignored (never written to conv-out, never passed on restart).
    let dir_bad = temp_dir("bad-child-conv");
    let inbox_bad = dir_bad.join("discord.jsonl");
    let conv_bad = dir_bad.join("conv.id");
    let argv_log_bad = dir_bad.join("argv.log");
    let attempts_bad = dir_bad.join("attempts.txt");

    let bad_script = write_script(
        &dir_bad,
        "bad_conv_agy.py",
        r#"import json, os, sys
argv_log, attempts_path = os.environ["TEST_ARGV_LOG"], os.environ["TEST_ATTEMPTS"]
with open(argv_log, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
n = int(open(attempts_path).read().strip() or "0") if os.path.exists(attempts_path) else 0
n += 1
with open(attempts_path, "w") as f:
    f.write(str(n))
bad_cid = "-evil-flag" if n == 1 else ".dot-evil"
sys.stdout.write(json.dumps({"event": "init", "conversation_id": bad_cid}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
if n == 1:
    sys.exit(1)
sys.stdout.write(json.dumps({"event": "result", "result": {"status": "SUCCESS"}}) + "\n")
sys.stdout.flush()
"#,
    );
    append_line(&inbox_bad, r#"{"id":"b1","content":"check bad conv"}"#);

    let out_bad = Command::new(bin())
        .env("TEST_ARGV_LOG", &argv_log_bad)
        .env("TEST_ATTEMPTS", &attempts_bad)
        .args([
            "bridge",
            "--cmd",
            bad_script.to_str().unwrap(),
            "--conv-out",
            conv_bad.to_str().unwrap(),
            "--max-turns",
            "1",
            "--max-restarts",
            "2",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox_bad.to_str().unwrap(),
            "--inbox",
            dir_bad.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir_bad.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    assert!(out_bad.status.success(), "stderr: {}", String::from_utf8_lossy(&out_bad.stderr));
    assert!(!conv_bad.exists(), "unsafe child conversation_id must never be persisted");
    let argv_lines = fs::read_to_string(&argv_log_bad).unwrap();
    assert!(!argv_lines.contains("--conversation"), "unsafe conversation_id must never be passed on restart: {argv_lines}");
    let _ = fs::remove_dir_all(&dir_bad);

    // 3) Valid conversation_id is passed as --conversation <id> on restart, and conv-out refreshes when new cid is emitted.
    let dir_ok = temp_dir("refresh-conv");
    let inbox_ok = dir_ok.join("discord.jsonl");
    let conv_ok = dir_ok.join("conv.id");
    let argv_log_ok = dir_ok.join("argv.log");
    let attempts_ok = dir_ok.join("attempts.txt");

    let ok_script = write_script(
        &dir_ok,
        "refresh_conv_agy.py",
        r#"import json, os, sys
argv_log, attempts_path = os.environ["TEST_ARGV_LOG"], os.environ["TEST_ATTEMPTS"]
with open(argv_log, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
n = int(open(attempts_path).read().strip() or "0") if os.path.exists(attempts_path) else 0
n += 1
with open(attempts_path, "w") as f:
    f.write(str(n))
cid = "conv_init_001" if n == 1 else "conv_rotated_002"
sys.stdout.write(json.dumps({"event": "init", "conversation_id": cid}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
if n == 1:
    sys.exit(1)
sys.stdout.write(json.dumps({"event": "result", "result": {"status": "SUCCESS"}}) + "\n")
sys.stdout.flush()
"#,
    );
    append_line(&inbox_ok, r#"{"id":"r1","content":"rotate conv"}"#);

    let out_ok = Command::new(bin())
        .env("TEST_ARGV_LOG", &argv_log_ok)
        .env("TEST_ATTEMPTS", &attempts_ok)
        .args([
            "bridge",
            "--cmd",
            ok_script.to_str().unwrap(),
            "--conv-out",
            conv_ok.to_str().unwrap(),
            "--max-turns",
            "1",
            "--max-restarts",
            "2",
            "--interval",
            "0.05",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox_ok.to_str().unwrap(),
            "--inbox",
            dir_ok.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir_ok.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .output()
        .unwrap();
    assert!(out_ok.status.success(), "stderr: {}", String::from_utf8_lossy(&out_ok.stderr));
    let argvs: Vec<String> = fs::read_to_string(&argv_log_ok)
        .unwrap()
        .lines()
        .map(ToString::to_string)
        .collect();
    assert_eq!(argvs.len(), 2, "expected 2 spawns, got {argvs:?}");
    assert!(
        argvs[1].contains("\"--conversation\", \"conv_init_001\""),
        "restart must resume discovered conversation_id: {}",
        argvs[1]
    );
    assert_eq!(
        fs::read_to_string(&conv_ok).unwrap().trim(),
        "conv_rotated_002",
        "conv-out must refresh when restarted child emits a new conversation_id"
    );
    let _ = fs::remove_dir_all(&dir_ok);
}

#[test]
#[cfg(unix)]
fn sigterm_shuts_down_gracefully_with_large_interval_without_zombie() {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGTERM: i32 = 15;

    let dir = temp_dir("sigterm");
    let inbox = dir.join("discord.jsonl");
    let cursor = dir.join("discord.cursor");
    let child_pid_file = dir.join("child.pid");
    let recv_log = dir.join("recv.jsonl");

    let script = write_script(
        &dir,
        "idle_agy.py",
        r#"import json, os, sys
with open(os.environ["TEST_CHILD_PID"], "w") as f:
    f.write(str(os.getpid()))
sys.stdout.write(json.dumps({"event": "init", "conversation_id": "conv-sig-01"}) + "\n")
sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    with open(os.environ["TEST_RECV_LOG"], "a") as f:
        f.write(line + "\n")
    sys.stdout.write(json.dumps({"event": "result", "result": {"status": "SUCCESS"}}) + "\n")
    sys.stdout.flush()
"#,
    );

    append_line(&inbox, r#"{"id":"s1","content":"turn before sigterm"}"#);

    let bridge = Command::new(bin())
        .env("TEST_CHILD_PID", &child_pid_file)
        .env("TEST_RECV_LOG", &recv_log)
        .args([
            "bridge",
            "--cmd",
            script.to_str().unwrap(),
            "--interval",
            "10",
            "--coalesce",
            "0.0",
            "--turn-timeout",
            "5",
            "--discord-inbox",
            inbox.to_str().unwrap(),
            "--discord-cursor",
            cursor.to_str().unwrap(),
            "--inbox",
            dir.join("rep.jsonl").to_str().unwrap(),
            "--events-file",
            dir.join("ev.jsonl").to_str().unwrap(),
            "--no-mail",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for turn 1 to complete so bridge is now sleeping in wait_for_event_staged with --interval 10.
    wait_for_lines(&recv_log, 1, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(120));

    let bridge_pid = bridge.id() as i32;
    let t0 = Instant::now();
    assert_eq!(unsafe { kill(bridge_pid, SIGTERM) }, 0);
    let out = bridge.wait_with_output().unwrap();
    let elapsed = t0.elapsed();

    assert!(
        out.status.success(),
        "expected graceful exit 0 on SIGTERM, got {:?}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "SIGTERM should interrupt 10s interval sleep promptly; elapsed={elapsed:?}"
    );

    #[cfg(target_os = "linux")]
    {
        let child_pid: i32 = fs::read_to_string(&child_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let proc_stat = PathBuf::from(format!("/proc/{child_pid}/stat"));
        if let Ok(stat_txt) = fs::read_to_string(&proc_stat) {
            let state = stat_txt
                .rfind(')')
                .and_then(|rp| stat_txt.get(rp + 2..rp + 3));
            assert_ne!(state, Some("Z"), "child {child_pid} left as zombie: {stat_txt}");
            panic!("child {child_pid} still alive after SIGTERM: {stat_txt}");
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_validation_rejects_out_of_bounds_interval_and_coalesce_flags() {
    for (flag, bad_vals) in [
        ("--interval", ["nan", "inf", "0.01", "-1", "86401"]),
        ("--coalesce", ["nan", "inf", "-0.1", "86401", "1e20"]),
        ("--coalesce-max", ["nan", "inf", "-0.1", "86401", "1e20"]),
    ] {
        for bad in bad_vals {
            let out = Command::new(bin())
                .args(["bridge", "--dry-run", flag, bad, "--no-mail"])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "expected {flag} {bad} to be rejected, stdout={}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(
                stderr.contains(flag),
                "expected {flag} validation error for {bad}, got stderr={stderr}"
            );
        }
    }
}
