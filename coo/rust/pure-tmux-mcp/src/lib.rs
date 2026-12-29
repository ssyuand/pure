//! Zero-dependency MCP JSON-RPC 2.0 stdio server for native tmux control (`tmux-mcp.py` parity).

pub use pure_common::json;

use json::{JsonValue, push_json_str};
use std::collections::BTreeMap;
use std::env;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const PROTECTED_CMDS: &[&str] = &["agy", "agy-safe", "claude", "codex"];

fn run_cmd_timeout(program: &str, args: &[&str], timeout_s: f64) -> (i32, String, String) {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let rc = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                1
            };
            return (rc, String::new(), e.to_string());
        }
    };
    let out_h = child.stdout.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let err_h = child.stderr.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.5));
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
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    if timed_out {
        return (124, String::new(), format!("command timed out: {}", args.join(" ")));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    (status.and_then(|s| s.code()).unwrap_or(-1), out_s, err_s)
}

fn run_tmux(args: &[&str], timeout_s: f64) -> (i32, String, String) {
    run_cmd_timeout("tmux", args, timeout_s)
}

fn engine_path() -> String {
    if let Ok(ov) = env::var("PURE_TMUX_ENGINE")
        && !ov.trim().is_empty()
    {
        return ov;
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let rs_bin = PathBuf::from(&home).join(".local/bin/pure-engine");
    if rs_bin.is_file() {
        return rs_bin.to_string_lossy().into_owned();
    }
    PathBuf::from(home)
        .join(".config/debian/tmux-ai-engine.py")
        .to_string_lossy()
        .into_owned()
}

fn run_engine(args: &[&str], timeout_s: f64) -> (i32, String, String) {
    let eng = engine_path();
    if eng.ends_with(".py") {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push(eng.as_str());
        full.extend_from_slice(args);
        run_cmd_timeout("python3", &full, timeout_s)
    } else {
        run_cmd_timeout(&eng, args, timeout_s)
    }
}

pub fn current_pane_id() -> String {
    env::var("TMUX_PANE").unwrap_or_default().trim().to_string()
}

#[derive(Debug, Clone)]
pub struct PaneInfo {
    pub session: String,
    pub window_index: String,
    pub window_name: String,
    pub pane_index: String,
    pub pane_id: String,
    pub command: String,
    pub cwd: String,
}

impl PaneInfo {
    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        let fields = [
            ("session", self.session.as_str()),
            ("window_index", self.window_index.as_str()),
            ("window_name", self.window_name.as_str()),
            ("pane_index", self.pane_index.as_str()),
            ("pane_id", self.pane_id.as_str()),
            ("command", self.command.as_str()),
            ("cwd", self.cwd.as_str()),
        ];
        for (i, (k, v)) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, k);
            out.push(':');
            push_json_str(&mut out, v);
        }
        out.push('}');
        out
    }
}

pub fn is_protected_pane(pane: &PaneInfo, current_pane: &str) -> bool {
    if !current_pane.is_empty() && pane.pane_id == current_pane {
        return true;
    }
    PROTECTED_CMDS.contains(&pane.command.as_str())
}

pub fn check_kill_guard(panes: &[PaneInfo], current_pane: &str, force: bool) -> Result<(), String> {
    if panes
        .iter()
        .any(|p| p.session == "assistant" && p.window_index == "1")
    {
        return Err("REFUSED: Chief Page 1 (assistant:1) is permanent and cannot be closed.".to_string());
    }
    let protected: Vec<String> = panes
        .iter()
        .filter(|p| is_protected_pane(p, current_pane))
        .map(|p| format!("{}({})", p.pane_id, p.command))
        .collect();
    if !protected.is_empty() && !force {
        return Err(format!(
            "blocked: target contains protected agent pane(s): {}. Pass force=true only if the user explicitly asked to kill it.",
            protected.join(", ")
        ));
    }
    Ok(())
}

fn json_err(msg: &str) -> String {
    let mut out = String::from("{\"error\":");
    push_json_str(&mut out, msg);
    out.push('}');
    out
}

fn json_str_val(v: &str) -> String {
    let mut out = String::new();
    push_json_str(&mut out, v);
    out
}

fn get_str<'a>(args: &'a BTreeMap<String, JsonValue>, key: &str) -> &'a str {
    args.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("")
}

fn get_bool(args: &BTreeMap<String, JsonValue>, key: &str, default: bool) -> bool {
    args.get(key).and_then(JsonValue::as_bool).unwrap_or(default)
}

fn get_i64(args: &BTreeMap<String, JsonValue>, key: &str, default: i64) -> i64 {
    args.get(key)
        .and_then(JsonValue::as_f64)
        .map(|n| n as i64)
        .unwrap_or(default)
}

fn inspect_pane(target: &str) -> Result<PaneInfo, String> {
    let (rc, out, err) = run_tmux(
        &[
            "display-message",
            "-p",
            "-t",
            target,
            "#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_id}\t#{pane_current_command}\t#{pane_current_path}",
        ],
        10.0,
    );
    if rc != 0 {
        let e = err.trim();
        return Err(if e.is_empty() {
            format!("target not found: {target}")
        } else {
            e.to_string()
        });
    }
    let parts: Vec<&str> = out.trim_end_matches('\n').split('\t').collect();
    if parts.len() < 7 {
        return Err(format!("unexpected tmux output for target {target}: {out}"));
    }
    Ok(PaneInfo {
        session: parts[0].to_string(),
        window_index: parts[1].to_string(),
        window_name: parts[2].to_string(),
        pane_index: parts[3].to_string(),
        pane_id: parts[4].to_string(),
        command: parts[5].to_string(),
        cwd: parts[6].to_string(),
    })
}

fn list_target_panes(target: &str, kind: &str) -> Result<Vec<PaneInfo>, String> {
    if kind == "pane" {
        return Ok(vec![inspect_pane(target)?]);
    }
    let (rc, out, err) = run_tmux(
        &[
            "list-panes",
            "-t",
            target,
            "-F",
            "#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_id}\t#{pane_current_command}\t#{pane_current_path}",
        ],
        10.0,
    );
    if rc != 0 {
        let e = err.trim();
        return Err(if e.is_empty() {
            format!("window not found: {target}")
        } else {
            e.to_string()
        });
    }
    let mut panes = Vec::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 7 {
            panes.push(PaneInfo {
                session: parts[0].to_string(),
                window_index: parts[1].to_string(),
                window_name: parts[2].to_string(),
                pane_index: parts[3].to_string(),
                pane_id: parts[4].to_string(),
                command: parts[5].to_string(),
                cwd: parts[6].to_string(),
            });
        }
    }
    Ok(panes)
}

fn tool_status(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let sess = get_str(args, "session");
    let fmt = "#{session_name}\t#{session_attached}\t#{window_index}\t#{window_name}\t#{window_active}\t#{pane_index}\t#{pane_id}\t#{pane_active}\t#{pane_current_command}\t#{pane_current_path}";
    let (rc, out, err) = if sess.is_empty() {
        run_tmux(&["list-panes", "-a", "-F", fmt], 10.0)
    } else {
        run_tmux(&["list-panes", "-s", "-t", sess, "-F", fmt], 10.0)
    };
    if rc != 0 {
        let e = err.trim();
        return (
            json_err(if e.is_empty() { "failed to list tmux panes" } else { e }),
            true,
        );
    }
    let mut panes_json = Vec::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 10 || parts[0] == "chief-popup" {
            continue;
        }
        let wi: i64 = parts[2].parse().unwrap_or(0);
        let pi: i64 = parts[5].parse().unwrap_or(0);
        let target = format!("{}:{wi}.{pi}", parts[0]);
        panes_json.push(format!(
            "{{\"session\":{},\"attached\":{},\"window_index\":{wi},\"window_name\":{},\"window_active\":{},\"pane_index\":{pi},\"pane_id\":{},\"pane_active\":{},\"command\":{},\"cwd\":{},\"target\":{}}}",
            json_str_val(parts[0]),
            parts[1] != "0",
            json_str_val(parts[3]),
            parts[4] == "1",
            json_str_val(parts[6]),
            parts[7] == "1",
            json_str_val(parts[8]),
            json_str_val(parts[9]),
            json_str_val(&target),
        ));
    }
    let cur = current_pane_id();
    let cur_j = if cur.is_empty() {
        "null".to_string()
    } else {
        json_str_val(&cur)
    };
    (
        format!("{{\"current_pane\":{cur_j},\"panes\":[{}]}}", panes_json.join(",")),
        false,
    )
}

fn tool_capture(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    let lines = get_i64(args, "lines", 100).clamp(1, 2000);
    let info = match inspect_pane(target) {
        Ok(p) => p,
        Err(e) => return (json_err(&e), true),
    };
    let start = format!("-{lines}");
    let (rc, out, err) = run_tmux(&["capture-pane", "-p", "-J", "-t", target, "-S", &start], 10.0);
    if rc != 0 {
        let e = err.trim();
        return (
            json_err(if e.is_empty() { "failed to capture pane" } else { e }),
            true,
        );
    }
    (
        format!(
            "{{\"pane\":{},\"lines\":{lines},\"content\":{}}}",
            info.to_json(),
            json_str_val(&out)
        ),
        false,
    )
}

fn tool_send(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    let Some(keys_val) = args.get("keys") else {
        return (json_err("keys is required"), true);
    };
    let keys = match keys_val {
        JsonValue::String(s) => s.clone(),
        JsonValue::Null => return (json_err("keys is required"), true),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => format!("{n}"),
        _ => String::new(),
    };
    let literal = get_bool(args, "literal", true);
    let enter = get_bool(args, "enter", literal);
    let allow_agent = get_bool(args, "allow_agent_pane", false);

    let info = match inspect_pane(target) {
        Ok(p) => p,
        Err(e) => return (json_err(&e), true),
    };
    if is_protected_pane(&info, &current_pane_id()) && !allow_agent {
        return (
            json_err(&format!(
                "blocked: target pane {} ({}:{}.{}) is running protected agent '{}'. Pass allow_agent_pane=true only if explicitly intended.",
                info.pane_id, info.session, info.window_index, info.pane_index, info.command
            )),
            true,
        );
    }
    if !keys.is_empty() {
        let mut s_args = vec!["send-keys", "-t", info.pane_id.as_str()];
        if literal {
            s_args.push("-l");
        }
        s_args.push("--");
        s_args.push(keys.as_str());
        let (rc, _, err) = run_tmux(&s_args, 10.0);
        if rc != 0 {
            let e = err.trim();
            return (
                json_err(if e.is_empty() { "send-keys failed" } else { e }),
                true,
            );
        }
    }
    if enter {
        let (rc, _, err) = run_tmux(&["send-keys", "-t", info.pane_id.as_str(), "Enter"], 10.0);
        if rc != 0 {
            let e = err.trim();
            return (
                json_err(if e.is_empty() { "failed to send Enter" } else { e }),
                true,
            );
        }
    }
    (
        format!(
            "{{\"sent\":true,\"pane\":{},\"literal\":{literal},\"enter\":{enter}}}",
            info.to_json()
        ),
        false,
    )
}

fn tool_new_window(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let session = get_str(args, "session");
    let name = get_str(args, "name");
    let cwd = get_str(args, "cwd");
    let command = get_str(args, "command");
    let focus = get_bool(args, "focus", false);
    let keep_open = get_bool(args, "keep_open", true);

    let sess_t = format!("{session}:");
    let wrapped = if keep_open {
        format!("{command}; exec bash -l")
    } else {
        command.to_string()
    };
    let mut targs = vec!["new-window", "-P", "-F", "#{session_name}\t#{window_index}\t#{window_name}\t#{pane_id}"];
    if !focus {
        targs.push("-d");
    }
    if !session.is_empty() {
        targs.extend(["-t", sess_t.as_str()]);
    }
    if !name.is_empty() {
        targs.extend(["-n", name]);
    }
    if !cwd.is_empty() {
        targs.extend(["-c", cwd]);
    }
    if !command.is_empty() {
        targs.extend(["bash", "-lc", wrapped.as_str()]);
    }
    let (rc, out, err) = run_tmux(&targs, 10.0);
    if rc != 0 {
        let e = err.trim();
        return (
            json_err(if e.is_empty() { "failed to create window" } else { e }),
            true,
        );
    }
    let parts: Vec<&str> = out.trim().split('\t').collect();
    let wi = parts.get(1).and_then(|s| s.parse::<i64>().ok()).map_or("null".to_string(), |n| n.to_string());
    let wn = parts.get(2).copied().unwrap_or(name);
    let pid = parts.get(3).map_or("null".to_string(), |s| json_str_val(s));
    (
        format!(
            "{{\"session\":{},\"window_index\":{wi},\"window_name\":{},\"pane_id\":{pid}}}",
            json_str_val(parts.first().copied().unwrap_or(session)),
            json_str_val(wn)
        ),
        false,
    )
}

fn tool_split_pane(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    let direction = {
        let d = get_str(args, "direction");
        if d.is_empty() {
            "horizontal".to_string()
        } else {
            d.to_ascii_lowercase()
        }
    };
    if direction != "horizontal" && direction != "vertical" {
        return (json_err("direction must be 'horizontal' or 'vertical'"), true);
    }
    let cwd = get_str(args, "cwd");
    let command = get_str(args, "command");
    let focus = get_bool(args, "focus", false);
    let keep_open = get_bool(args, "keep_open", true);
    let wrapped = if keep_open {
        format!("{command}; exec bash -l")
    } else {
        command.to_string()
    };

    let mut targs = vec![
        "split-window",
        if direction == "horizontal" { "-h" } else { "-v" },
        "-P",
        "-F",
        "#{session_name}\t#{window_index}\t#{pane_index}\t#{pane_id}",
    ];
    if !focus {
        targs.push("-d");
    }
    if !target.is_empty() {
        targs.extend(["-t", target]);
    }
    if !cwd.is_empty() {
        targs.extend(["-c", cwd]);
    }
    if !command.is_empty() {
        targs.extend(["bash", "-lc", wrapped.as_str()]);
    }
    let (rc, out, err) = run_tmux(&targs, 10.0);
    if rc != 0 {
        let e = err.trim();
        return (
            json_err(if e.is_empty() { "failed to split pane" } else { e }),
            true,
        );
    }
    let parts: Vec<&str> = out.trim().split('\t').collect();
    let s = parts.first().map_or("null".to_string(), |v| json_str_val(v));
    let wi = parts.get(1).and_then(|v| v.parse::<i64>().ok()).map_or("null".to_string(), |n| n.to_string());
    let pi = parts.get(2).and_then(|v| v.parse::<i64>().ok()).map_or("null".to_string(), |n| n.to_string());
    let pid = parts.get(3).map_or("null".to_string(), |v| json_str_val(v));
    (
        format!("{{\"session\":{s},\"window_index\":{wi},\"pane_index\":{pi},\"pane_id\":{pid}}}"),
        false,
    )
}

fn tool_switch(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    let (rc, _, err) = run_tmux(&["switch-client", "-t", target], 10.0);
    if rc != 0 {
        let (rc2, _, err2) = run_tmux(&["select-window", "-t", target], 10.0);
        if rc2 != 0 {
            let msg = if !err.trim().is_empty() {
                err.trim()
            } else if !err2.trim().is_empty() {
                err2.trim()
            } else {
                "failed to switch"
            };
            return (json_err(msg), true);
        }
    }
    (format!("{{\"switched\":true,\"target\":{}}}", json_str_val(target)), false)
}

fn tool_kill(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    let kind = {
        let k = get_str(args, "kind");
        if k.is_empty() {
            "pane".to_string()
        } else {
            k.to_ascii_lowercase()
        }
    };
    let force = get_bool(args, "force", false);
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    if kind != "pane" && kind != "window" {
        return (json_err("kind must be 'pane' or 'window'"), true);
    }
    let panes = match list_target_panes(target, &kind) {
        Ok(p) => p,
        Err(e) => return (json_err(&e), true),
    };
    if let Err(msg) = check_kill_guard(&panes, &current_pane_id(), force) {
        return (json_err(&msg), true);
    }
    let cmd = if kind == "pane" { "kill-pane" } else { "kill-window" };
    let (rc, _, err) = run_tmux(&[cmd, "-t", target], 10.0);
    if rc != 0 {
        let e = err.trim();
        return (json_err(if e.is_empty() { "kill failed" } else { e }), true);
    }
    (
        format!(
            "{{\"killed\":true,\"kind\":{},\"target\":{}}}",
            json_str_val(&kind),
            json_str_val(target)
        ),
        false,
    )
}

fn pass_json_or_output(out: &str) -> String {
    let trimmed = out.trim();
    if json::parse(trimmed).is_ok() {
        trimmed.to_string()
    } else {
        format!("{{\"output\":{}}}", json_str_val(out))
    }
}

fn tool_inspect(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let sess = get_str(args, "session");
    let default_lines = if sess.is_empty() { 25 } else { 60 };
    let lines = get_i64(args, "lines", default_lines).clamp(1, 2000).to_string();
    let mut cmd = vec!["inspect"];
    if !sess.is_empty() {
        cmd.push(sess);
    }
    cmd.extend(["--lines", lines.as_str(), "--json"]);
    let (rc, out, err) = run_engine(&cmd, 10.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else if !out.trim().is_empty() { out.trim() } else { "inspect failed" };
        return (json_err(msg), true);
    }
    (pass_json_or_output(&out), false)
}

fn tool_read(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    let lines = get_i64(args, "lines", 200).clamp(1, 2000);
    let lines_s = lines.to_string();
    let (rc, out, err) = run_engine(&["read", target, lines_s.as_str()], 10.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "read failed" };
        return (json_err(msg), true);
    }
    (
        format!(
            "{{\"target\":{},\"lines\":{lines},\"content\":{}}}",
            json_str_val(target),
            json_str_val(&out)
        ),
        false,
    )
}

fn tool_audit(_args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let (rc, out, err) = run_engine(&["audit", "--json"], 10.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "audit failed" };
        return (json_err(msg), true);
    }
    (pass_json_or_output(&out), false)
}

fn tool_dispatch(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let session = get_str(args, "session");
    let window = get_str(args, "window");
    let directory = get_str(args, "directory");
    let cli = get_str(args, "cli");
    let prompt = args.get("prompt").and_then(JsonValue::as_str).unwrap_or("");
    if session.is_empty() || window.is_empty() || directory.is_empty() || cli.is_empty() {
        return (json_err("session, window, directory, and cli are required"), true);
    }
    let mut cmd = vec!["dispatch", session, window, directory, cli];
    if !prompt.is_empty() {
        cmd.push(prompt);
    }
    let (rc, out, err) = run_engine(&cmd, 10.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "dispatch failed" };
        return (json_err(msg), true);
    }
    (pass_json_or_output(&out), false)
}

fn tool_dismiss(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    let (rc, out, err) = run_engine(&["dismiss", target], 10.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "dismiss failed" };
        return (format!("{{\"error\":{},\"code\":{rc}}}", json_str_val(msg)), true);
    }
    (pass_json_or_output(&out), false)
}

fn tool_fleet(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let remote = get_bool(args, "remote", false);
    let mut cmd = vec!["fleet", "--json"];
    if remote {
        cmd.push("--remote");
    }
    let (rc, out, err) = run_engine(&cmd, 12.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "fleet failed" };
        return (json_err(msg), true);
    }
    (pass_json_or_output(&out), false)
}

fn tool_toast(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let message = get_str(args, "message");
    if message.is_empty() {
        return (json_err("message is required"), true);
    }
    let dur = get_i64(args, "duration_ms", 3500).clamp(500, 15000);
    let dur_s = dur.to_string();
    let (rc, _, err) = run_engine(&["toast", message, dur_s.as_str()], 5.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "toast failed" };
        return (json_err(msg), true);
    }
    (
        format!("{{\"ok\":true,\"message\":{},\"duration_ms\":{dur}}}", json_str_val(message)),
        false,
    )
}

fn tool_chief_notify(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let summary = get_str(args, "summary");
    if summary.is_empty() {
        return (json_err("summary is required"), true);
    }
    let dur = get_i64(args, "duration_ms", 3500).clamp(500, 15000);
    let dur_s = dur.to_string();
    let (rc, _, err) = run_engine(&["chief-notify", summary, dur_s.as_str()], 5.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "chief-notify failed" };
        return (json_err(msg), true);
    }
    (
        format!("{{\"ok\":true,\"summary\":{},\"duration_ms\":{dur}}}", json_str_val(summary)),
        false,
    )
}

fn tool_verify(args: &BTreeMap<String, JsonValue>) -> (String, bool) {
    let target = get_str(args, "target");
    if target.is_empty() {
        return (json_err("target is required"), true);
    }
    let as_json = get_bool(args, "as_json", false);
    let mut cmd = vec!["verify", target];
    if as_json {
        cmd.push("--json");
    }
    let (rc, out, err) = run_engine(&cmd, 12.0);
    if rc != 0 {
        let msg = if !err.trim().is_empty() { err.trim() } else { "verify failed" };
        return (json_err(msg), true);
    }
    if as_json {
        (pass_json_or_output(&out), false)
    } else {
        (
            format!("{{\"ok\":true,\"target\":{},\"output\":{}}}", json_str_val(target), json_str_val(&out)),
            false,
        )
    }
}

pub const TOOLS_JSON: &str = r#"[
  {"name":"tmux_status","description":"List tmux sessions, windows, and panes with current commands, working directories, and active flags.","inputSchema":{"type":"object","properties":{"session":{"type":"string","description":"Optional session name to filter by (omit to list all sessions)."}}}},
  {"name":"tmux_capture","description":"Capture recent terminal output from a tmux pane (e.g. 'hermes:2.1', 'hermes:shell', or '%29').","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"tmux target pane or window (e.g. 'hermes:shell', 'hermes:2.1', '%29')."},"lines":{"type":"integer","description":"Number of scrollback lines to capture (default 100, max 2000)."}},"required":["target"]}},
  {"name":"tmux_send","description":"Send a command or keystrokes to a tmux pane. Blocks sending to active agent panes (agy/claude/codex) by default.","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target pane (e.g. 'hermes:shell' or '%29')."},"keys":{"type":"string","description":"Text or tmux key name (e.g. 'git status' or 'C-c')."},"literal":{"type":"boolean","description":"Send keys literally (default true). Set false for special keys like 'C-c'."},"enter":{"type":"boolean","description":"Press Enter after sending keys (default true when literal=true, false otherwise)."},"allow_agent_pane":{"type":"boolean","description":"Override safety guard for agent panes (default false)."}},"required":["target","keys"]}},
  {"name":"tmux_new_window","description":"Create a new tmux window in a session, optionally running a command.","inputSchema":{"type":"object","properties":{"session":{"type":"string","description":"Target session name (optional if inside tmux)."},"name":{"type":"string","description":"Window name."},"cwd":{"type":"string","description":"Starting directory."},"command":{"type":"string","description":"Optional command to run inside the new window."},"focus":{"type":"boolean","description":"Switch focus to the new window (default false)."},"keep_open":{"type":"boolean","description":"Keep bash open after command finishes (default true)."}}}},
  {"name":"tmux_split_pane","description":"Split a tmux pane horizontally (side-by-side) or vertically (top/bottom).","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target pane to split (optional)."},"direction":{"type":"string","enum":["horizontal","vertical"],"description":"Split direction: horizontal (side-by-side) or vertical (top/bottom)."},"cwd":{"type":"string","description":"Starting directory."},"command":{"type":"string","description":"Optional command to run in the new pane."},"focus":{"type":"boolean","description":"Focus the new pane (default false)."},"keep_open":{"type":"boolean","description":"Keep bash open after command finishes (default true)."}}}},
  {"name":"tmux_switch","description":"Switch the active tmux client to a target session, window, or pane.","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target session/window/pane (e.g. 'janenut' or 'hermes:2')."}},"required":["target"]}},
  {"name":"tmux_kill","description":"Kill a tmux pane or window. Blocks killing panes running agy/claude/codex unless force=true.","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target pane or window."},"kind":{"type":"string","enum":["pane","window"],"description":"Kill pane or window (default pane)."},"force":{"type":"boolean","description":"Override safety guard for agent panes (default false)."}},"required":["target"]}},
  {"name":"tmux_inspect","description":"Inspect all non-chief-popup sessions/windows/panes (or a single session) with AI status, elapsed time, and cleaned latest lines.","inputSchema":{"type":"object","properties":{"session":{"type":"string","description":"Optional session name to inspect (omit for all sessions)."},"lines":{"type":"integer","description":"Substantive lines per pane (default 25 globally, 60 when session is specified; max 2000)."}}}},
  {"name":"tmux_read","description":"Deep-read scrollback history of a single tmux pane with joined wrapped lines and compressed blank lines.","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target pane (e.g. 'assistant:1.1', 'livepilot:1.1', or '%33')."},"lines":{"type":"integer","description":"Scrollback depth (default 200, max 2000)."}},"required":["target"]}},
  {"name":"tmux_audit","description":"Proactively audit all non-chief-popup tmux panes for WAITING, ERROR, DONE, and STALLED (>5m) conditions.","inputSchema":{"type":"object","properties":{}}},
  {"name":"tmux_dispatch","description":"Dispatch a new worker window into a tmux session (auto-creates session if missing) running agy/claude/codex/gemini/shell.","inputSchema":{"type":"object","properties":{"session":{"type":"string","description":"Target session name (e.g. 'assistant', 'livepilot', 'janenut')."},"window":{"type":"string","description":"New window name."},"directory":{"type":"string","description":"Working directory path."},"cli":{"type":"string","enum":["agy","claude","codex","gemini","shell"],"description":"Worker CLI to launch."},"prompt":{"type":"string","description":"Initial prompt or shell command."}},"required":["session","window","directory","cli","prompt"]}},
  {"name":"tmux_dismiss","description":"Dismiss (close) a finished worker window. Refuses to close Chief of Staff (assistant:1).","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target window or pane to dismiss (e.g. 'assistant:2')."}},"required":["target"]}},
  {"name":"tmux_fleet","description":"Full local/remote fleet assessment: tmux audit, 6 local git repos, 5 local services, root disk, and optional read-only remote reachability + netlog summary.","inputSchema":{"type":"object","properties":{"remote":{"type":"boolean","description":"Include concurrent read-only remote host reachability probes and netlog 1-line status (default false)."}}}},
  {"name":"tmux_toast","description":"Display a clean Catppuccin top-bar notification banner (tmux display-message) for key updates.","inputSchema":{"type":"object","properties":{"message":{"type":"string","description":"Short notification message (e.g. '✦ 任務已完成')."},"duration_ms":{"type":"integer","description":"Display duration in milliseconds (default 3500, 500..15000)."}},"required":["message"]}},
  {"name":"tmux_chief_notify","description":"Send a centered top-bar Chief notification AND light the persistent '● Chief' unread lamp when the user is viewing another window.","inputSchema":{"type":"object","properties":{"summary":{"type":"string","description":"Concise 1-line summary (e.g. 'livepilot P0-P4 已完成部署')."},"duration_ms":{"type":"integer","description":"Toast display duration in milliseconds (default 3500, 500..15000)."}},"required":["summary"]}},
  {"name":"tmux_verify","description":"One-click worker verification gate: pane status, git branch/unpushed/status/diff-stat/recent commits, latest inbox report, and last 12 cleaned output lines.","inputSchema":{"type":"object","properties":{"target":{"type":"string","description":"Target pane or window (e.g. 'livepilot:1.1', 'system:tmux', or '%45')."},"as_json":{"type":"boolean","description":"Return structured JSON payload instead of concise plain text report (default false)."}},"required":["target"]}}
]"#;

fn id_to_json(id: Option<&JsonValue>) -> String {
    match id {
        None | Some(JsonValue::Null) => "null".to_string(),
        Some(JsonValue::Number(n)) => {
            if n.fract() == 0.0 && n.abs() < (i64::MAX as f64) {
                format!("{}", *n as i64)
            } else {
                format!("{n}")
            }
        }
        Some(JsonValue::String(s)) => json_str_val(s),
        Some(JsonValue::Bool(b)) => b.to_string(),
        _ => "null".to_string(),
    }
}

pub fn handle_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = match json::parse(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32700,\"message\":{}}}}}",
                json_str_val(&format!("Parse error: {}", e.message))
            ));
        }
    };
    let obj = val.as_object()?;
    let method = obj.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let id_opt = obj.get("id");
    let id_j = id_to_json(id_opt);
    let empty_map = BTreeMap::new();
    let params = obj.get("params").and_then(JsonValue::as_object).unwrap_or(&empty_map);

    match method {
        "initialize" => {
            let proto = params
                .get("protocolVersion")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("2024-11-05");
            Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_j},\"result\":{{\"protocolVersion\":{},\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"tmux\",\"version\":\"2.0.0\"}}}}}}",
                json_str_val(proto)
            ))
        }
        "notifications/initialized" => None,
        "ping" => id_opt.map(|_| format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_j},\"result\":{{}}}}")),
        "tools/list" => {
            let compact: String = TOOLS_JSON.lines().map(str::trim).collect();
            Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_j},\"result\":{{\"tools\":{compact}}}}}"
            ))
        }
        "tools/call" => {
            let name = params.get("name").and_then(JsonValue::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .and_then(JsonValue::as_object)
                .unwrap_or(&empty_map);
            let (payload, is_err) = match name {
                "tmux_status" => tool_status(args),
                "tmux_capture" => tool_capture(args),
                "tmux_send" => tool_send(args),
                "tmux_new_window" => tool_new_window(args),
                "tmux_split_pane" => tool_split_pane(args),
                "tmux_switch" => tool_switch(args),
                "tmux_kill" => tool_kill(args),
                "tmux_inspect" => tool_inspect(args),
                "tmux_read" => tool_read(args),
                "tmux_audit" => tool_audit(args),
                "tmux_dispatch" => tool_dispatch(args),
                "tmux_dismiss" => tool_dismiss(args),
                "tmux_fleet" => tool_fleet(args),
                "tmux_toast" => tool_toast(args),
                "tmux_chief_notify" => tool_chief_notify(args),
                "tmux_verify" => tool_verify(args),
                other => (json_err(&format!("unknown tool: {other}")), true),
            };
            Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_j},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{is_err}}}}}",
                json_str_val(&payload)
            ))
        }
        other => id_opt.map(|_| {
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_j},\"error\":{{\"code\":-32601,\"message\":{}}}}}",
                json_str_val(&format!("Method not found: {other}"))
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonrpc_initialize_ping_tools_list_and_errors() {
        let init = handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#).unwrap();
        assert!(init.contains("\"2025-03-26\"") && init.contains("\"version\":\"2.0.0\""));

        assert!(handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
        assert_eq!(handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#).unwrap(), r#"{"jsonrpc":"2.0","id":2,"result":{}}"#);

        let list = handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#).unwrap();
        assert!(!list.contains('\n'), "tools/list must be single-line JSON-RPC");
        let parsed = json::parse(&list).unwrap();
        let tools = parsed
            .as_object()
            .unwrap()
            .get("result")
            .unwrap()
            .as_object()
            .unwrap()
            .get("tools")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(tools.len(), 16);

        let bad_json = handle_line("{oops").unwrap();
        assert!(bad_json.contains("-32700"));

        let bad_method = handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"nope"}"#).unwrap();
        assert!(bad_method.contains("-32601"));

        let bad_tool = handle_line(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tmux_nope"}}"#).unwrap();
        assert!(bad_tool.contains("\"isError\":true"));
    }

    #[test]
    fn protected_panes_and_chief_page1_guard() {
        let mk = |sess: &str, wi: &str, pid: &str, cmd: &str| PaneInfo {
            session: sess.into(),
            window_index: wi.into(),
            window_name: "w".into(),
            pane_index: "1".into(),
            pane_id: pid.into(),
            command: cmd.into(),
            cwd: "/tmp".into(),
        };
        for cmd in ["agy", "agy-safe", "claude", "codex"] {
            assert!(is_protected_pane(&mk("s", "2", "%1", cmd), ""));
            assert!(check_kill_guard(&[mk("s", "2", "%1", cmd)], "", false).is_err());
        }
        // Current pane blocked even when running bash.
        assert!(is_protected_pane(&mk("s", "2", "%9", "bash"), "%9"));
        assert!(!is_protected_pane(&mk("s", "2", "%8", "bash"), "%9"));

        // Chief Page 1 ALWAYS refused even with force=true.
        assert!(check_kill_guard(&[mk("assistant", "1", "%1", "bash")], "", true).is_err());
        // Normal bash pane allowed when not current.
        assert!(check_kill_guard(&[mk("work", "2", "%2", "bash")], "%9", false).is_ok());
    }

    #[test]
    fn run_cmd_timeout_does_not_block_on_grandchild_pipes() {
        let start = Instant::now();
        let (rc, _, _) = run_cmd_timeout("sh", &["-c", "sleep 4 & sleep 10"], 0.5);
        assert_eq!(rc, 124);
        assert!(
            start.elapsed() < Duration::from_millis(2200),
            "run_cmd_timeout blocked on grandchild pipes: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out, _) = run_cmd_timeout("sh", &["-c", "cat"], 1.5);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::run_cmd_timeout_nulls_stdin"])
            .env("PURE_W2C_CHILD", "stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(b"SECRET_STDIN\n");
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "stdin child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn tool_send_passes_double_dash_before_keys() {
        use std::os::unix::fs::PermissionsExt;
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("send") {
            let r1 = handle_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tmux_send","arguments":{"target":"%42","keys":"-flag-like","literal":true,"enter":false}}}"#,
            )
            .unwrap();
            assert!(!r1.contains("\"isError\":true"), "literal send failed: {r1}");
            let r2 = handle_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tmux_send","arguments":{"target":"%42","keys":"-x","literal":false,"enter":false}}}"#,
            )
            .unwrap();
            assert!(!r2.contains("\"isError\":true"), "raw send failed: {r2}");
            return;
        }
        let dir = env::temp_dir().join(format!("pure-tmux-mcp-w2c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("tmux.log");
        let fake_tmux = dir.join("tmux");
        std::fs::write(
            &fake_tmux,
            "#!/bin/sh\nif [ \"$1\" = \"display-message\" ]; then\n  printf 'work\\t0\\tsh\\t0\\t%%42\\tbash\\t/tmp\\n'\n  exit 0\nfi\nif [ \"$1\" = \"send-keys\" ]; then\n  printf '%s|' \"$@\" >> \"$FAKE_TMUX_LOG\"\n  printf '\\n' >> \"$FAKE_TMUX_LOG\"\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_tmux, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_val = format!("{}:{}", dir.display(), env::var("PATH").unwrap_or_default());
        let exe = env::current_exe().unwrap();
        let out = Command::new(exe)
            .args(["--exact", "tests::tool_send_passes_double_dash_before_keys"])
            .env("PURE_W2C_CHILD", "send")
            .env("PATH", path_val)
            .env("FAKE_TMUX_LOG", &log)
            .output()
            .unwrap();
        let logged = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "send child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            logged.contains("send-keys|-t|%42|-l|--|-flag-like|"),
            "missing -- in literal send-keys: {logged:?}"
        );
        assert!(
            logged.contains("send-keys|-t|%42|--|-x|"),
            "missing -- in non-literal send-keys: {logged:?}"
        );
    }
}
