//! Zero-dependency Rust 3-layer FSM watchdog (`systemd`, `disk_free_pct`,
//! `file_freshness`, `probe`, `alert_bridges`, redacted `SYSTEM_ALERT` emitter).

pub use pure_common::json;

use json::{JsonValue, push_json_f64, push_json_str, safe_ts};
use pure_common::events::{append_chief_event, fnv1a_short};
use pure_common::fs::{FlockGuard, append_jsonl_0600, resolve_lock_path, resolve_real_path};
use pure_fsm::{redact_secrets, write_atomic_private};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BRIDGE_SEEN_IDS_MAX: usize = 200;
const ALERT_TEXT_MAX_LEN: usize = 400;
/// Default per-target `heal_cmd` wall-clock timeout in seconds.
pub const DEFAULT_HEAL_TIMEOUT_S: f64 = 30.0;
/// Hard upper bound for per-target `heal_timeout_s` (stays under systemd
/// `TimeoutStartSec=150s` so a guarded heal cannot starve the oneshot unit).
pub const MAX_HEAL_TIMEOUT_S: f64 = 120.0;
const FORBIDDEN_DIRECT_CHAT_PATTERNS: &[&str] = &[
    "pure-discord",
    "chief-discord",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "discord_webhook",
    "chief-discord-webhook",
];

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(s)
}

pub fn default_config_path() -> PathBuf {
    expand_tilde("~/.config/pure/watchdog.json")
}

pub fn default_state_path() -> PathBuf {
    expand_tilde("~/.local/state/pure/watchdog-state.json")
}

/// Resolves optional per-target `"heal_timeout_s"`. Positive finite values are
/// clamped to `1.0..=MAX_HEAL_TIMEOUT_S`; missing or invalid values fall back to
/// `DEFAULT_HEAL_TIMEOUT_S`.
pub fn resolve_heal_timeout_s(target: &BTreeMap<String, JsonValue>) -> f64 {
    match target.get("heal_timeout_s").and_then(JsonValue::as_f64) {
        Some(v) if v.is_finite() && v > 0.0 => v.clamp(1.0, MAX_HEAL_TIMEOUT_S),
        _ => DEFAULT_HEAL_TIMEOUT_S,
    }
}

/// Runs a command with a hard wall-clock timeout and piped stdout/stderr.
pub fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    timeout_s: f64,
    extra_env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (127, String::new(), e.to_string()),
    };

    let stdout_h = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_h = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.2));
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
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };

    if timed_out {
        return (124, String::new(), format!("timeout after {timeout_s:.1}s"));
    }
    let out_b = stdout_h
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let err_b = stderr_h
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let out_s = String::from_utf8_lossy(&out_b).trim().to_string();
    let err_s = String::from_utf8_lossy(&err_b).trim().to_string();
    let rc = status.and_then(|s| s.code()).unwrap_or(-1);
    (rc, out_s, err_s)
}

fn trunc_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Splits a command string into argv words (POSIX-style quotes and backslash escapes),
/// matching Python `shlex.split` for direct `Command::new` execution without a shell.
pub fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                current.push(c);
            }
            continue;
        }
        if in_double {
            match c {
                '"' => in_double = false,
                '\\' => {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                            chars.next();
                            if next != '\n' {
                                current.push(next);
                            }
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                }
                _ => current.push(c),
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    if next != '\n' {
                        current.push(next);
                        in_word = true;
                    }
                } else {
                    current.push('\\');
                    in_word = true;
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            _ => {
                current.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

/// Returns `true` if `cmd` attempts to post raw alerts directly to owner chat
/// (Discord CLI or webhook) instead of routing through `chief_events_path`.
pub fn is_forbidden_direct_chat_alert_cmd(cmd: &str) -> bool {
    let raw = cmd.to_ascii_lowercase();
    let normalized = split_shell_words(cmd).join(" ").to_ascii_lowercase();
    FORBIDDEN_DIRECT_CHAT_PATTERNS
        .iter()
        .any(|pat| raw.contains(pat) || normalized.contains(pat))
}

/// Executes `alert_cmd` directly (`shell=False`) with `msg` appended as the final argument.
/// Fails closed if `alert_cmd` targets direct owner chat (Discord CLI or webhook).
pub fn run_alert_cmd(alert_cmd: &str, msg: &str) -> (i32, String, String) {
    if is_forbidden_direct_chat_alert_cmd(alert_cmd) {
        let err = "blocked forbidden direct-chat alert_cmd".to_string();
        eprintln!(
            "pure-watchdog: {err}: {}",
            trunc_chars(&redact_secrets(alert_cmd), 160)
        );
        return (126, String::new(), err);
    }
    let argv = split_shell_words(alert_cmd);
    let Some((prog, rest)) = argv.split_first() else {
        return (127, String::new(), "empty alert_cmd".to_string());
    };
    let mut args: Vec<&str> = rest.iter().map(String::as_str).collect();
    args.push(msg);
    run_cmd_timeout(prog, &args, 20.0, &[])
}

fn utc_iso_rfc3339(epoch_s: f64) -> String {
    let clamped = epoch_s.max(0.0);
    let secs = clamped.floor() as i64;
    let micros = ((clamped - secs as f64) * 1_000_000.0).round() as i64;
    let (secs, micros) = if micros >= 1_000_000 {
        (secs + 1, micros - 1_000_000)
    } else {
        (secs, micros)
    };
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{micros:06}+00:00")
}

/// Appends one redacted `repeat_failure` JSONL line to `learn-signals.jsonl` (`0600`, locked).
pub fn emit_learn_signal(
    learn_signals_path: Option<&Path>,
    target_name: &str,
    reason: &str,
    now_ts: f64,
    heal_attempts: u64,
    consecutive_failures: u64,
) -> bool {
    let Some(path) = learn_signals_path else {
        return false;
    };
    let clean_target = trunc_chars(
        &redact_secrets(&target_name.trim().replace(['\r', '\n'], " ")),
        120,
    );
    let safe_reason = trunc_chars(
        &redact_secrets(&reason.trim().replace(['\r', '\n'], " ")),
        ALERT_TEXT_MAX_LEN,
    );
    let summary = if heal_attempts > 0 {
        format!("Target {clean_target} remained unhealed after {heal_attempts} heal attempt(s): {safe_reason}")
    } else {
        format!(
            "Target {clean_target} entered unhealed ALERTING ({consecutive_failures} consecutive failure(s)): {safe_reason}"
        )
    };
    let one_line_rule =
        format!("Investigate recurring/unhealed watchdog target {clean_target} using alert-triage playbook");
    let evidence_ref = format!("watchdog:{clean_target}:{}", now_ts as i64);
    let event_id = fnv1a_short(&format!("repeat_failure|{evidence_ref}|{summary}"));
    let ts_iso = utc_iso_rfc3339(now_ts);

    let mut rec = BTreeMap::new();
    rec.insert("epoch".to_string(), JsonValue::Number((now_ts as i64) as f64));
    rec.insert("event_id".to_string(), JsonValue::String(event_id));
    rec.insert("evidence_ref".to_string(), JsonValue::String(evidence_ref));
    rec.insert("kind".to_string(), JsonValue::String("repeat_failure".to_string()));
    rec.insert("one_line_rule".to_string(), JsonValue::String(one_line_rule));
    rec.insert("root_cause".to_string(), JsonValue::String(safe_reason));
    rec.insert("source".to_string(), JsonValue::String("pure-watchdog".to_string()));
    rec.insert("summary".to_string(), JsonValue::String(summary));
    rec.insert("target".to_string(), JsonValue::String("observe_only".to_string()));
    rec.insert("ts".to_string(), JsonValue::String(ts_iso));

    match append_jsonl_0600(path, &JsonValue::Object(rec)) {
        Ok(()) => true,
        Err(err) => {
            eprintln!(
                "pure-watchdog: failed appending learn signal to {}: {err}",
                path.display()
            );
            false
        }
    }
}

/// Appends one redacted `SYSTEM_ALERT` JSONL line to `chief-events.jsonl` (`0600`, symlink-locked).
/// Append-only (never replaces inode) so `pure-watch` cursor stays valid.
#[allow(clippy::too_many_arguments)]
pub fn emit_chief_alert(
    chief_events_path: Option<&Path>,
    source: &str,
    key: &str,
    level: &str,
    title: &str,
    detail: &str,
    now_ts: f64,
    event_id: Option<&str>,
) -> bool {
    let Some(path) = chief_events_path else {
        return false;
    };
    let clean_src = trunc_chars(&redact_secrets(source.trim()), 64);
    let clean_key = trunc_chars(&redact_secrets(key.trim()), 120);
    let clean_lvl = trunc_chars(&level.trim().to_ascii_lowercase(), 16);
    let clean_title = trunc_chars(
        &redact_secrets(&title.trim().replace(['\r', '\n'], " ")),
        200,
    );
    let clean_detail = trunc_chars(&redact_secrets(&detail.trim().replace('\r', " ")), ALERT_TEXT_MAX_LEN);
    let eid = match event_id {
        Some(id) if !id.trim().is_empty() => trunc_chars(id.trim(), 80),
        _ => fnv1a_short(&format!("{clean_src}|{clean_key}|{clean_lvl}|{}|{clean_title}", now_ts as i64)),
    };

    let mut ev = BTreeMap::new();
    ev.insert("detail".to_string(), JsonValue::String(clean_detail));
    ev.insert("epoch".to_string(), JsonValue::Number((now_ts as i64) as f64));
    ev.insert("event".to_string(), JsonValue::String("SYSTEM_ALERT".to_string()));
    ev.insert("event_id".to_string(), JsonValue::String(eid));
    ev.insert("key".to_string(), JsonValue::String(clean_key));
    ev.insert(
        "level".to_string(),
        JsonValue::String(if clean_lvl.is_empty() { "warn".to_string() } else { clean_lvl }),
    );
    ev.insert("source".to_string(), JsonValue::String(clean_src));
    ev.insert("title".to_string(), JsonValue::String(clean_title));
    ev.insert("ts".to_string(), JsonValue::Number(safe_ts(now_ts)));

    match append_chief_event(path, &JsonValue::Object(ev)) {
        Ok(()) => true,
        Err(err) => {
            eprintln!(
                "pure-watchdog: failed appending chief event to {}: {err}",
                path.display()
            );
            false
        }
    }
}

/// Evaluates a single watchdog check object. Returns `(ok, reason)`.
pub fn run_single_check(check: &BTreeMap<String, JsonValue>) -> (bool, String) {
    let ctype = check
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim();
    match ctype {
        "systemd" => {
            let unit = check
                .get("unit")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if unit.is_empty() {
                return (false, "systemd missing unit".to_string());
            }
            let scope = check
                .get("scope")
                .and_then(JsonValue::as_str)
                .unwrap_or("user");
            let args: Vec<&str> = if scope == "system" {
                vec!["is-active", unit]
            } else {
                vec!["--user", "is-active", unit]
            };
            let (rc, out, err) = run_cmd_timeout("systemctl", &args, 5.0, &[]);
            let ok = rc == 0 && out == "active";
            let reason = if ok {
                format!("systemd {unit}=active")
            } else {
                format!("systemd {unit}={}", if out.is_empty() { err } else { out })
            };
            (ok, reason)
        }
        "disk_free_pct" => {
            let path_s = check
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("/");
            let min_pct = check
                .get("min_pct")
                .and_then(JsonValue::as_f64)
                .unwrap_or(10.0);
            let (rc, out, err) = run_cmd_timeout("df", &["-P", path_s], 5.0, &[]);
            if rc != 0 {
                return (false, format!("disk df failed: {err}"));
            }
            let Some(data_ln) = out.lines().nth(1) else {
                return (false, "disk df missing output".to_string());
            };
            let cols: Vec<&str> = data_ln.split_whitespace().collect();
            let used_pct = cols
                .get(4)
                .and_then(|s| s.trim_end_matches('%').parse::<f64>().ok());
            match used_pct {
                Some(u) => {
                    let free_pct = (100.0 - u).max(0.0);
                    if free_pct >= min_pct {
                        (true, format!("disk {path_s} free={free_pct:.1}% >= {min_pct:.1}%"))
                    } else {
                        (false, format!("disk {path_s} free={free_pct:.1}% < {min_pct:.1}%"))
                    }
                }
                None => (false, format!("disk df parse error: {data_ln}")),
            }
        }
        "file_freshness" => {
            let raw_p = check
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let max_age_s = check
                .get("max_age_s")
                .and_then(JsonValue::as_f64)
                .unwrap_or(300.0);
            let p = expand_tilde(raw_p);
            let Ok(meta) = fs::metadata(&p) else {
                return (false, format!("file missing: {raw_p}"));
            };
            let age = meta
                .modified()
                .ok()
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .map_or(f64::INFINITY, |d| d.as_secs_f64());
            if age <= max_age_s {
                (true, format!("file {raw_p} age={age:.0}s <= {max_age_s:.0}s"))
            } else {
                (false, format!("file {raw_p} age={age:.0}s > {max_age_s:.0}s"))
            }
        }
        "probe" => {
            let cmd = check
                .get("cmd")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if cmd.is_empty() {
                return (false, "probe missing cmd".to_string());
            }
            let timeout_s = check
                .get("timeout_s")
                .and_then(JsonValue::as_f64)
                .unwrap_or(10.0);
            let (rc, out, err) = run_cmd_timeout("bash", &["-c", cmd], timeout_s, &[]);
            if rc != 0 {
                let msg = trunc_chars(&redact_secrets(&if err.is_empty() { out } else { err }), 180);
                return (false, format!("probe rc={rc} err={msg}"));
            }
            if let Some(eq) = check.get("expect_equals").and_then(JsonValue::as_str) {
                if out.trim() == eq.trim() {
                    return (true, format!("probe ok={eq}"));
                }
                return (
                    false,
                    format!("probe expected={eq} got={}", trunc_chars(&out, 80)),
                );
            }
            if let Some(sub) = check.get("expect_contains").and_then(JsonValue::as_str) {
                if out.contains(sub) {
                    return (true, format!("probe contains={sub}"));
                }
                return (
                    false,
                    format!("probe missing={sub} got={}", trunc_chars(&out, 80)),
                );
            }
            (true, "probe ok".to_string())
        }
        other => (false, format!("unsupported check type: {other}")),
    }
}

#[derive(Debug, Clone)]
pub struct TargetState {
    pub state: String,
    pub consecutive_failures: u64,
    pub last_check_ts: f64,
    pub last_transition_ts: f64,
    pub last_heal_ts: f64,
    pub last_alert_ts: f64,
    pub last_learn_signal_ts: f64,
    pub last_reason: String,
    pub heal_attempts: u64,
    pub alert_count: u64,
    pub learn_signal_count: u64,
}

impl Default for TargetState {
    fn default() -> Self {
        Self {
            state: "HEALTHY".to_string(),
            consecutive_failures: 0,
            last_check_ts: 0.0,
            last_transition_ts: 0.0,
            last_heal_ts: 0.0,
            last_alert_ts: 0.0,
            last_learn_signal_ts: 0.0,
            last_reason: "init".to_string(),
            heal_attempts: 0,
            alert_count: 0,
            learn_signal_count: 0,
        }
    }
}

impl TargetState {
    pub fn from_json(obj: &BTreeMap<String, JsonValue>) -> Self {
        let get_u64 = |k: &str| {
            obj.get(k)
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u64)
                .unwrap_or(0)
        };
        let get_f64 = |k: &str| obj.get(k).and_then(JsonValue::as_f64).unwrap_or(0.0);
        Self {
            state: obj
                .get("state")
                .and_then(JsonValue::as_str)
                .unwrap_or("HEALTHY")
                .to_string(),
            consecutive_failures: get_u64("consecutive_failures"),
            last_check_ts: get_f64("last_check_ts"),
            last_transition_ts: get_f64("last_transition_ts"),
            last_heal_ts: get_f64("last_heal_ts"),
            last_alert_ts: get_f64("last_alert_ts"),
            last_learn_signal_ts: get_f64("last_learn_signal_ts"),
            last_reason: obj
                .get("last_reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("init")
                .to_string(),
            heal_attempts: get_u64("heal_attempts"),
            alert_count: get_u64("alert_count"),
            learn_signal_count: get_u64("learn_signal_count"),
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(240);
        out.push_str("{\"alert_count\":");
        out.push_str(&self.alert_count.to_string());
        out.push_str(",\"consecutive_failures\":");
        out.push_str(&self.consecutive_failures.to_string());
        out.push_str(",\"heal_attempts\":");
        out.push_str(&self.heal_attempts.to_string());
        out.push_str(",\"last_alert_ts\":");
        push_json_f64(&mut out, self.last_alert_ts);
        out.push_str(",\"last_check_ts\":");
        push_json_f64(&mut out, self.last_check_ts);
        out.push_str(",\"last_heal_ts\":");
        push_json_f64(&mut out, self.last_heal_ts);
        out.push_str(",\"last_learn_signal_ts\":");
        push_json_f64(&mut out, self.last_learn_signal_ts);
        out.push_str(",\"last_reason\":");
        push_json_str(&mut out, &self.last_reason);
        out.push_str(",\"last_transition_ts\":");
        push_json_f64(&mut out, self.last_transition_ts);
        out.push_str(",\"learn_signal_count\":");
        out.push_str(&self.learn_signal_count.to_string());
        out.push_str(",\"state\":");
        push_json_str(&mut out, &self.state);
        out.push('}');
        out
    }
}

#[derive(Debug, Default, Clone)]
pub struct BridgeState {
    pub cursor: String,
    pub emitted_count: u64,
    pub suppressed_count: u64,
    pub last_ok: bool,
    pub last_error: String,
    pub last_poll_ts: f64,
    pub seen_ids: Vec<String>,
    pub key_cooldowns: BTreeMap<String, f64>,
}

impl BridgeState {
    pub fn from_json(obj: &BTreeMap<String, JsonValue>) -> Self {
        let mut seen_ids = Vec::new();
        if let Some(arr) = obj.get("seen_ids").and_then(JsonValue::as_array) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    seen_ids.push(s.to_string());
                }
            }
        }
        let mut key_cooldowns = BTreeMap::new();
        if let Some(map) = obj.get("key_cooldowns").and_then(JsonValue::as_object) {
            for (k, v) in map {
                if let Some(ts) = v.as_f64() {
                    key_cooldowns.insert(k.clone(), ts);
                }
            }
        }
        Self {
            cursor: obj
                .get("cursor")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            emitted_count: obj
                .get("emitted_count")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u64)
                .unwrap_or(0),
            suppressed_count: obj
                .get("suppressed_count")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u64)
                .unwrap_or(0),
            last_ok: obj
                .get("last_ok")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true),
            last_error: obj
                .get("last_error")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            last_poll_ts: obj
                .get("last_poll_ts")
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.0),
            seen_ids,
            key_cooldowns,
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"cursor\":");
        push_json_str(&mut out, &self.cursor);
        out.push_str(",\"emitted_count\":");
        out.push_str(&self.emitted_count.to_string());
        out.push_str(",\"key_cooldowns\":{");
        for (i, (k, v)) in self.key_cooldowns.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, k);
            out.push(':');
            push_json_f64(&mut out, *v);
        }
        out.push_str("},\"last_error\":");
        push_json_str(&mut out, &self.last_error);
        out.push_str(",\"last_ok\":");
        out.push_str(if self.last_ok { "true" } else { "false" });
        out.push_str(",\"last_poll_ts\":");
        push_json_f64(&mut out, self.last_poll_ts);
        out.push_str(",\"seen_ids\":[");
        let start = self.seen_ids.len().saturating_sub(BRIDGE_SEEN_IDS_MAX);
        for (i, s) in self.seen_ids[start..].iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, s);
        }
        out.push_str("],\"suppressed_count\":");
        out.push_str(&self.suppressed_count.to_string());
        out.push('}');
        out
    }
}

/// Applies one FSM observation to a `TargetState` (pure transition logic, unit-testable).
#[allow(clippy::too_many_arguments)]
pub fn step_target_fsm(
    st: &mut TargetState,
    ok: bool,
    reason: &str,
    debounce: u64,
    heal_cooldown_s: f64,
    alert_cooldown_s: f64,
    has_heal_cmd: bool,
    now_ts: f64,
) -> (bool, bool) {
    let mut should_heal = false;
    let mut should_alert = false;
    let prev = st.state.clone();
    st.last_check_ts = now_ts;
    st.last_reason = trunc_chars(&redact_secrets(reason), 240);

    if ok {
        st.consecutive_failures = 0;
        st.state = match prev.as_str() {
            "HEALING" | "ALERTING" => "RECOVERED".to_string(),
            "SUSPECT" | "RECOVERED" | "HEALTHY" => "HEALTHY".to_string(),
            _ => "HEALTHY".to_string(),
        };
    } else {
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures < debounce.max(1) {
            st.state = "SUSPECT".to_string();
        } else if has_heal_cmd && (st.last_heal_ts <= 0.0 || (now_ts - st.last_heal_ts) >= heal_cooldown_s) {
            st.state = "HEALING".to_string();
            st.last_heal_ts = now_ts;
            st.heal_attempts = st.heal_attempts.saturating_add(1);
            should_heal = true;
        } else {
            st.state = "ALERTING".to_string();
            if st.last_alert_ts <= 0.0 || (now_ts - st.last_alert_ts) >= alert_cooldown_s {
                st.last_alert_ts = now_ts;
                st.alert_count = st.alert_count.saturating_add(1);
                should_alert = true;
            }
        }
    }

    if st.state != prev {
        st.last_transition_ts = now_ts;
    }
    (should_heal, should_alert)
}

/// Checks if a bridge alert should be emitted given level, key prefixes, title substrings, and cooldown.
#[allow(clippy::too_many_arguments)]
pub fn filter_bridge_alert(
    bstate: &mut BridgeState,
    id: &str,
    key: &str,
    level: &str,
    title: &str,
    allowed_levels: &[String],
    excl_prefixes: &[String],
    excl_titles: &[String],
    cooldown_s: f64,
    now_ts: f64,
) -> bool {
    if !id.is_empty() && bstate.seen_ids.iter().any(|s| s == id) {
        bstate.suppressed_count = bstate.suppressed_count.saturating_add(1);
        return false;
    }
    if !id.is_empty() {
        bstate.seen_ids.push(id.to_string());
        if bstate.seen_ids.len() > BRIDGE_SEEN_IDS_MAX {
            let d = bstate.seen_ids.len() - BRIDGE_SEEN_IDS_MAX;
            bstate.seen_ids.drain(0..d);
        }
    }
    let lvl = level.trim().to_ascii_lowercase();
    if !allowed_levels.is_empty() && !allowed_levels.iter().any(|a| a.eq_ignore_ascii_case(&lvl)) {
        bstate.suppressed_count = bstate.suppressed_count.saturating_add(1);
        return false;
    }
    if excl_prefixes.iter().any(|p| key.starts_with(p.as_str())) {
        bstate.suppressed_count = bstate.suppressed_count.saturating_add(1);
        return false;
    }
    if excl_titles.iter().any(|s| title.contains(s.as_str())) {
        bstate.suppressed_count = bstate.suppressed_count.saturating_add(1);
        return false;
    }
    if let Some(last_ts) = bstate.key_cooldowns.get(key)
        && (now_ts - *last_ts) < cooldown_s
    {
        bstate.suppressed_count = bstate.suppressed_count.saturating_add(1);
        return false;
    }
    bstate.key_cooldowns.insert(key.to_string(), now_ts);
    bstate.emitted_count = bstate.emitted_count.saturating_add(1);
    true
}

#[derive(Debug, Default)]
pub struct CheckSummary {
    pub checked: usize,
    pub healthy: usize,
    pub unhealthy: usize,
    pub healed: usize,
    pub alerted: usize,
    pub skipped_disabled: usize,
    pub bridge_emitted: usize,
}

impl CheckSummary {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"checked\":{},\"healthy\":{},\"unhealthy\":{},\"healed\":{},\"alerted\":{},\"skipped_disabled\":{},\"bridge_emitted\":{}}}",
            self.checked,
            self.healthy,
            self.unhealthy,
            self.healed,
            self.alerted,
            self.skipped_disabled,
            self.bridge_emitted
        )
    }
}

/// Maximum raw UTF-8 bytes allowed when reading `watchdog-state.json`.
pub const MAX_STATE_BYTES: usize = 1024 * 1024;

/// Reads `watchdog-state.json` using `O_NOFOLLOW | O_NONBLOCK`, regular-file
/// verification, and a `1 MiB` read cap. Callers that intentionally support a
/// symlinked state path (like `run_check`) resolve it first via `resolve_real_path`.
pub fn load_state(path: &Path) -> (BTreeMap<String, TargetState>, BTreeMap<String, BridgeState>) {
    let mut targets = BTreeMap::new();
    let mut bridges = BTreeMap::new();
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    }
    let Ok(file) = opts.open(path) else {
        return (targets, bridges);
    };
    let Ok(meta) = file.metadata() else {
        return (targets, bridges);
    };
    if !meta.file_type().is_file() {
        return (targets, bridges);
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_STATE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_STATE_BYTES
    {
        return (targets, bridges);
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return (targets, bridges);
    };
    let Ok(val) = json::parse(&raw) else {
        return (targets, bridges);
    };
    let Some(root) = val.as_object() else {
        return (targets, bridges);
    };
    if let Some(tmap) = root.get("targets").and_then(JsonValue::as_object) {
        for (k, v) in tmap {
            if let Some(o) = v.as_object() {
                targets.insert(k.clone(), TargetState::from_json(o));
            }
        }
    }
    if let Some(bmap) = root.get("bridges").and_then(JsonValue::as_object) {
        for (k, v) in bmap {
            if let Some(o) = v.as_object() {
                bridges.insert(k.clone(), BridgeState::from_json(o));
            }
        }
    }
    (targets, bridges)
}

fn save_state(
    path: &Path,
    targets: &BTreeMap<String, TargetState>,
    bridges: &BTreeMap<String, BridgeState>,
    now_ts: f64,
) -> io::Result<()> {
    let mut out = String::with_capacity(1024);
    out.push_str("{\"bridges\":{");
    for (i, (k, v)) in bridges.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        out.push_str(&v.to_json());
    }
    out.push_str("},\"targets\":{");
    for (i, (k, v)) in targets.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        out.push_str(&v.to_json());
    }
    out.push_str("},\"updated_at\":");
    push_json_f64(&mut out, now_ts);
    out.push_str(",\"version\":1}\n");
    write_atomic_private(path, out.as_bytes()).map_err(io::Error::other)
}

fn str_vec(obj: &BTreeMap<String, JsonValue>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn run_check(config_path: &Path, state_path: &Path, dry_run: bool) -> Result<CheckSummary, String> {
    let raw_cfg = fs::read_to_string(config_path)
        .map_err(|e| format!("failed reading {}: {e}", config_path.display()))?;
    let val = json::parse(&raw_cfg).map_err(|e| format!("invalid config JSON: {e}"))?;
    let root = val
        .as_object()
        .ok_or_else(|| "config root must be an object".to_string())?;
    let defaults = root.get("defaults").and_then(JsonValue::as_object);
    let def_debounce = defaults
        .and_then(|d| d.get("debounce"))
        .and_then(JsonValue::as_f64)
        .map(|v| v.max(1.0) as u64)
        .unwrap_or(2);
    let def_heal_cd = defaults
        .and_then(|d| d.get("heal_cooldown_s"))
        .and_then(JsonValue::as_f64)
        .unwrap_or(300.0);
    let def_alert_cd = defaults
        .and_then(|d| d.get("alert_cooldown_s"))
        .and_then(JsonValue::as_f64)
        .unwrap_or(900.0);
    let def_alert_cmd = defaults
        .and_then(|d| d.get("alert_cmd"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let chief_events_path = defaults
        .and_then(|d| d.get("chief_events_path"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_tilde);
    let def_learn_signals_path = defaults
        .and_then(|d| d.get("learn_signals_path"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_tilde);
    let def_learn_signal_cd = defaults
        .and_then(|d| d.get("learn_signal_cooldown_s"))
        .and_then(JsonValue::as_f64)
        .map(|v| v.max(0.0))
        .unwrap_or(3600.0);

    // Resolve symlink once so lock, load, and atomic rename(2) target the same real file
    // without replacing a symlink at `state_path`.
    let real_state_path = resolve_real_path(state_path);
    let _state_lock = if !dry_run {
        let lock_path = resolve_lock_path(&real_state_path);
        Some(
            FlockGuard::acquire(&lock_path, true)
                .map_err(|e| format!("failed locking state {}: {e}", lock_path.display()))?,
        )
    } else {
        None
    };
    let now_ts = now_unix_secs();
    let (mut t_states, mut b_states) = load_state(&real_state_path);
    let mut summary = CheckSummary::default();

    // 1. Evaluate enabled targets.
    if let Some(targets) = root.get("targets").and_then(JsonValue::as_array) {
        for t_val in targets {
            let Some(t_obj) = t_val.as_object() else {
                continue;
            };
            let name = t_obj
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if name.is_empty() {
                continue;
            }
            let enabled = t_obj
                .get("enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            if !enabled {
                summary.skipped_disabled += 1;
                continue;
            }
            summary.checked += 1;

            let interval_s = t_obj
                .get("interval_s")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0))
                .unwrap_or(0.0);
            if interval_s > 0.0
                && let Some(prev) = t_states.get(name)
                && prev.state == "HEALTHY"
                && prev.last_check_ts > 0.0
                && (now_ts - prev.last_check_ts) < interval_s
            {
                summary.healthy += 1;
                continue;
            }

            let debounce = t_obj
                .get("debounce")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(1.0) as u64)
                .unwrap_or(def_debounce);
            let heal_cd = t_obj
                .get("heal_cooldown_s")
                .and_then(JsonValue::as_f64)
                .unwrap_or(def_heal_cd);
            let alert_cd = t_obj
                .get("alert_cooldown_s")
                .and_then(JsonValue::as_f64)
                .unwrap_or(def_alert_cd);
            let heal_cmd = t_obj
                .get("heal_cmd")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let alert_cmd = t_obj
                .get("alert_cmd")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or(def_alert_cmd.as_str());
            let learn_signals_path = if t_obj.contains_key("learn_signals_path") {
                t_obj
                    .get("learn_signals_path")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(expand_tilde)
            } else {
                def_learn_signals_path.clone()
            };
            let learn_signal_cd = t_obj
                .get("learn_signal_cooldown_s")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0))
                .unwrap_or(def_learn_signal_cd);

            let mut all_ok = true;
            let mut last_reason = "ok".to_string();
            if let Some(checks) = t_obj.get("checks").and_then(JsonValue::as_array) {
                for c in checks {
                    if let Some(c_obj) = c.as_object() {
                        let (ok, reason) = run_single_check(c_obj);
                        last_reason = reason;
                        if !ok {
                            all_ok = false;
                            break;
                        }
                    }
                }
            }

            if all_ok {
                summary.healthy += 1;
            } else {
                summary.unhealthy += 1;
            }

            let st = t_states.entry(name.to_string()).or_default();
            let (should_heal, should_alert) = step_target_fsm(
                st,
                all_ok,
                &last_reason,
                debounce,
                heal_cd,
                alert_cd,
                !heal_cmd.is_empty(),
                now_ts,
            );

            if should_heal && !dry_run {
                let heal_timeout_s = resolve_heal_timeout_s(t_obj);
                let (hrc, _hout, herr) =
                    run_cmd_timeout("bash", &["-c", heal_cmd], heal_timeout_s, &[]);
                summary.healed += 1;
                if hrc != 0 {
                    let _ = emit_chief_alert(
                        chief_events_path.as_deref(),
                        "pure-watchdog",
                        &format!("watchdog:{name}"),
                        "warn",
                        &format!("heal failed: {name}"),
                        &format!("heal rc={hrc} err={herr} reason={last_reason}"),
                        now_ts,
                        None,
                    );
                }
            }
            if should_alert && !dry_run {
                let safe_reason = trunc_chars(&redact_secrets(&last_reason), ALERT_TEXT_MAX_LEN);
                let mut cmd_sent = false;
                if !alert_cmd.is_empty() {
                    if is_forbidden_direct_chat_alert_cmd(alert_cmd) {
                        eprintln!(
                            "pure-watchdog: blocked forbidden direct-chat alert_cmd for target {name}"
                        );
                    } else {
                        let msg = format!("[pure-watchdog] {name} ALERTING: {safe_reason}");
                        let (arc, _, _) = run_alert_cmd(alert_cmd, &msg);
                        cmd_sent = arc == 0;
                    }
                }
                let event_sent = emit_chief_alert(
                    chief_events_path.as_deref(),
                    "pure-watchdog",
                    name,
                    "bad",
                    &format!("[pure-watchdog] {name} ALERTING"),
                    &safe_reason,
                    now_ts,
                    Some(&format!("watchdog:{name}:{}", now_ts as i64)),
                );
                if event_sent || (chief_events_path.is_none() && cmd_sent) {
                    summary.alerted += 1;
                }
                if learn_signals_path.is_some()
                    && (learn_signal_cd <= 0.0
                        || st.last_learn_signal_ts <= 0.0
                        || (now_ts - st.last_learn_signal_ts) >= learn_signal_cd)
                    && emit_learn_signal(
                        learn_signals_path.as_deref(),
                        name,
                        &safe_reason,
                        now_ts,
                        st.heal_attempts,
                        st.consecutive_failures,
                    )
                {
                    st.last_learn_signal_ts = now_ts;
                    st.learn_signal_count = st.learn_signal_count.saturating_add(1);
                }
            }
        }
    }

    // 2. Poll enabled alert bridges.
    if let Some(bridges) = root.get("alert_bridges").and_then(JsonValue::as_array) {
        for b_val in bridges {
            let Some(b_obj) = b_val.as_object() else {
                continue;
            };
            let enabled = b_obj
                .get("enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            if !enabled {
                continue;
            }
            let bname = b_obj
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let bcmd = b_obj
                .get("cmd")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if bname.is_empty() || bcmd.is_empty() {
                continue;
            }
            let timeout_s = b_obj
                .get("timeout_s")
                .and_then(JsonValue::as_f64)
                .unwrap_or(15.0);
            let cooldown_s = b_obj
                .get("cooldown_s")
                .and_then(JsonValue::as_f64)
                .unwrap_or(900.0);
            let allowed_levels = str_vec(b_obj, "allowed_levels");
            let excl_prefixes = str_vec(b_obj, "exclude_key_prefixes");
            let excl_titles = str_vec(b_obj, "exclude_title_substrings");
            let notify_alert_cmd = b_obj
                .get("notify_alert_cmd")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let bridge_alert_cmd = if notify_alert_cmd {
                b_obj
                    .get("alert_cmd")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .unwrap_or(def_alert_cmd.as_str())
            } else {
                ""
            };

            let bs = b_states.entry(bname.to_string()).or_default();
            bs.last_poll_ts = now_ts;
            let cur_clone = bs.cursor.clone();
            let (rc, out, err) = run_cmd_timeout(
                "bash",
                &["-c", bcmd],
                timeout_s,
                &[("WATCHDOG_ALERT_CURSOR", &cur_clone)],
            );
            if rc != 0 {
                bs.last_ok = false;
                bs.last_error = trunc_chars(&redact_secrets(&err), 200);
                continue;
            }
            let Ok(b_resp) = json::parse(&out) else {
                bs.last_ok = false;
                bs.last_error = "invalid bridge JSON".to_string();
                continue;
            };
            let Some(resp_obj) = b_resp.as_object() else {
                bs.last_ok = false;
                bs.last_error = "bridge JSON not object".to_string();
                continue;
            };
            bs.last_ok = true;
            bs.last_error.clear();
            let mut new_cur = resp_obj
                .get("cursor")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let alerts_opt = resp_obj.get("alerts").and_then(JsonValue::as_array);

            // Bootstrap safety: first run with empty cursor sets watermark without replaying history.
            if cur_clone.is_empty() {
                if new_cur.is_empty()
                    && let Some(alerts) = alerts_opt
                    && let Some(last_id) = alerts.iter().rev().find_map(|a| {
                        a.as_object()
                            .and_then(|o| o.get("id"))
                            .map(|v| match v {
                                JsonValue::String(s) => s.trim().to_string(),
                                JsonValue::Number(n) => format!("{n}"),
                                _ => String::new(),
                            })
                            .filter(|s| !s.is_empty())
                    })
                {
                    new_cur = last_id;
                }
                bs.cursor = if new_cur.is_empty() {
                    "0".to_string()
                } else {
                    new_cur
                };
                continue;
            }

            if !new_cur.is_empty() {
                bs.cursor = new_cur;
            }
            if let Some(alerts) = alerts_opt {
                for a_val in alerts {
                    let Some(a_obj) = a_val.as_object() else {
                        continue;
                    };
                    let id = a_obj
                        .get("id")
                        .map(|v| match v {
                            JsonValue::String(s) => s.clone(),
                            JsonValue::Number(n) => format!("{n}"),
                            _ => String::new(),
                        })
                        .unwrap_or_default();
                    let key = a_obj.get("key").and_then(JsonValue::as_str).unwrap_or("");
                    let level = a_obj.get("level").and_then(JsonValue::as_str).unwrap_or("warn");
                    let title = a_obj.get("title").and_then(JsonValue::as_str).unwrap_or(key);
                    let detail = a_obj.get("detail").and_then(JsonValue::as_str).unwrap_or("");
                    let source = a_obj
                        .get("source")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(bname);
                    let emit = filter_bridge_alert(
                        bs,
                        &id,
                        key,
                        level,
                        title,
                        &allowed_levels,
                        &excl_prefixes,
                        &excl_titles,
                        cooldown_s,
                        now_ts,
                    );
                    if emit && !dry_run {
                        if emit_chief_alert(
                            chief_events_path.as_deref(),
                            source,
                            key,
                            level,
                            title,
                            detail,
                            now_ts,
                            Some(&format!("bridge:{bname}:{id}")),
                        ) {
                            summary.bridge_emitted += 1;
                        }
                        if !bridge_alert_cmd.is_empty() {
                            if is_forbidden_direct_chat_alert_cmd(bridge_alert_cmd) {
                                eprintln!(
                                    "pure-watchdog: blocked forbidden direct-chat alert_cmd for bridge {bname}"
                                );
                            } else {
                                let safe_src = trunc_chars(&redact_secrets(source), 64);
                                let safe_title = trunc_chars(&redact_secrets(title), 200);
                                let safe_detail = trunc_chars(&redact_secrets(detail), ALERT_TEXT_MAX_LEN);
                                let msg = if safe_detail.is_empty() {
                                    format!("[{safe_src}] ({level}) {safe_title}")
                                } else {
                                    format!("[{safe_src}] ({level}) {safe_title}: {safe_detail}")
                                };
                                let _ = run_alert_cmd(bridge_alert_cmd, &msg);
                            }
                        }
                    }
                }
            }
        }
    }

    if !dry_run {
        save_state(&real_state_path, &t_states, &b_states, now_ts)
            .map_err(|e| format!("failed saving state {}: {e}", real_state_path.display()))?;
    }
    Ok(summary)
}

/// Fast offline self-test exercising heal timeout resolution, FSM transitions,
/// bridge alert filtering, and direct-chat guardrails.
pub fn run_selftest() -> i32 {
    // 1. resolve_heal_timeout_s: default, valid, clamps, and invalid fallbacks.
    let empty = BTreeMap::new();
    if resolve_heal_timeout_s(&empty) != DEFAULT_HEAL_TIMEOUT_S {
        eprintln!("FAIL: resolve_heal_timeout_s missing fallback");
        return 1;
    }
    let mk_target = |v: JsonValue| {
        let mut m = BTreeMap::new();
        m.insert("heal_timeout_s".to_string(), v);
        m
    };
    for (input, expected) in [
        (JsonValue::Number(5.0), 5.0),
        (JsonValue::Number(90.0), 90.0),
        (JsonValue::Number(120.0), 120.0),
        (JsonValue::Number(0.5), 1.0),
        (JsonValue::Number(999.0), MAX_HEAL_TIMEOUT_S),
        (JsonValue::Number(0.0), DEFAULT_HEAL_TIMEOUT_S),
        (JsonValue::Number(-5.0), DEFAULT_HEAL_TIMEOUT_S),
        (JsonValue::Number(f64::NAN), DEFAULT_HEAL_TIMEOUT_S),
        (JsonValue::String("90".to_string()), DEFAULT_HEAL_TIMEOUT_S),
        (JsonValue::Bool(true), DEFAULT_HEAL_TIMEOUT_S),
        (JsonValue::Null, DEFAULT_HEAL_TIMEOUT_S),
    ] {
        let got = resolve_heal_timeout_s(&mk_target(input.clone()));
        if got != expected {
            eprintln!("FAIL: resolve_heal_timeout_s({input:?})={got} != {expected}");
            return 1;
        }
    }

    // 2. Target FSM debounce -> HEALING -> ALERTING -> RECOVERED -> HEALTHY.
    let mut st = TargetState::default();
    let (h1, a1) = step_target_fsm(&mut st, false, "err1", 2, 300.0, 900.0, true, 100.0);
    if st.state != "SUSPECT" || h1 || a1 {
        eprintln!("FAIL: fsm suspect transition");
        return 1;
    }
    let (h2, a2) = step_target_fsm(&mut st, false, "err2", 2, 300.0, 900.0, true, 110.0);
    if st.state != "HEALING" || !h2 || a2 {
        eprintln!("FAIL: fsm healing transition");
        return 1;
    }
    let (h3, a3) = step_target_fsm(&mut st, false, "err3", 2, 300.0, 900.0, true, 120.0);
    if st.state != "ALERTING" || h3 || !a3 {
        eprintln!("FAIL: fsm alerting transition");
        return 1;
    }
    let (h4, a4) = step_target_fsm(&mut st, true, "ok", 2, 300.0, 900.0, true, 130.0);
    if st.state != "RECOVERED" || h4 || a4 {
        eprintln!("FAIL: fsm recovered transition");
        return 1;
    }
    step_target_fsm(&mut st, true, "ok", 2, 300.0, 900.0, true, 140.0);
    if st.state != "HEALTHY" {
        eprintln!("FAIL: fsm healthy transition");
        return 1;
    }

    // 3. Bridge alert filtering + dedup + cooldown.
    let mut bs = BridgeState::default();
    let allowed = vec!["warn".to_string()];
    let excl_k = vec!["skip:".to_string()];
    let excl_t = vec!["ignore".to_string()];
    if filter_bridge_alert(&mut bs, "1", "k", "info", "t", &allowed, &excl_k, &excl_t, 60.0, 100.0)
        || filter_bridge_alert(&mut bs, "2", "skip:x", "warn", "t", &allowed, &excl_k, &excl_t, 60.0, 100.0)
        || filter_bridge_alert(&mut bs, "3", "k", "warn", "ignore me", &allowed, &excl_k, &excl_t, 60.0, 100.0)
        || !filter_bridge_alert(&mut bs, "4", "k", "warn", "real", &allowed, &excl_k, &excl_t, 60.0, 100.0)
        || filter_bridge_alert(&mut bs, "4", "k", "warn", "real", &allowed, &excl_k, &excl_t, 60.0, 200.0)
        || filter_bridge_alert(&mut bs, "5", "k", "warn", "real", &allowed, &excl_k, &excl_t, 60.0, 120.0)
        || !filter_bridge_alert(&mut bs, "6", "k", "warn", "real", &allowed, &excl_k, &excl_t, 60.0, 170.0)
    {
        eprintln!("FAIL: bridge filter invariants");
        return 1;
    }

    // 4. Direct-chat fail-closed alert_cmd guard.
    if !is_forbidden_direct_chat_alert_cmd("pure-discord send")
        || is_forbidden_direct_chat_alert_cmd("/usr/local/bin/safe-notifier")
    {
        eprintln!("FAIL: direct-chat alert_cmd guard");
        return 1;
    }

    println!("pure-watchdog selftest PASS");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_ok() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn fsm_transitions_debounce_heal_alert_and_recover() {
        let mut st = TargetState::default();
        // Failure #1 (< debounce=2) -> SUSPECT, no heal/alert.
        let (h1, a1) = step_target_fsm(&mut st, false, "down1", 2, 300.0, 900.0, true, 100.0);
        assert_eq!(st.state, "SUSPECT");
        assert!(!h1 && !a1);

        // Failure #2 (>= debounce=2) with heal_cmd -> HEALING.
        let (h2, a2) = step_target_fsm(&mut st, false, "down2", 2, 300.0, 900.0, true, 110.0);
        assert_eq!(st.state, "HEALING");
        assert!(h2 && !a2);

        // Failure #3 inside heal cooldown -> ALERTING.
        let (h3, a3) = step_target_fsm(&mut st, false, "down3", 2, 300.0, 900.0, true, 120.0);
        assert_eq!(st.state, "ALERTING");
        assert!(!h3 && a3);

        // Recovery -> RECOVERED -> HEALTHY.
        let (h4, a4) = step_target_fsm(&mut st, true, "ok", 2, 300.0, 900.0, true, 130.0);
        assert_eq!(st.state, "RECOVERED");
        assert!(!h4 && !a4);
        step_target_fsm(&mut st, true, "ok", 2, 300.0, 900.0, true, 140.0);
        assert_eq!(st.state, "HEALTHY");
    }

    #[test]
    fn bridge_filter_dedup_exclusions_and_cooldown() {
        let mut bs = BridgeState::default();
        let allowed = vec!["warn".to_string(), "error".to_string()];
        let excl_k = vec!["watch:stream_".to_string()];
        let excl_t = vec!["開播".to_string()];

        assert!(!filter_bridge_alert(&mut bs, "1", "a", "info", "ok", &allowed, &excl_k, &excl_t, 900.0, 100.0));
        assert!(!filter_bridge_alert(&mut bs, "2", "watch:stream_1", "warn", "x", &allowed, &excl_k, &excl_t, 900.0, 100.0));
        assert!(!filter_bridge_alert(&mut bs, "3", "sys:x", "warn", "直播開播", &allowed, &excl_k, &excl_t, 900.0, 100.0));
        assert!(filter_bridge_alert(&mut bs, "4", "sys:net", "warn", "drop", &allowed, &excl_k, &excl_t, 900.0, 100.0));
        // Duplicate id blocked.
        assert!(!filter_bridge_alert(&mut bs, "4", "sys:net", "warn", "drop", &allowed, &excl_k, &excl_t, 900.0, 200.0));
        // Same key inside cooldown blocked.
        assert!(!filter_bridge_alert(&mut bs, "5", "sys:net", "warn", "drop", &allowed, &excl_k, &excl_t, 900.0, 500.0));
        // Same key after cooldown allowed.
        assert!(filter_bridge_alert(&mut bs, "6", "sys:net", "warn", "drop", &allowed, &excl_k, &excl_t, 900.0, 1100.0));
    }

    #[test]
    fn probe_check_and_disabled_target_skipped() {
        let mut c_ok = BTreeMap::new();
        c_ok.insert("type".to_string(), JsonValue::String("probe".to_string()));
        c_ok.insert("cmd".to_string(), JsonValue::String("echo active".to_string()));
        c_ok.insert("expect_equals".to_string(), JsonValue::String("active".to_string()));
        assert!(run_single_check(&c_ok).0);

        let mut c_bad = c_ok.clone();
        c_bad.insert("expect_equals".to_string(), JsonValue::String("dead".to_string()));
        assert!(!run_single_check(&c_bad).0);

        let mut c_to = BTreeMap::new();
        c_to.insert("type".to_string(), JsonValue::String("probe".to_string()));
        c_to.insert("cmd".to_string(), JsonValue::String("sleep 3".to_string()));
        c_to.insert("timeout_s".to_string(), JsonValue::Number(0.25));
        let (ok, reason) = run_single_check(&c_to);
        assert!(!ok && reason.contains("rc=124"), "got {reason}");

        // End-to-end config with 1 enabled + 1 disabled target.
        let dir = std::env::temp_dir().join(format!("pure-wd-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_p = dir.join("wd.json");
        let st_p = dir.join("st.json");
        fs::write(
            &cfg_p,
            r#"{"defaults":{"debounce":1},"targets":[
                {"name":"ok-one","enabled":true,"checks":[{"type":"probe","cmd":"echo hi","expect_contains":"hi"}]},
                {"name":"off-one","enabled":false,"checks":[{"type":"probe","cmd":"exit 1"}]}
            ]}"#,
        )
        .unwrap();
        let sum = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!(sum.checked, 1);
        assert_eq!(sum.healthy, 1);
        assert_eq!(sum.skipped_disabled, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_shell_words_preserves_quotes_without_shell() {
        let words = split_shell_words(r#"/usr/bin/env "my tool" 'a b; rm -rf /' plain\ arg"#);
        assert_eq!(
            words,
            vec!["/usr/bin/env", "my tool", "a b; rm -rf /", "plain arg"]
        );
    }

    #[test]
    fn alert_cmd_learn_signal_and_bridge_bootstrap_parity() {
        let dir = std::env::temp_dir().join(format!("pure-wd-parity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let recorder = dir.join("record.sh");
        let alert_log = dir.join("alerts.log");
        let learn_log = dir.join("learn.jsonl");
        let events_log = dir.join("events.jsonl");
        let bridge_script = dir.join("bridge.sh");
        let cfg_p = dir.join("wd.json");
        let st_p = dir.join("st.json");

        fs::write(
            &recorder,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"{}\"\n",
                alert_log.display()
            ),
        )
        .unwrap();
        fs::write(
            &bridge_script,
            "#!/bin/sh\nprintf '{\"cursor\":\"10\",\"alerts\":[{\"id\":\"10\",\"key\":\"sys:old\",\"level\":\"warn\",\"title\":\"old\"}]}'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&recorder, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&bridge_script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let fake_sk = ["sk", "-testSecretKey1234567890abcdef"].concat();
        let cfg_json = format!(
            r#"{{
                "defaults": {{
                    "debounce": 1,
                    "alert_cmd": "{} --no-settle",
                    "chief_events_path": "{}",
                    "learn_signals_path": "{}",
                    "learn_signal_cooldown_s": 3600
                }},
                "targets": [
                    {{
                        "name": "boom",
                        "enabled": true,
                        "checks": [{{"type": "probe", "cmd": "echo 'boom token={fake_sk}' >&2; exit 1"}}]
                    }}
                ],
                "alert_bridges": [
                    {{
                        "name": "test-bridge",
                        "enabled": true,
                        "cmd": "{}",
                        "notify_alert_cmd": false,
                        "allowed_levels": ["warn"]
                    }}
                ]
            }}"#,
            recorder.display(),
            events_log.display(),
            learn_log.display(),
            bridge_script.display(),
        );
        fs::write(&cfg_p, cfg_json).unwrap();

        // Dry run must NOT execute alert_cmd or write learn_signals_path.
        let dry_sum = run_check(&cfg_p, &st_p, true).unwrap();
        assert_eq!(dry_sum.unhealthy, 1);
        assert!(!alert_log.exists());
        assert!(!learn_log.exists());

        // Real run #1: triggers alert_cmd + learn_signals_path; bridge bootstraps cursor=10 without emitting.
        let sum1 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!(sum1.alerted, 1);
        assert_eq!(sum1.bridge_emitted, 0);

        let alert_txt = fs::read_to_string(&alert_log).unwrap();
        assert!(alert_txt.contains("--no-settle"), "missing flag: {alert_txt}");
        assert!(alert_txt.contains("[pure-watchdog] boom ALERTING:"), "missing prefix: {alert_txt}");
        assert!(!alert_txt.contains(&fake_sk), "secret leaked: {alert_txt}");

        let learn_txt = fs::read_to_string(&learn_log).unwrap();
        assert!(learn_txt.contains("\"kind\":\"repeat_failure\""), "missing kind: {learn_txt}");
        assert!(learn_txt.contains("\"source\":\"pure-watchdog\""), "missing source: {learn_txt}");
        assert!(
            learn_txt.contains("\"target\":\"observe_only\""),
            "watchdog repeat_failure must not target insights: {learn_txt}"
        );
        assert!(!learn_txt.contains("\"target\":\"insights\""), "must not target insights: {learn_txt}");
        assert!(!learn_txt.contains(&fake_sk), "secret leaked: {learn_txt}");

        // Real run #2: bridge now returns id=11; notify_alert_cmd=false must emit chief_events ONLY (not alert_cmd).
        fs::write(
            &bridge_script,
            "#!/bin/sh\nprintf '{\"cursor\":\"11\",\"alerts\":[{\"id\":\"11\",\"key\":\"sys:new\",\"level\":\"warn\",\"title\":\"disk warn\",\"detail\":\"92%%\"}]}'\n",
        )
        .unwrap();
        let sum2 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!(sum2.bridge_emitted, 1);
        let events_txt = fs::read_to_string(&events_log).unwrap();
        assert!(events_txt.contains("\"key\":\"sys:new\""), "missing bridge event: {events_txt}");
        assert!(!events_txt.contains("\"key\":\"sys:old\""), "historical alert replayed: {events_txt}");
        let alert_txt2 = fs::read_to_string(&alert_log).unwrap();
        assert!(!alert_txt2.contains("disk warn"), "notify_alert_cmd=false should not invoke alert_cmd: {alert_txt2}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interval_s_throttles_healthy_targets_and_bypasses_on_expiry_or_failure() {
        let dir = std::env::temp_dir().join(format!("pure-wd-interval-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let counter = dir.join("hits.log");
        let cfg_p = dir.join("wd.json");
        let st_p = dir.join("st.json");
        let ok_flag = dir.join("ok");
        fs::write(&ok_flag, "1").unwrap();

        fs::write(
            &cfg_p,
            format!(
                r#"{{"defaults":{{"debounce":2}},"targets":[
                    {{"name":"gated","enabled":true,"interval_s":300,"checks":[
                        {{"type":"probe","cmd":"echo x >> '{}'; test -f '{}' && echo IN_SYNC","expect_equals":"IN_SYNC"}}
                    ]}}
                ]}}"#,
                counter.display(),
                ok_flag.display(),
            ),
        )
        .unwrap();

        // Run #1 executes probe and marks HEALTHY.
        let s1 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!((s1.checked, s1.healthy), (1, 1));
        assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);

        // Run #2 within interval_s skips re-running probe while keeping healthy count.
        let s2 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!((s2.checked, s2.healthy), (1, 1));
        assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);

        // Mutation: rewind last_check_ts past interval_s -> probe runs again.
        let old_ts = now_unix_secs() - 301.0;
        let (mut ts_map, bs_map) = load_state(&st_p);
        ts_map.get_mut("gated").unwrap().last_check_ts = old_ts;
        save_state(&st_p, &ts_map, &bs_map, now_unix_secs()).unwrap();
        let _ = fs::remove_file(&ok_flag);
        let s3 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!((s3.checked, s3.unhealthy), (1, 1));
        assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 2);

        // Failure state (SUSPECT) bypasses interval_s immediately so debounce stays fast.
        let s4 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!((s4.checked, s4.unhealthy), (1, 1));
        assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forbidden_direct_chat_alert_cmd_detection() {
        assert!(is_forbidden_direct_chat_alert_cmd("pure-discord send --channel ops"));
        assert!(is_forbidden_direct_chat_alert_cmd("/usr/local/bin/PURE-DISCORD send"));
        assert!(is_forbidden_direct_chat_alert_cmd(r"pure-\discord send"));
        assert!(is_forbidden_direct_chat_alert_cmd("chief-discord alert"));
        let wh_url = ["https://discord.com/api/", "webhooks/000/placeholder"].concat();
        let wh_app_url = ["https://discordapp.com/api/", "webhooks/000/placeholder"].concat();
        assert!(is_forbidden_direct_chat_alert_cmd(&format!("curl -s {wh_url}")));
        assert!(is_forbidden_direct_chat_alert_cmd(&format!("curl -s {wh_app_url}")));
        assert!(is_forbidden_direct_chat_alert_cmd("/opt/hooks/discord_webhook.sh"));
        assert!(is_forbidden_direct_chat_alert_cmd("/opt/hooks/chief-discord-webhook"));

        assert!(!is_forbidden_direct_chat_alert_cmd(""));
        assert!(!is_forbidden_direct_chat_alert_cmd("/tmp/fake_send.sh --no-settle"));
        assert!(!is_forbidden_direct_chat_alert_cmd("/tmp/discord-test/record.sh"));

        let (rc, _out, err) = run_alert_cmd("pure-discord send", "hello");
        assert_eq!(rc, 126, "expected fail-closed rc=126, got {rc} ({err})");
        assert!(err.contains("blocked forbidden direct-chat alert_cmd"), "got {err}");
    }

    #[test]
    fn quiet_alerts_empty_and_blocked_direct_chat_emit_chief_events_only() {
        let dir = std::env::temp_dir().join(format!("pure-wd-quiet-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let marker = dir.join("forbidden.ran");
        let events_log = dir.join("events.jsonl");
        let bridge_script = dir.join("bridge.sh");
        let cfg_p = dir.join("wd.json");
        let st_p = dir.join("st.json");

        let fake_pure = dir.join("pure-discord");
        let fake_chief = dir.join("chief-discord");
        let fake_hook_runner = dir.join("record.sh");
        let script_body = format!("#!/bin/sh\nprintf 'ran:%s\\n' \"$0\" >> \"{}\"\n", marker.display());
        for p in [&fake_pure, &fake_chief, &fake_hook_runner] {
            fs::write(p, &script_body).unwrap();
        }
        fs::write(
            &bridge_script,
            "#!/bin/sh\nprintf '{\"cursor\":\"1\",\"alerts\":[{\"id\":\"1\",\"key\":\"sys:init\",\"level\":\"warn\",\"title\":\"init\"}]}'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&fake_pure, &fake_chief, &fake_hook_runner, &bridge_script] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        let wh_url = ["https://discord.com/api/", "webhooks/000/placeholder"].concat();
        let cfg_json = format!(
            r#"{{
                "defaults": {{
                    "debounce": 1,
                    "alert_cmd": "",
                    "chief_events_path": "{}"
                }},
                "targets": [
                    {{
                        "name": "empty-cmd",
                        "enabled": true,
                        "checks": [{{"type": "probe", "cmd": "exit 1"}}]
                    }},
                    {{
                        "name": "block-pure",
                        "enabled": true,
                        "alert_cmd": "{} send",
                        "checks": [{{"type": "probe", "cmd": "exit 1"}}]
                    }},
                    {{
                        "name": "block-chief",
                        "enabled": true,
                        "alert_cmd": "{}",
                        "checks": [{{"type": "probe", "cmd": "exit 1"}}]
                    }},
                    {{
                        "name": "block-webhook",
                        "enabled": true,
                        "alert_cmd": "{} {}",
                        "checks": [{{"type": "probe", "cmd": "exit 1"}}]
                    }}
                ],
                "alert_bridges": [
                    {{
                        "name": "quiet-bridge",
                        "enabled": true,
                        "cmd": "{}",
                        "notify_alert_cmd": true,
                        "alert_cmd": "{} send",
                        "allowed_levels": ["warn"]
                    }}
                ]
            }}"#,
            events_log.display(),
            fake_pure.display(),
            fake_chief.display(),
            fake_hook_runner.display(),
            wh_url,
            bridge_script.display(),
            fake_pure.display(),
        );
        fs::write(&cfg_p, cfg_json).unwrap();

        // Run #1: targets fire (1 empty + 3 forbidden); bridge bootstraps cursor=1.
        let sum1 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!(sum1.alerted, 4);
        assert_eq!(sum1.bridge_emitted, 0);
        assert!(!marker.exists(), "forbidden direct-chat alert_cmd executed!");

        let events1 = fs::read_to_string(&events_log).unwrap();
        for tgt in ["empty-cmd", "block-pure", "block-chief", "block-webhook"] {
            assert!(
                events1.contains(&format!("\"key\":\"{tgt}\"")),
                "missing chief event for {tgt}: {events1}"
            );
        }

        // Run #2: bridge emits id=2 with notify_alert_cmd=true and forbidden alert_cmd.
        fs::write(
            &bridge_script,
            "#!/bin/sh\nprintf '{\"cursor\":\"2\",\"alerts\":[{\"id\":\"2\",\"key\":\"sys:b2\",\"level\":\"warn\",\"title\":\"bridge alert\"}]}'\n",
        )
        .unwrap();
        let sum2 = run_check(&cfg_p, &st_p, false).unwrap();
        assert_eq!(sum2.bridge_emitted, 1);
        assert!(!marker.exists(), "bridge forbidden direct-chat alert_cmd executed!");

        let events2 = fs::read_to_string(&events_log).unwrap();
        assert!(
            events2.contains("\"key\":\"sys:b2\""),
            "missing bridge chief event: {events2}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_cmd_timeout_does_not_block_on_grandchild_pipes() {
        let start = Instant::now();
        let (rc, _, _) = run_cmd_timeout("sh", &["-c", "sleep 4 & sleep 10"], 0.5, &[]);
        assert_eq!(rc, 124);
        assert!(
            start.elapsed() < Duration::from_millis(2200),
            "run_cmd_timeout blocked on grandchild pipes: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if std::env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out, _) = run_cmd_timeout("sh", &["-c", "cat"], 1.5, &[]);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = std::env::current_exe().unwrap();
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
}
