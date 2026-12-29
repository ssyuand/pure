//! Parameterized read-only SSH/SQLite alert poller bridge for `pure-watchdog`.
//! Zero hardcoded hostnames, IPs, VM names, or credentials.

pub use pure_common::json;

use json::{JsonValue, push_json_str};
use pure_common::time::{now_ts, parse_iso_date_days};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Optional out-of-git alert waiver entry loaded from `~/.config/pure/alert-waivers.json`
/// (or `PURE_ALERT_WAIVERS_FILE`). Missing `reason` or malformed JSON fails open so real
/// alerts are never silently swallowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertWaiver {
    pub key: String,
    pub source: Option<String>,
    pub levels: Option<Vec<String>>,
    pub reason: String,
    pub expires_at: String,
    expires_days: i64,
}

const DEFAULT_WAIVER_LEVEL: &str = "warn";
/// Cap waiver lifetime so far-future dates (e.g. `2099-12-31`) cannot become de-facto permanent mutes.
pub const MAX_WAIVER_HORIZON_DAYS: i64 = 365;

impl AlertWaiver {
    fn matches_level(&self, level: &str) -> bool {
        let lvl = level.trim().to_ascii_lowercase();
        match &self.levels {
            Some(list) => list.iter().any(|allowed| allowed == &lvl),
            None => lvl == DEFAULT_WAIVER_LEVEL,
        }
    }
}

pub fn resolve_alert_waivers_path() -> Option<PathBuf> {
    if let Ok(raw) = env::var("PURE_ALERT_WAIVERS_FILE") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(PathBuf::from(trimmed));
    }
    let home = env::var("HOME").ok()?;
    Some(PathBuf::from(home).join(".config/pure/alert-waivers.json"))
}

pub fn today_utc_days() -> i64 {
    (now_ts().floor() as i64).div_euclid(86_400)
}

/// Parses a JSON array of `{"key","source"?,"levels"?,"reason","expires_at"}` waivers using today (UTC).
/// Invalid top-level JSON returns `Err` (fail-open). Individual entries missing `key`,
/// non-empty `reason`, valid ISO `expires_at` (`YYYY-MM-DD`), or exceeding `MAX_WAIVER_HORIZON_DAYS`
/// are skipped with warnings. When `levels` is omitted, only `"warn"` alerts are waived.
pub fn parse_alert_waivers_json(raw: &str, warnings: &mut Vec<String>) -> Result<Vec<AlertWaiver>, String> {
    parse_alert_waivers_json_with_today(raw, warnings, today_utc_days())
}

/// Deterministic variant of `parse_alert_waivers_json` taking explicit `today_days` (UTC epoch days).
pub fn parse_alert_waivers_json_with_today(
    raw: &str,
    warnings: &mut Vec<String>,
    today_days: i64,
) -> Result<Vec<AlertWaiver>, String> {
    let val = json::parse(raw).map_err(|e| format!("invalid JSON: {}", e.message))?;
    let Some(arr) = val.as_array() else {
        return Err("expected top-level JSON array".to_string());
    };
    let mut out = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            warnings.push(format!("waiver[{idx}] skipped: expected JSON object"));
            continue;
        };
        let key = obj
            .get("key")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(key) = key else {
            warnings.push(format!("waiver[{idx}] skipped: missing non-empty 'key'"));
            continue;
        };
        let reason = obj
            .get("reason")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(reason) = reason else {
            warnings.push(format!(
                "waiver[{idx}] for key='{key}' skipped: missing required non-empty 'reason'"
            ));
            continue;
        };
        let source = match obj.get("source") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => {
                let t = s.trim();
                if t.is_empty() { None } else { Some(t.to_string()) }
            }
            Some(_) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: 'source' must be a string"
                ));
                continue;
            }
        };
        let levels = match obj.get("levels") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Array(arr)) => {
                if arr.is_empty() {
                    warnings.push(format!(
                        "waiver[{idx}] for key='{key}' skipped: 'levels' array must not be empty"
                    ));
                    continue;
                }
                let mut parsed = Vec::with_capacity(arr.len());
                let mut bad_level = false;
                for item in arr {
                    let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                        warnings.push(format!(
                            "waiver[{idx}] for key='{key}' skipped: 'levels' entries must be non-empty strings"
                        ));
                        bad_level = true;
                        break;
                    };
                    parsed.push(s.to_ascii_lowercase());
                }
                if bad_level {
                    continue;
                }
                Some(parsed)
            }
            Some(_) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: 'levels' must be an array of strings"
                ));
                continue;
            }
        };
        let (expires_at, expires_days) = match obj.get("expires_at") {
            Some(JsonValue::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    warnings.push(format!(
                        "waiver[{idx}] for key='{key}' skipped: required 'expires_at' is empty (permanent waivers rejected)"
                    ));
                    continue;
                } else if let Some(days) = parse_iso_date_days(t) {
                    if days > today_days + MAX_WAIVER_HORIZON_DAYS {
                        warnings.push(format!(
                            "waiver[{idx}] for key='{key}' skipped: expires_at '{t}' exceeds max horizon of {MAX_WAIVER_HORIZON_DAYS} days (fail-open)"
                        ));
                        continue;
                    }
                    (t.to_string(), days)
                } else {
                    warnings.push(format!(
                        "waiver[{idx}] for key='{key}' skipped: invalid expires_at '{t}' (expected YYYY-MM-DD)"
                    ));
                    continue;
                }
            }
            None | Some(JsonValue::Null) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: missing required 'expires_at' (permanent waivers rejected)"
                ));
                continue;
            }
            Some(_) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: 'expires_at' must be YYYY-MM-DD string"
                ));
                continue;
            }
        };
        out.push(AlertWaiver {
            key: key.to_string(),
            source,
            levels,
            reason: reason.to_string(),
            expires_at,
            expires_days,
        });
    }
    Ok(out)
}

/// Loads waivers from `path`. Absent file returns empty with no warnings; read/parse
/// errors emit warnings and return empty (fail-open so real alerts are never swallowed).
pub fn load_alert_waivers_from(path: &Path) -> (Vec<AlertWaiver>, Vec<String>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return (Vec::new(), Vec::new()),
        Err(err) => {
            return (
                Vec::new(),
                vec![format!("cannot read alert-waivers {}: {err} (fail-open)", path.display())],
            );
        }
    };
    let mut warnings = Vec::new();
    match parse_alert_waivers_json(&raw, &mut warnings) {
        Ok(waivers) => (waivers, warnings),
        Err(err) => {
            warnings.push(format!(
                "invalid alert-waivers {}: {err} (fail-open)",
                path.display()
            ));
            (Vec::new(), warnings)
        }
    }
}

pub fn load_alert_waivers() -> (Vec<AlertWaiver>, Vec<String>) {
    let Some(path) = resolve_alert_waivers_path() else {
        return (Vec::new(), Vec::new());
    };
    load_alert_waivers_from(&path)
}

/// Suppresses alerts matching active (unexpired) waivers. Expired waivers emit a
/// `"waiver expired"` warning and do NOT waive matching alerts.
pub fn apply_alert_waivers(
    alerts: Vec<AlertRow>,
    waivers: &[AlertWaiver],
    today_days: i64,
) -> (Vec<AlertRow>, Vec<(AlertRow, String)>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut active = Vec::with_capacity(waivers.len());
    for w in waivers {
        if w.expires_days < today_days {
            warnings.push(format!(
                "waiver expired for key='{}' (expires_at={}, reason={}) - alert NOT waived",
                w.key,
                w.expires_at,
                w.reason
            ));
            continue;
        }
        active.push(w);
    }

    let mut kept = Vec::with_capacity(alerts.len());
    let mut waived = Vec::new();
    for a in alerts {
        if let Some(w) = active.iter().find(|w| {
            w.key == a.key
                && w.source.as_deref().is_none_or(|src| src == a.source)
                && w.matches_level(&a.level)
        }) {
            waived.push((a, w.reason.clone()));
        } else {
            kept.push(a);
        }
    }
    (kept, waived, warnings)
}

/// Parses a polled JSON payload (`{"cursor","alerts","online_max_id"?}`) and applies
/// superseded-offline suppression.
pub fn parse_poll_payload(
    raw: &str,
    default_source: &str,
) -> Result<(String, Vec<AlertRow>, usize), (i32, String)> {
    let val = json::parse(raw).map_err(|e| (1, format!("invalid JSON: {}", e.message)))?;
    let Some(obj) = val.as_object() else {
        return Err((1, "unexpected JSON shape from remote poller".to_string()));
    };
    let Some(cur_val) = obj.get("cursor") else {
        return Err((1, "missing cursor in remote JSON".to_string()));
    };
    let out_cursor = match cur_val {
        JsonValue::String(s) => s.clone(),
        JsonValue::Number(n) => format!("{}", *n as i64),
        _ => return Err((1, "invalid cursor type".to_string())),
    };
    let raw_alerts: Vec<AlertRow> = obj
        .get("alerts")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| AlertRow::from_json(v, default_source))
                .collect()
        })
        .unwrap_or_default();
    let mut online_map = BTreeMap::new();
    if let Some(om) = obj.get("online_max_id").and_then(JsonValue::as_object) {
        for (k, v) in om {
            if let Some(n) = v.as_f64() {
                online_map.insert(k.clone(), n as i64);
            }
        }
    }
    let (filtered, suppressed) = suppress_superseded_offline(raw_alerts, Some(&online_map));
    Ok((out_cursor, filtered, suppressed))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRow {
    pub id: i64,
    pub key: String,
    pub level: String,
    pub title: String,
    pub detail: String,
    pub ts: i64,
    pub source: String,
}

impl AlertRow {
    pub fn from_json(val: &JsonValue, default_source: &str) -> Option<Self> {
        let obj = val.as_object()?;
        let id = obj.get("id").and_then(JsonValue::as_f64).map(|n| n as i64)?;
        let key = obj.get("key").and_then(JsonValue::as_str).unwrap_or("").to_string();
        let level = obj.get("level").and_then(JsonValue::as_str).unwrap_or("").to_string();
        let title = obj.get("title").and_then(JsonValue::as_str).unwrap_or("").to_string();
        let detail = obj.get("detail").and_then(JsonValue::as_str).unwrap_or("").to_string();
        let ts = obj.get("ts").and_then(JsonValue::as_f64).map(|n| n as i64).unwrap_or(0);
        let source = obj
            .get("source")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_source)
            .to_string();
        Some(Self {
            id,
            key,
            level,
            title,
            detail,
            ts,
            source,
        })
    }

    pub fn to_json(&self) -> String {
        let mut out = format!("{{\"id\":{},\"key\":", self.id);
        push_json_str(&mut out, &self.key);
        out.push_str(",\"level\":");
        push_json_str(&mut out, &self.level);
        out.push_str(",\"title\":");
        push_json_str(&mut out, &self.title);
        out.push_str(",\"detail\":");
        push_json_str(&mut out, &self.detail);
        out.push_str(&format!(",\"ts\":{},\"source\":", self.ts));
        push_json_str(&mut out, &self.source);
        out.push('}');
        out
    }
}

fn offline_to_online_key(key: &str) -> Option<String> {
    if key.starts_with("watch:")
        && key.ends_with("_offline")
        && key.len() > "watch:_offline".len()
    {
        let prefix = &key[..key.len() - "_offline".len()];
        Some(format!("{prefix}_online"))
    } else {
        None
    }
}

/// Suppresses `watch:<name>_offline` alerts already superseded by a newer matching
/// `watch:<name>_online` row (by `id` or `ts` within the batch, or `online_max_id` from DB).
pub fn suppress_superseded_offline(
    alerts: Vec<AlertRow>,
    online_max_id: Option<&BTreeMap<String, i64>>,
) -> (Vec<AlertRow>, usize) {
    let mut max_online_id: BTreeMap<String, i64> = BTreeMap::new();
    let mut max_online_ts: BTreeMap<String, i64> = BTreeMap::new();

    if let Some(map) = online_max_id {
        for (k, &v) in map {
            if k.starts_with("watch:") && k.ends_with("_online") {
                let entry = max_online_id.entry(k.clone()).or_insert(i64::MIN);
                if v > *entry {
                    *entry = v;
                }
            }
        }
    }
    for a in &alerts {
        if a.key.starts_with("watch:")
            && a.key.ends_with("_online")
            && a.key.len() > "watch:_online".len()
        {
            let e_id = max_online_id.entry(a.key.clone()).or_insert(i64::MIN);
            if a.id > *e_id {
                *e_id = a.id;
            }
            let e_ts = max_online_ts.entry(a.key.clone()).or_insert(i64::MIN);
            if a.ts > *e_ts {
                *e_ts = a.ts;
            }
        }
    }

    let mut kept = Vec::with_capacity(alerts.len());
    let mut suppressed = 0usize;
    for a in alerts {
        if let Some(online_k) = offline_to_online_key(&a.key) {
            let sup_by_id = max_online_id.get(&online_k).is_some_and(|&on_id| on_id > a.id);
            let sup_by_ts = max_online_ts.get(&online_k).is_some_and(|&on_ts| on_ts > a.ts);
            if sup_by_id || sup_by_ts {
                suppressed += 1;
                continue;
            }
        }
        kept.push(a);
    }
    (kept, suppressed)
}

pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn build_remote_cmd(lima_vm: Option<&str>, db_path: &str, source: &str, cursor: &str) -> String {
    let py = [
        "import json, sqlite3, sys, urllib.parse",
        "cur = sys.argv[1] if len(sys.argv) > 1 else \"\"",
        "db_path = sys.argv[2]",
        "source = sys.argv[3]",
        "c = sqlite3.connect(\"file:\" + urllib.parse.quote(db_path, safe=\"/\") + \"?mode=ro\", uri=True, timeout=3)",
        "row = c.execute(\"SELECT COALESCE(MAX(id), 0) FROM alerts\").fetchone()",
        "max_id = int(row[0] or 0) if row else 0",
        "alerts = []",
        "online_max_id = {}",
        "if cur.isdigit():",
        "    rows = c.execute(\"SELECT id, key, level, title, detail, updated FROM alerts WHERE id > ? ORDER BY id ASC LIMIT 50\", (int(cur),)).fetchall()",
        "    alerts = [{\"id\": int(r[0]), \"key\": str(r[1] or \"\"), \"level\": str(r[2] or \"\"), \"title\": str(r[3] or \"\"), \"detail\": str(r[4] or \"\"), \"ts\": int((r[5] or 0) // 1000), \"source\": source} for r in rows]",
        "    if rows:",
        "        max_id = max(max_id, int(rows[-1][0]))",
        "    for k, mid in c.execute(\"SELECT key, MAX(id) FROM alerts WHERE substr(key, 1, 6) = 'watch:' AND substr(key, -7) = '_online' GROUP BY key\").fetchall():",
        "        if k and mid is not None:",
        "            online_max_id[str(k)] = int(mid)",
        "print(json.dumps({\"cursor\": str(max_id), \"alerts\": alerts, \"online_max_id\": online_max_id}, ensure_ascii=False))",
    ]
    .join("\n");
    let inner = format!(
        "sudo -n python3 -c {} {} {} {}",
        shell_quote(&py),
        shell_quote(cursor),
        shell_quote(db_path),
        shell_quote(source),
    );
    match lima_vm.map(str::trim).filter(|s| !s.is_empty()) {
        Some(vm) => format!("/opt/homebrew/bin/limactl shell {} -- {inner}", shell_quote(vm)),
        None => inner,
    }
}

pub fn build_ssh_args(ssh_target: &str, remote_cmd: &str) -> Vec<String> {
    vec![
        "-o".to_string(),
        "ConnectTimeout=5".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=3".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=2".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "--".to_string(),
        ssh_target.to_string(),
        remote_cmd.to_string(),
    ]
}

pub const MAX_TIMEOUT_S: f64 = 86_400.0;

pub fn run_ssh_poll(
    ssh_target: &str,
    lima_vm: Option<&str>,
    db_path: &str,
    source: &str,
    cursor: &str,
    timeout_s: f64,
) -> Result<(String, Vec<AlertRow>, usize), (i32, String)> {
    if ssh_target.is_empty() || ssh_target.starts_with('-') {
        return Err((2, format!("invalid ssh target: '{ssh_target}'")));
    }
    if lima_vm.map(str::trim).is_some_and(|v| v.starts_with('-')) {
        return Err((2, format!("invalid lima vm: '{}'", lima_vm.unwrap_or(""))));
    }
    if !timeout_s.is_finite() || timeout_s <= 0.0 || timeout_s > MAX_TIMEOUT_S {
        return Err((2, format!("invalid timeout: {timeout_s}")));
    }
    let timeout_dur = Duration::try_from_secs_f64(timeout_s.max(1.0))
        .map_err(|_| (2, format!("invalid timeout: {timeout_s}")))?;
    let deadline = Instant::now()
        .checked_add(timeout_dur)
        .ok_or_else(|| (2, format!("invalid timeout: {timeout_s}")))?;
    if !cursor.is_empty() && !cursor.bytes().all(|b| b.is_ascii_digit()) {
        return Err((2, format!("invalid cursor: '{cursor}'")));
    }
    let remote_cmd = build_remote_cmd(lima_vm, db_path, source, cursor);
    let ssh_args = build_ssh_args(ssh_target, &remote_cmd);
    let mut child = Command::new("ssh")
        .args(&ssh_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| (127, e.to_string()))?;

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

    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default())
        .trim()
        .to_string();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default())
        .trim()
        .to_string();
    if timed_out {
        return Err((124, format!("ssh timeout after {timeout_s:.1}s")));
    }
    let rc = status.and_then(|s| s.code()).unwrap_or(1);
    if rc != 0 {
        let msg = if !err_s.is_empty() {
            err_s
        } else if !out_s.is_empty() {
            out_s
        } else {
            format!("ssh rc={rc}")
        };
        return Err((rc, msg.chars().take(200).collect()));
    }

    parse_poll_payload(&out_s, source)
}

pub fn run_selftest() -> i32 {
    let mk = |id, key: &str, level: &str, title: &str, ts| AlertRow {
        id,
        key: key.to_string(),
        level: level.to_string(),
        title: title.to_string(),
        detail: String::new(),
        ts,
        source: "test".to_string(),
    };

    // 1. Persistent unrecovered offline emits
    let (k1, s1) = suppress_superseded_offline(
        vec![
            mk(10, "watch:s01_offline", "bad", "off", 1000),
            mk(11, "watch:s01_bad", "bad", "bad", 1005),
        ],
        None,
    );
    if k1.iter().map(|a| a.id).collect::<Vec<_>>() != vec![10, 11] || s1 != 0 {
        eprintln!("FAIL: persistent");
        return 1;
    }

    // 2. Prior recovery must NOT suppress later outage
    let (k2, s2) = suppress_superseded_offline(
        vec![
            mk(5, "watch:s01_online", "info", "on", 900),
            mk(12, "watch:s01_offline", "bad", "off", 1200),
        ],
        None,
    );
    if k2.iter().map(|a| a.id).collect::<Vec<_>>() != vec![5, 12] || s2 != 0 {
        eprintln!("FAIL: reoutage");
        return 1;
    }

    // 3. Flap offline -> online -> offline suppresses only first offline
    let (k3, s3) = suppress_superseded_offline(
        vec![
            mk(1, "watch:s01_offline", "bad", "off1", 100),
            mk(2, "watch:s01_online", "info", "on", 110),
            mk(3, "watch:s01_offline", "bad", "off2", 200),
        ],
        None,
    );
    if k3.iter().map(|a| a.id).collect::<Vec<_>>() != vec![2, 3] || s3 != 1 {
        eprintln!("FAIL: flap");
        return 1;
    }

    // 4. Non-matching keys never suppressed
    let (k4, s4) = suppress_superseded_offline(
        vec![
            mk(1, "watch:_offline", "bad", "x", 10),
            mk(2, "watch:_online", "info", "y", 20),
            mk(3, "watch:s01_offline_extra", "bad", "z", 10),
        ],
        None,
    );
    if k4.len() != 3 || s4 != 0 {
        eprintln!("FAIL: odd keys");
        return 1;
    }

    // 5. Same-second transient offline+online suppressed
    let (k5, s5) = suppress_superseded_offline(
        vec![
            mk(20, "watch:s01_offline", "bad", "off", 1000),
            mk(21, "watch:s01_online", "info", "on", 1000),
        ],
        None,
    );
    if k5.iter().map(|a| a.id).collect::<Vec<_>>() != vec![21] || s5 != 1 {
        eprintln!("FAIL: transient");
        return 1;
    }

    // 6. Superseded by DB online_max_id
    let mut om = BTreeMap::new();
    om.insert("watch:exit_online".to_string(), 31);
    let (k6, s6) = suppress_superseded_offline(
        vec![mk(30, "watch:exit_offline", "bad", "off", 1000)],
        Some(&om),
    );
    if !k6.is_empty() || s6 != 1 {
        eprintln!("FAIL: online_max_id");
        return 1;
    }

    // 7. Non-digit cursor rejected with rc=2
    let bad = run_ssh_poll("example", None, "/var/lib/netlog/netlog.db", "test", "abc", 1.0);
    if !matches!(bad, Err((2, _))) {
        eprintln!("FAIL: invalid cursor not rejected");
        return 1;
    }

    println!("SELFTEST_OK checks=7");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_seven_checks() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn ssh_args_do_not_bypass_control_master() {
        let args = build_ssh_args("host-alias", "echo ok");
        let joined = args.join(" ");
        let forbidden = ["ControlMaster", "=no"].concat();
        assert!(!joined.contains(&forbidden), "must not pass {forbidden}: {joined}");
        assert!(joined.contains("BatchMode=yes"));
        assert!(joined.contains("ConnectTimeout=5"));
    }

    #[test]
    fn alert_waivers_pos_neg_expired_missing_reason_malformed_and_mutation() {
        let mk = |id, key: &str, source: &str| AlertRow {
            id,
            key: key.to_string(),
            level: "warn".to_string(),
            title: key.to_string(),
            detail: String::new(),
            ts: 1000,
            source: source.to_string(),
        };
        let today = parse_iso_date_days("2026-12-29").unwrap();

        // 1. Positive: matching key+source waived, non-matching key or source NOT waived.
        let mut warns = Vec::new();
        let waivers = parse_alert_waivers_json_with_today(
            r#"[
  {"key":"temp:cpu","source":"node-a","reason":"Known cooling limit","expires_at":"2027-03-29"},
  {"key":"global:noisy","reason":"Noisy upstream heartbeat","expires_at":"2027-03-29"}
]"#,
            &mut warns,
            today,
        )
        .unwrap();
        assert!(warns.is_empty(), "unexpected warnings: {warns:?}");
        let alerts = vec![
            mk(1, "temp:cpu", "node-a"),
            mk(2, "temp:cpu", "node-b"),
            mk(3, "disk:full", "node-a"),
            mk(4, "global:noisy", "any-src"),
        ];
        let (kept, waived, w2) = apply_alert_waivers(alerts.clone(), &waivers, today);
        assert!(w2.is_empty(), "unexpected expiry warnings: {w2:?}");
        assert_eq!(kept.iter().map(|a| a.id).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(waived.len(), 2);
        assert_eq!(waived[0].0.id, 1);
        assert_eq!(waived[0].1, "Known cooling limit");
        assert_eq!(waived[1].0.id, 4);

        // 2. Boundary: expires_at == today UTC is still active.
        let mut wb = Vec::new();
        let same_day = parse_alert_waivers_json_with_today(
            r#"[{"key":"temp:cpu","source":"node-a","reason":"Valid through today","expires_at":"2026-12-29"}]"#,
            &mut wb,
            today,
        )
        .unwrap();
        let (kept_sd, waived_sd, w_sd) = apply_alert_waivers(vec![mk(1, "temp:cpu", "node-a")], &same_day, today);
        assert!(kept_sd.is_empty());
        assert_eq!(waived_sd.len(), 1);
        assert!(w_sd.is_empty());

        // 3. Expired waiver must NOT waive and must emit "waiver expired" warning.
        let mut we = Vec::new();
        let expired = parse_alert_waivers_json_with_today(
            r#"[{"key":"temp:cpu","source":"node-a","reason":"Old waiver","expires_at":"2026-12-28"}]"#,
            &mut we,
            today,
        )
        .unwrap();
        let (kept_exp, waived_exp, exp_warns) = apply_alert_waivers(vec![mk(1, "temp:cpu", "node-a")], &expired, today);
        assert_eq!(kept_exp.len(), 1);
        assert!(waived_exp.is_empty());
        assert!(
            exp_warns.iter().any(|w| w.contains("waiver expired")),
            "expected 'waiver expired' warning, got {exp_warns:?}"
        );

        // 4. Missing or blank reason must be rejected/skipped with warning (never waive silently).
        let mut wm = Vec::new();
        let no_reason = parse_alert_waivers_json(
            r#"[
  {"key":"temp:cpu","source":"node-a"},
  {"key":"disk:full","reason":"   "}
]"#,
            &mut wm,
        )
        .unwrap();
        assert!(no_reason.is_empty());
        assert_eq!(wm.len(), 2);
        let (kept_nr, waived_nr, _) = apply_alert_waivers(vec![mk(1, "temp:cpu", "node-a")], &no_reason, today);
        assert_eq!(kept_nr.len(), 1);
        assert!(waived_nr.is_empty());

        // 5. Malformed JSON fails open (empty waivers + warning; alert NOT waived).
        let dir = std::env::temp_dir().join(format!("pure-alert-waivers-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bad_file = dir.join("bad.json");
        fs::write(&bad_file, "{not valid json").unwrap();
        let (loaded_bad, bad_warns) = load_alert_waivers_from(&bad_file);
        assert!(loaded_bad.is_empty());
        assert!(bad_warns.iter().any(|w| w.contains("fail-open")), "got {bad_warns:?}");
        let (kept_bad, waived_bad, _) = apply_alert_waivers(vec![mk(1, "temp:cpu", "node-a")], &loaded_bad, today);
        assert_eq!(kept_bad.len(), 1);
        assert!(waived_bad.is_empty());

        // Absent file skips quietly with no warnings.
        let (loaded_abs, abs_warns) = load_alert_waivers_from(&dir.join("absent.json"));
        assert!(loaded_abs.is_empty());
        assert!(abs_warns.is_empty());

        // 6. Mutation: removing waiver flips waived -> passed through.
        let (kept_mut, waived_mut, _) = apply_alert_waivers(alerts, &[], today);
        assert_eq!(kept_mut.len(), 4);
        assert!(waived_mut.is_empty());

        // 7. parse_poll_payload handles online_max_id suppression cleanly.
        let payload = r#"{"cursor":"42","alerts":[{"id":1,"key":"temp:cpu","level":"warn","title":"hot","detail":"80C","ts":1000,"source":"node-a"},{"id":2,"key":"watch:s1_offline","level":"bad","title":"off","detail":"","ts":1000,"source":"node-a"}],"online_max_id":{"watch:s1_online":3}}"#;
        let (cur, parsed, sup) = parse_poll_payload(payload, "node-a").unwrap();
        assert_eq!(cur, "42");
        assert_eq!(sup, 1);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].key, "temp:cpu");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn alert_waivers_level_scoping_and_required_expiry() {
        let mk = |id, key: &str, level: &str, detail: &str, source: &str| AlertRow {
            id,
            key: key.to_string(),
            level: level.to_string(),
            title: key.to_string(),
            detail: detail.to_string(),
            ts: 1000,
            source: source.to_string(),
        };
        let today = parse_iso_date_days("2026-12-29").unwrap();

        // 1. Omitted `levels` defaults strictly to ["warn"]: critical/bad/error MUST pass through.
        let mut w1 = Vec::new();
        let default_warn = parse_alert_waivers_json_with_today(
            r#"[{"key":"recorder:cpu_temp","source":"livepilot","reason":"Cooling limit","expires_at":"2027-03-29"}]"#,
            &mut w1,
            today,
        )
        .unwrap();
        assert!(w1.is_empty(), "unexpected warnings: {w1:?}");
        let alerts = vec![
            mk(1, "recorder:cpu_temp", "warn", "82.0C", "livepilot"),
            mk(2, "recorder:cpu_temp", "critical", "105.0C", "livepilot"),
            mk(3, "recorder:cpu_temp", "bad", "100.0C", "livepilot"),
            mk(4, "recorder:cpu_temp", "error", "sensor fail", "livepilot"),
        ];
        let (kept, waived, _) = apply_alert_waivers(alerts, &default_warn, today);
        assert_eq!(waived.iter().map(|(a, _)| a.id).collect::<Vec<_>>(), vec![1]);
        assert_eq!(kept.iter().map(|a| a.id).collect::<Vec<_>>(), vec![2, 3, 4]);

        // 2. Explicit `levels` allows only listed levels (case-insensitive).
        let mut w2 = Vec::new();
        let explicit = parse_alert_waivers_json_with_today(
            r#"[{"key":"recorder:cpu_temp","source":"livepilot","levels":["WARN","bad"],"reason":"Scoped","expires_at":"2027-03-29"}]"#,
            &mut w2,
            today,
        )
        .unwrap();
        assert!(w2.is_empty());
        let (kept_e, waived_e, _) = apply_alert_waivers(
            vec![
                mk(1, "recorder:cpu_temp", "warn", "82.0C", "livepilot"),
                mk(2, "recorder:cpu_temp", "bad", "90.0C", "livepilot"),
                mk(3, "recorder:cpu_temp", "critical", "105.0C", "livepilot"),
            ],
            &explicit,
            today,
        );
        assert_eq!(waived_e.iter().map(|(a, _)| a.id).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(kept_e.iter().map(|a| a.id).collect::<Vec<_>>(), vec![3]);

        // 3. Permanent waivers (missing, null, empty expires_at) MUST be rejected with warnings.
        let mut wp = Vec::new();
        let perm = parse_alert_waivers_json_with_today(
            r#"[
  {"key":"a","reason":"no expiry field"},
  {"key":"b","reason":"null expiry","expires_at":null},
  {"key":"c","reason":"blank expiry","expires_at":"   "},
  {"key":"d","reason":"invalid levels","levels":[],"expires_at":"2027-03-29"}
]"#,
            &mut wp,
            today,
        )
        .unwrap();
        assert!(perm.is_empty(), "permanent/invalid waivers must be rejected: {perm:?}");
        assert_eq!(wp.len(), 4);
        assert!(wp.iter().any(|w| w.contains("permanent waivers rejected")));

        // 4. Horizon cap: <= 365 days accepted, 366 days and 2099-12-31 rejected (fail-open).
        let mut wh = Vec::new();
        let horizon = parse_alert_waivers_json_with_today(
            r#"[
  {"key":"ok:365d","reason":"Annual maintenance window","expires_at":"2027-12-29"},
  {"key":"bad:366d","reason":"Too far out","expires_at":"2027-12-30"},
  {"key":"bad:2099","reason":"Effectively permanent","expires_at":"2099-12-31"}
]"#,
            &mut wh,
            today,
        )
        .unwrap();
        assert_eq!(horizon.len(), 1);
        assert_eq!(horizon[0].key, "ok:365d");
        assert_eq!(wh.len(), 2);
        assert!(wh.iter().all(|w| w.contains("exceeds max horizon of 365 days")));
    }
}
