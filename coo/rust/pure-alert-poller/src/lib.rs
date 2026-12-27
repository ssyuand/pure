//! Parameterized read-only SSH/SQLite alert poller bridge for `pure-watchdog`.
//! Zero hardcoded hostnames, IPs, VM names, or credentials.

pub use pure_common::json;

use json::{JsonValue, push_json_str};
use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
        "import json, sqlite3, sys",
        "cur = sys.argv[1] if len(sys.argv) > 1 else \"\"",
        &format!("c = sqlite3.connect(\"file:{db_path}?mode=ro\", uri=True, timeout=3)"),
        "row = c.execute(\"SELECT COALESCE(MAX(id), 0) FROM alerts\").fetchone()",
        "max_id = int(row[0] or 0) if row else 0",
        "alerts = []",
        "online_max_id = {}",
        "if cur.isdigit():",
        "    rows = c.execute(\"SELECT id, key, level, title, detail, updated FROM alerts WHERE id > ? ORDER BY id ASC LIMIT 50\", (int(cur),)).fetchall()",
        &format!("    alerts = [{{\"id\": int(r[0]), \"key\": str(r[1] or \"\"), \"level\": str(r[2] or \"\"), \"title\": str(r[3] or \"\"), \"detail\": str(r[4] or \"\"), \"ts\": int((r[5] or 0) // 1000), \"source\": {source:?}}} for r in rows]"),
        "    if rows:",
        "        max_id = max(max_id, int(rows[-1][0]))",
        "    for k, mid in c.execute(\"SELECT key, MAX(id) FROM alerts WHERE substr(key, 1, 6) = 'watch:' AND substr(key, -7) = '_online' GROUP BY key\").fetchall():",
        "        if k and mid is not None:",
        "            online_max_id[str(k)] = int(mid)",
        "print(json.dumps({\"cursor\": str(max_id), \"alerts\": alerts, \"online_max_id\": online_max_id}, ensure_ascii=False))",
    ]
    .join("\n");
    let inner = format!("sudo python3 -c {} {}", shell_quote(&py), shell_quote(cursor));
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
        ssh_target.to_string(),
        remote_cmd.to_string(),
    ]
}

pub fn run_ssh_poll(
    ssh_target: &str,
    lima_vm: Option<&str>,
    db_path: &str,
    source: &str,
    cursor: &str,
    timeout_s: f64,
) -> Result<(String, Vec<AlertRow>, usize), (i32, String)> {
    if !cursor.is_empty() && !cursor.bytes().all(|b| b.is_ascii_digit()) {
        return Err((2, format!("invalid cursor: '{cursor}'")));
    }
    let remote_cmd = build_remote_cmd(lima_vm, db_path, source, cursor);
    let ssh_args = build_ssh_args(ssh_target, &remote_cmd);
    let mut child = Command::new("ssh")
        .args(&ssh_args)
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

    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(1.0));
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

    let val = json::parse(&out_s).map_err(|e| (1, format!("invalid JSON: {}", e.message)))?;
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
                .filter_map(|v| AlertRow::from_json(v, source))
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
}
