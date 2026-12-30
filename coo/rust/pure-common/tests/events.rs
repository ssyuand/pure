use pure_common::events::{
    CHIEF_EVENTS_CURSOR_REL, CHIEF_EVENTS_DEFAULT_REL, ChiefEventEnvelope, ChiefEventKind,
    append_chief_event, fnv1a_short, fnv1a64, parse_event_ts, patrol_issues_fnv1a,
    resolve_patrol_fingerprint,
};
use pure_common::json::{self, JsonValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-common-events-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn constants_and_fnv1a_match_legacy_values() {
    assert_eq!(
        CHIEF_EVENTS_DEFAULT_REL,
        ".local/state/tmux-ai/chief-events.jsonl"
    );
    assert_eq!(
        CHIEF_EVENTS_CURSOR_REL,
        ".local/state/tmux-ai/chief-events.cursor"
    );

    // Standard FNV-1a 64-bit vectors matching pure-watchdog / pure-upstream-watch / pure-watch.
    assert_eq!(fnv1a64(""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a_short(""), "cbf29ce484222325");
    assert_eq!(fnv1a_short("a"), "af63dc4c8601ec8c");
    assert_eq!(fnv1a_short("foobar"), "85944171f73967e8");
    assert_eq!(fnv1a_short("foobar").len(), 16);
    assert_ne!(fnv1a_short("owner/repo|aaa"), fnv1a_short("owner/repo|bbb"));
}

#[test]
fn append_chief_event_rejects_non_object_and_missing_event() {
    let dir = temp_dir("reject");
    let path = dir.join("chief-events.jsonl");

    assert!(append_chief_event(&path, &JsonValue::Null).is_err());
    assert!(append_chief_event(&path, &JsonValue::Bool(true)).is_err());
    assert!(append_chief_event(&path, &JsonValue::Number(42.0)).is_err());
    assert!(append_chief_event(&path, &JsonValue::String("raw".into())).is_err());
    assert!(append_chief_event(&path, &JsonValue::Array(vec![])).is_err());

    let empty_obj = JsonValue::Object(BTreeMap::new());
    assert!(append_chief_event(&path, &empty_obj).is_err());

    let mut blank_ev = BTreeMap::new();
    blank_ev.insert("event".to_string(), JsonValue::String("   ".to_string()));
    assert!(append_chief_event(&path, &JsonValue::Object(blank_ev)).is_err());
    assert!(!path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn append_chief_event_resolves_symlink_locks_sets_0600_and_handles_concurrency() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("concurrent");
    let real_dir = dir.join("real");
    let link_dir = dir.join("link");
    fs::create_dir_all(&real_dir).unwrap();
    fs::create_dir_all(&link_dir).unwrap();

    let real_path = real_dir.join("chief-events.jsonl");
    let link_path = link_dir.join("alias-events.jsonl");
    symlink(&real_path, &link_path).unwrap();

    let threads = 8usize;
    let per_thread = 25usize;
    let real_arc = Arc::new(real_path.clone());
    let link_arc = Arc::new(link_path.clone());

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let target = if t % 2 == 0 {
            Arc::clone(&real_arc)
        } else {
            Arc::clone(&link_arc)
        };
        handles.push(thread::spawn(move || {
            for i in 0..per_thread {
                let mut m = BTreeMap::new();
                m.insert(
                    "event".to_string(),
                    JsonValue::String("SYSTEM_ALERT".to_string()),
                );
                m.insert(
                    "event_id".to_string(),
                    JsonValue::String(format!("t{t}-i{i}")),
                );
                m.insert("epoch".to_string(), JsonValue::Number(1_700_000_000.0));
                m.insert(
                    "detail".to_string(),
                    JsonValue::String("x".repeat(120)),
                );
                append_chief_event(&target, &JsonValue::Object(m)).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Permissions must be 0600 on real file, and lock file must live beside real target only.
    let mode = fs::metadata(&real_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(real_dir.join("chief-events.jsonl.lock").exists());
    assert!(!link_dir.join("alias-events.jsonl.lock").exists());

    // Every single appended line must parse cleanly without interleaving or loss.
    let raw = fs::read_to_string(&real_path).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), threads * per_thread);
    let mut ids = std::collections::BTreeSet::new();
    for line in lines {
        let env = ChiefEventEnvelope::parse_line(line).unwrap();
        assert_eq!(env.event, ChiefEventKind::SystemAlert);
        ids.insert(env.event_id.unwrap());
    }
    assert_eq!(ids.len(), threads * per_thread);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_envelope_supports_legacy_float_and_iso_timestamps_across_variants() {
    // 1. Legacy float ts (pure-watchdog SYSTEM_ALERT)
    let wd = r#"{"detail":"down","epoch":1700000000,"event":"SYSTEM_ALERT","event_id":"wd:1","key":"svc","level":"bad","source":"pure-watchdog","title":"svc down","ts":1700000000.125}"#;
    let e_wd = ChiefEventEnvelope::parse_line(wd).unwrap();
    assert_eq!(e_wd.event, ChiefEventKind::SystemAlert);
    assert_eq!(e_wd.event_id.as_deref(), Some("wd:1"));
    assert_eq!(e_wd.epoch, Some(1_700_000_000));
    assert_eq!(e_wd.ts_epoch, Some(1_700_000_000.125));
    assert_eq!(e_wd.source.as_deref(), Some("pure-watchdog"));

    // 2. UTC ISO secs (pure-upstream-watch SYSTEM_ALERT) vs Taipei ISO secs (pure-patrol PATROL_ALERT)
    let up = r#"{"event":"SYSTEM_ALERT","event_id":"up:1","epoch":1798455600,"source":"upstream-watch","ts":"2026-12-28T11:00:00+00:00"}"#;
    let pa = r#"{"event":"PATROL_ALERT","event_id":"patrol:abc:1798455600","epoch":1798455600,"fingerprint":"abcdef0123456789abcdef0123456789abcdef01","ts":"2026-12-28T19:00:00+08:00","issues":[]}"#;
    let e_up = ChiefEventEnvelope::parse_line(up).unwrap();
    let e_pa = ChiefEventEnvelope::parse_line(pa).unwrap();
    assert_eq!(e_up.event, ChiefEventKind::SystemAlert);
    assert_eq!(e_pa.event, ChiefEventKind::PatrolAlert);
    assert_eq!(e_up.ts_epoch, e_pa.ts_epoch);
    assert_eq!(
        e_pa.fingerprint.as_deref(),
        Some("abcdef0123456789abcdef0123456789abcdef01")
    );

    // 3. UTC ISO micros (pure-reflect LEARN_PROPOSAL)
    let lr = r#"{"event":"LEARN_PROPOSAL","event_id":"learn:0123456789abcdef","epoch":1798455600,"source":"pure-reflect","ts":"2026-12-28T11:00:00.250000+00:00"}"#;
    let e_lr = ChiefEventEnvelope::parse_line(lr).unwrap();
    assert_eq!(e_lr.event, ChiefEventKind::LearnProposal);
    assert_eq!(e_lr.ts_epoch, Some(e_up.ts_epoch.unwrap() + 0.25));

    // 4. Legacy PROACTIVE_PULSE without event_id/epoch remains backward-compatible
    let pp_legacy = r#"{"event":"PROACTIVE_PULSE","ts":"2026-12-28T19:00:00+08:00","hour_tpe":19}"#;
    let e_pp = ChiefEventEnvelope::parse_line(pp_legacy).unwrap();
    assert_eq!(e_pp.event, ChiefEventKind::ProactivePulse);
    assert_eq!(e_pp.event_id, None);
    assert_eq!(e_pp.epoch, None);
    assert_eq!(e_pp.ts_epoch, e_pa.ts_epoch);

    // Direct parse_event_ts negative cases
    assert_eq!(parse_event_ts(&JsonValue::Bool(false)), None);
    assert_eq!(parse_event_ts(&JsonValue::Number(-5.0)), None);
    assert_eq!(parse_event_ts(&JsonValue::String("not-a-ts".into())), None);
}

#[test]
fn resolve_patrol_fingerprint_prefers_producer_field_and_falls_back_to_fnv1a() {
    let with_fp = json::parse(
        r#"{"event":"PATROL_ALERT","fingerprint":"sha1-stable-fp","issues":[{"kind":"unlogged_owner_task","samples":["m1 (15.0m): hi"]}]}"#,
    )
    .unwrap();
    let with_fp_later = json::parse(
        r#"{"event":"PATROL_ALERT","fingerprint":"sha1-stable-fp","issues":[{"kind":"unlogged_owner_task","samples":["m1 (25.0m): hi"]}]}"#,
    )
    .unwrap();
    assert_eq!(
        resolve_patrol_fingerprint(with_fp.as_object().unwrap()),
        "sha1-stable-fp"
    );
    assert_eq!(
        resolve_patrol_fingerprint(with_fp.as_object().unwrap()),
        resolve_patrol_fingerprint(with_fp_later.as_object().unwrap())
    );

    // Missing or empty fingerprint falls back to deterministic 16-char FNV-1a over issues.
    let legacy = json::parse(
        r#"{"event":"PATROL_ALERT","issues":[{"kind":"b","v":2},{"kind":"a","v":1}]}"#,
    )
    .unwrap();
    let legacy_reordered = json::parse(
        r#"{"event":"PATROL_ALERT","fingerprint":"","issues":[{"v":1,"kind":"a"},{"v":2,"kind":"b"}]}"#,
    )
    .unwrap();
    let fp1 = resolve_patrol_fingerprint(legacy.as_object().unwrap());
    let fp2 = resolve_patrol_fingerprint(legacy_reordered.as_object().unwrap());
    assert_eq!(fp1.len(), 16);
    assert_eq!(fp1, fp2);
    assert_eq!(fp1, patrol_issues_fnv1a(legacy.as_object().unwrap().get("issues")));
}

#[test]
fn resolve_patrol_fingerprint_whitespace_only_falls_back_to_fnv1a() {
    let ws_fp = json::parse(
        r#"{"event":"PATROL_ALERT","fingerprint":"   \t\n ","issues":[{"kind":"lag","n":1}]}"#,
    )
    .unwrap();
    let obj = ws_fp.as_object().unwrap();
    let resolved = resolve_patrol_fingerprint(obj);
    let expected = patrol_issues_fnv1a(obj.get("issues"));
    assert_eq!(resolved.len(), 16);
    assert_eq!(resolved, expected);
}

#[test]
fn parse_task_ready_and_task_lease_expired_variants() {
    let tr = r#"{"event":"TASK_READY","event_id":"task-ready:pure:t-1:2:1798538400","epoch":1798538400,"source":"pure-task-dispatcher","ts":"2026-12-29T10:00:00Z","repo":"pure","task_id":"t-1","title":"Ship PR3","backlog_count":2,"priority":"p0","attempts":0,"ready_count":1}"#;
    let e_tr = ChiefEventEnvelope::parse_line(tr).unwrap();
    assert_eq!(e_tr.event, ChiefEventKind::TaskReady);
    assert_eq!(e_tr.event.as_str(), "TASK_READY");
    assert_eq!(ChiefEventKind::parse("TASK_READY"), Some(ChiefEventKind::TaskReady));
    assert_eq!(e_tr.source.as_deref(), Some("pure-task-dispatcher"));
    assert_eq!(e_tr.epoch, Some(1_798_538_400));

    let le = r#"{"event":"TASK_LEASE_EXPIRED","event_id":"task-lease-expired:pure:t-2:1798538400:1798538405","epoch":1798538405,"source":"pure-task-dispatcher","ts":"2026-12-29T10:00:05Z","repo":"pure","task_id":"t-2","title":"Stalled","lease_until":1798538400,"attempts":1}"#;
    let e_le = ChiefEventEnvelope::parse_line(le).unwrap();
    assert_eq!(e_le.event, ChiefEventKind::TaskLeaseExpired);
    assert_eq!(e_le.event.as_str(), "TASK_LEASE_EXPIRED");
    assert_eq!(
        ChiefEventKind::parse("TASK_LEASE_EXPIRED"),
        Some(ChiefEventKind::TaskLeaseExpired)
    );
    assert_eq!(e_le.epoch, Some(1_798_538_405));
}
