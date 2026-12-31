use pure_watchdog::json::{self, JsonValue};
use pure_watchdog::{
    DEFAULT_HEAL_TIMEOUT_S, MAX_HEAL_TIMEOUT_S, resolve_heal_timeout_s, run_check, run_selftest,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir();
        let base = fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!(
            "pure-watchdog-w8-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn target_with(val: JsonValue) -> BTreeMap<String, JsonValue> {
    let mut map = BTreeMap::new();
    map.insert("heal_timeout_s".to_string(), val);
    map
}

#[test]
fn heal_timeout_constants_match_bounds() {
    assert_eq!(DEFAULT_HEAL_TIMEOUT_S, 30.0);
    assert_eq!(MAX_HEAL_TIMEOUT_S, 120.0);
}

#[test]
fn resolve_heal_timeout_missing_falls_back_to_default() {
    let empty = BTreeMap::new();
    assert_eq!(resolve_heal_timeout_s(&empty), DEFAULT_HEAL_TIMEOUT_S);
}

#[test]
fn resolve_heal_timeout_valid_values_return_exact() {
    for expected in [1.0, 5.0, 45.0, 90.0, 120.0] {
        let target = target_with(JsonValue::Number(expected));
        assert_eq!(
            resolve_heal_timeout_s(&target),
            expected,
            "valid heal_timeout_s={expected} should pass through unchanged"
        );
    }
}

#[test]
fn resolve_heal_timeout_clamps_lower_and_upper_bounds() {
    for low in [0.001, 0.5, 0.99] {
        let target = target_with(JsonValue::Number(low));
        assert_eq!(
            resolve_heal_timeout_s(&target),
            1.0,
            "low positive heal_timeout_s={low} should clamp to 1.0"
        );
    }
    for high in [120.5, 121.0, 999.0] {
        let target = target_with(JsonValue::Number(high));
        assert_eq!(
            resolve_heal_timeout_s(&target),
            MAX_HEAL_TIMEOUT_S,
            "high heal_timeout_s={high} should clamp to {MAX_HEAL_TIMEOUT_S}"
        );
    }
}

#[test]
fn resolve_heal_timeout_invalid_values_fall_back_to_default() {
    let invalids = [
        JsonValue::Number(0.0),
        JsonValue::Number(-0.0),
        JsonValue::Number(-10.0),
        JsonValue::Number(f64::NAN),
        JsonValue::Number(f64::INFINITY),
        JsonValue::Number(f64::NEG_INFINITY),
        JsonValue::String("90".to_string()),
        JsonValue::Bool(true),
        JsonValue::Bool(false),
        JsonValue::Null,
        JsonValue::Array(vec![JsonValue::Number(45.0)]),
        JsonValue::Object(BTreeMap::new()),
    ];
    for val in invalids {
        let target = target_with(val.clone());
        assert_eq!(
            resolve_heal_timeout_s(&target),
            DEFAULT_HEAL_TIMEOUT_S,
            "invalid heal_timeout_s={val:?} should fall back to {DEFAULT_HEAL_TIMEOUT_S}"
        );
    }
}

#[test]
fn run_check_kills_slow_heal_at_per_target_timeout_and_emits_rc_124() {
    let dir = TempDir::new("timeout-short");
    let cfg_p = dir.path().join("watchdog.json");
    let st_p = dir.path().join("state.json");
    let events_p = dir.path().join("chief-events.jsonl");
    let marker_p = dir.path().join("should-not-exist");

    let cfg = format!(
        r#"{{
            "defaults": {{
                "debounce": 1,
                "alert_cmd": "",
                "chief_events_path": "{}"
            }},
            "targets": [
                {{
                    "name": "slow-heal",
                    "enabled": true,
                    "heal_timeout_s": 1,
                    "checks": [{{"type": "probe", "cmd": "exit 1"}}],
                    "heal_cmd": "sleep 2 && printf done > '{}'"
                }}
            ]
        }}"#,
        events_p.display(),
        marker_p.display(),
    );
    fs::write(&cfg_p, cfg).unwrap();

    let start = Instant::now();
    let sum = run_check(&cfg_p, &st_p, false).unwrap();
    let elapsed = start.elapsed();

    assert_eq!(sum.checked, 1);
    assert_eq!(sum.unhealthy, 1);
    assert_eq!(sum.healed, 1);
    assert_eq!(sum.alerted, 0);
    assert!(
        elapsed < Duration::from_secs(4),
        "heal_timeout_s=1 should abort promptly, took {elapsed:?}"
    );
    assert!(
        !marker_p.exists(),
        "heal_cmd should have been killed before writing marker"
    );

    let events_txt = fs::read_to_string(&events_p).expect("chief-events.jsonl must exist on heal failure");
    let lines: Vec<&str> = events_txt.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "expected 1 heal-failed event, got: {events_txt}");
    let ev = json::parse(lines[0]).unwrap();
    let obj = ev.as_object().unwrap();
    assert_eq!(obj.get("event").and_then(JsonValue::as_str), Some("SYSTEM_ALERT"));
    assert_eq!(obj.get("key").and_then(JsonValue::as_str), Some("watchdog:slow-heal"));
    assert_eq!(obj.get("title").and_then(JsonValue::as_str), Some("heal failed: slow-heal"));
    let detail = obj.get("detail").and_then(JsonValue::as_str).unwrap_or("");
    assert!(
        detail.contains("heal rc=124"),
        "expected heal rc=124 in event detail, got: {detail}"
    );
    assert!(
        detail.contains("timeout after 1.0s"),
        "expected timeout after 1.0s in event detail, got: {detail}"
    );
}

#[test]
fn run_check_allows_longer_heal_within_per_target_timeout_without_error() {
    let dir = TempDir::new("timeout-long");
    let cfg_p = dir.path().join("watchdog.json");
    let st_p = dir.path().join("state.json");
    let events_p = dir.path().join("chief-events.jsonl");
    let marker_p = dir.path().join("healed.ok");

    let cfg = format!(
        r#"{{
            "defaults": {{
                "debounce": 1,
                "alert_cmd": "",
                "chief_events_path": "{}"
            }},
            "targets": [
                {{
                    "name": "guarded-heal",
                    "enabled": true,
                    "heal_timeout_s": 5,
                    "checks": [{{"type": "probe", "cmd": "exit 1"}}],
                    "heal_cmd": "sleep 1.2 && printf healed > '{}'"
                }}
            ]
        }}"#,
        events_p.display(),
        marker_p.display(),
    );
    fs::write(&cfg_p, cfg).unwrap();

    let sum = run_check(&cfg_p, &st_p, false).unwrap();

    assert_eq!(sum.checked, 1);
    assert_eq!(sum.unhealthy, 1);
    assert_eq!(sum.healed, 1);
    assert_eq!(sum.alerted, 0);
    assert_eq!(
        fs::read_to_string(&marker_p).expect("heal_cmd should complete cleanly under heal_timeout_s=5"),
        "healed"
    );
    assert!(
        !events_p.exists(),
        "successful heal under heal_timeout_s=5 must not emit failure alert"
    );
}

#[test]
fn watchdog_run_selftest_passes() {
    assert_eq!(run_selftest(), 0);
}
