use pure_reflect::json::{self, JsonValue};
use pure_reflect::{DEDUP_WINDOW_S, emit_signal, process_signals};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let p = env::temp_dir().join(format!(
            "pure-reflect-cap-warn-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_insights(path: &Path, count: usize) {
    let mut out = String::from("# Insights\n\n## 2026-12-29\n");
    for i in 1..=count {
        out.push_str(&format!(
            "- **Seed rule {i}** — Seed summary {i} (ref: `seed:{i}`, rule_delta)\n"
        ));
    }
    fs::write(path, out).expect("write seeded insights");
}

fn run_process_cli(
    signals: &Path,
    cursor: &Path,
    insights: &Path,
    proposals: &Path,
    chief_events: &Path,
    cap: usize,
) -> (i32, String, String, JsonValue) {
    let bin = env!("CARGO_BIN_EXE_pure-reflect");
    let out = Command::new(bin)
        .args([
            "process",
            "--signals",
            signals.to_str().unwrap(),
            "--cursor",
            cursor.to_str().unwrap(),
            "--insights",
            insights.to_str().unwrap(),
            "--proposals",
            proposals.to_str().unwrap(),
            "--chief-events",
            chief_events.to_str().unwrap(),
            "--cap",
            &cap.to_string(),
        ])
        .output()
        .expect("run pure-reflect process");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
    let parsed = json::parse(stdout.trim()).expect("stdout must be valid json");
    (code, stdout, stderr, parsed)
}

#[test]
fn over_cap_drop_emits_actionable_warning() {
    let td = TestDir::new("over-cap");
    let signals = td.path().join("learn-signals.jsonl");
    let cursor = td.path().join("learn-signals.cursor");
    let insights = td.path().join("INSIGHTS.local.md");
    let proposals = td.path().join("learn-proposals.jsonl");
    let chief_events = td.path().join("chief-events.jsonl");

    seed_insights(&insights, 42);
    emit_signal(
        &signals,
        "rule_delta",
        "ev:over-1",
        "First new learning dropped above cap",
        "over cap",
        "Keep insights under cap one",
        "test",
        "insights",
        None,
    )
    .expect("emit 1");

    let (code, _stdout, stderr, val) =
        run_process_cli(&signals, &cursor, &insights, &proposals, &chief_events, 40);
    assert_eq!(code, 0, "exit code must stay 0 for systemd compatibility");

    let obj = val.as_object().expect("json object");
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(obj.get("capped").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(obj.get("written").and_then(JsonValue::as_f64), Some(0.0));
    assert_eq!(
        obj.get("insights_bullets").and_then(JsonValue::as_f64),
        Some(42.0)
    );
    assert_eq!(
        obj.get("insights_cap").and_then(JsonValue::as_f64),
        Some(40.0)
    );

    let warn_json = obj
        .get("cap_warning")
        .and_then(JsonValue::as_str)
        .expect("cap_warning must be present in JSON when capped > 0");
    for needle in ["WARN", "42/40", "dropped 1", "deferred_cap", "prune --dry-run"] {
        assert!(
            warn_json.contains(needle),
            "JSON cap_warning missing {needle:?}: {warn_json}"
        );
        assert!(
            stderr.contains(needle),
            "stderr missing {needle:?}: {stderr}"
        );
    }

    let props = fs::read_to_string(&proposals).expect("read proposals");
    assert!(
        props.contains("\"status\":\"deferred_cap\""),
        "proposals must still record deferred_cap: {props}"
    );
    assert_eq!(
        pure_reflect::count_insights_bullets(&fs::read_to_string(&insights).unwrap()),
        42
    );

    // Multi-drop check via library call at 42/40.
    emit_signal(
        &signals,
        "rule_delta",
        "ev:over-2",
        "Second learning dropped above cap",
        "",
        "Keep insights under cap two",
        "test",
        "insights",
        None,
    )
    .expect("emit 2");
    emit_signal(
        &signals,
        "rule_delta",
        "ev:over-3",
        "Third learning dropped above cap",
        "",
        "Keep insights under cap three",
        "test",
        "insights",
        None,
    )
    .expect("emit 3");
    let res = process_signals(
        &signals,
        &cursor,
        &insights,
        &proposals,
        Some(&chief_events),
        40,
        DEDUP_WINDOW_S,
        0.0,
        None,
        None,
    )
    .expect("process multi-drop");
    let mo = res.as_object().expect("json object");
    assert_eq!(mo.get("capped").and_then(JsonValue::as_f64), Some(2.0));
    let mw = mo
        .get("cap_warning")
        .and_then(JsonValue::as_str)
        .expect("cap_warning must be present for multi-drop");
    assert!(
        mw.contains("42/40") && mw.contains("dropped 2"),
        "unexpected multi-drop cap_warning: {mw}"
    );
}

#[test]
fn under_cap_writes_without_cap_warning() {
    let td = TestDir::new("under-cap");
    let signals = td.path().join("learn-signals.jsonl");
    let cursor = td.path().join("learn-signals.cursor");
    let insights = td.path().join("INSIGHTS.local.md");
    let proposals = td.path().join("learn-proposals.jsonl");
    let chief_events = td.path().join("chief-events.jsonl");

    seed_insights(&insights, 3);
    emit_signal(
        &signals,
        "rule_delta",
        "ev:under-1",
        "Normal learning written under cap",
        "",
        "Normal rule under cap",
        "test",
        "insights",
        None,
    )
    .expect("emit");

    let (code, _stdout, stderr, val) =
        run_process_cli(&signals, &cursor, &insights, &proposals, &chief_events, 40);
    assert_eq!(code, 0);
    assert!(
        stderr.trim().is_empty(),
        "under-cap run must not emit stderr warning: {stderr:?}"
    );
    let obj = val.as_object().expect("json object");
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(obj.get("written").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(obj.get("capped").and_then(JsonValue::as_f64), Some(0.0));
    assert_eq!(
        obj.get("insights_bullets").and_then(JsonValue::as_f64),
        Some(4.0)
    );
    assert!(
        !obj.contains_key("cap_warning"),
        "under-cap run must not include cap_warning: {obj:?}"
    );
}

#[test]
fn exact_cap_with_new_candidate_warns_and_drops() {
    let td = TestDir::new("exact-cap");
    let signals = td.path().join("learn-signals.jsonl");
    let cursor = td.path().join("learn-signals.cursor");
    let insights = td.path().join("INSIGHTS.local.md");
    let proposals = td.path().join("learn-proposals.jsonl");
    let chief_events = td.path().join("chief-events.jsonl");

    seed_insights(&insights, 40);
    emit_signal(
        &signals,
        "rule_delta",
        "ev:exact-1",
        "Candidate arriving right at exact cap",
        "",
        "Exact cap rule",
        "test",
        "insights",
        None,
    )
    .expect("emit");

    let (code, _stdout, stderr, val) =
        run_process_cli(&signals, &cursor, &insights, &proposals, &chief_events, 40);
    assert_eq!(code, 0);
    let obj = val.as_object().expect("json object");
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(obj.get("capped").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(obj.get("written").and_then(JsonValue::as_f64), Some(0.0));
    assert_eq!(
        obj.get("insights_bullets").and_then(JsonValue::as_f64),
        Some(40.0)
    );
    let warn_json = obj
        .get("cap_warning")
        .and_then(JsonValue::as_str)
        .expect("exact-cap drop must emit cap_warning");
    for needle in ["WARN", "40/40", "dropped 1", "prune --dry-run"] {
        assert!(warn_json.contains(needle), "missing {needle:?}: {warn_json}");
        assert!(stderr.contains(needle), "stderr missing {needle:?}: {stderr}");
    }
    assert_eq!(
        pure_reflect::count_insights_bullets(&fs::read_to_string(&insights).unwrap()),
        40
    );
}

#[test]
fn duplicate_candidate_under_or_at_cap_does_not_drop_or_warn() {
    // Case A: under cap (3/40), duplicate after initial write.
    let td_under = TestDir::new("dup-under");
    let sig_u = td_under.path().join("learn-signals.jsonl");
    let cur_u = td_under.path().join("learn-signals.cursor");
    let ins_u = td_under.path().join("INSIGHTS.local.md");
    let prop_u = td_under.path().join("learn-proposals.jsonl");
    let ce_u = td_under.path().join("chief-events.jsonl");

    seed_insights(&ins_u, 3);
    emit_signal(
        &sig_u,
        "rule_delta",
        "ev:dupu-1",
        "Duplicate test under cap",
        "",
        "Dedupe me under cap",
        "test",
        "insights",
        None,
    )
    .expect("emit first");
    let (c1, _, se1, v1) = run_process_cli(&sig_u, &cur_u, &ins_u, &prop_u, &ce_u, 40);
    assert_eq!(c1, 0);
    assert!(se1.trim().is_empty());
    assert_eq!(v1.as_object().unwrap().get("written").and_then(JsonValue::as_f64), Some(1.0));

    emit_signal(
        &sig_u,
        "rule_delta",
        "ev:dupu-2",
        "Duplicate test under cap again",
        "",
        "dedupe me under cap!",
        "test",
        "insights",
        None,
    )
    .expect("emit dup");
    let (c2, _, se2, v2) = run_process_cli(&sig_u, &cur_u, &ins_u, &prop_u, &ce_u, 40);
    assert_eq!(c2, 0);
    assert!(se2.trim().is_empty(), "deduped under-cap must not warn: {se2:?}");
    let o2 = v2.as_object().unwrap();
    assert_eq!(o2.get("deduped").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(o2.get("capped").and_then(JsonValue::as_f64), Some(0.0));
    assert_eq!(o2.get("written").and_then(JsonValue::as_f64), Some(0.0));
    assert!(!o2.contains_key("cap_warning"));

    // Case B: exact cap (40/40), first candidate warns+drops; duplicate within window is deduped and must NOT falsely drop/warn again.
    let td_at = TestDir::new("dup-at-cap");
    let sig_a = td_at.path().join("learn-signals.jsonl");
    let cur_a = td_at.path().join("learn-signals.cursor");
    let ins_a = td_at.path().join("INSIGHTS.local.md");
    let prop_a = td_at.path().join("learn-proposals.jsonl");
    let ce_a = td_at.path().join("chief-events.jsonl");

    seed_insights(&ins_a, 40);
    emit_signal(
        &sig_a,
        "rule_delta",
        "ev:dupa-1",
        "Candidate at cap",
        "",
        "Dedupe me at cap",
        "test",
        "insights",
        None,
    )
    .expect("emit first at cap");
    let (c3, _, se3, v3) = run_process_cli(&sig_a, &cur_a, &ins_a, &prop_a, &ce_a, 40);
    assert_eq!(c3, 0);
    assert!(se3.contains("WARN"), "first drop at cap must warn: {se3:?}");
    assert_eq!(v3.as_object().unwrap().get("capped").and_then(JsonValue::as_f64), Some(1.0));

    emit_signal(
        &sig_a,
        "rule_delta",
        "ev:dupa-2",
        "Candidate at cap duplicate",
        "",
        "dedupe me at cap.",
        "test",
        "insights",
        None,
    )
    .expect("emit dup at cap");
    let (c4, _, se4, v4) = run_process_cli(&sig_a, &cur_a, &ins_a, &prop_a, &ce_a, 40);
    assert_eq!(c4, 0);
    assert!(
        se4.trim().is_empty(),
        "deduped duplicate at cap must not falsely warn: {se4:?}"
    );
    let o4 = v4.as_object().unwrap();
    assert_eq!(o4.get("deduped").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(o4.get("capped").and_then(JsonValue::as_f64), Some(0.0));
    assert_eq!(o4.get("written").and_then(JsonValue::as_f64), Some(0.0));
    assert!(!o4.contains_key("cap_warning"));
}
