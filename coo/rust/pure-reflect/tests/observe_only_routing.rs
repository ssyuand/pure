use pure_reflect::json::JsonValue;
use pure_reflect::{
    DEDUP_WINDOW_S, emit_signal, get_status, process_signals,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let p = env::temp_dir().join(format!(
            "pure-reflect-observe-only-{label}-{}-{id}",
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

fn stat_f64(v: &JsonValue, key: &str) -> f64 {
    v.as_object()
        .and_then(|o| o.get(key))
        .and_then(JsonValue::as_f64)
        .unwrap_or(-1.0)
}

#[test]
fn observe_only_records_proposal_without_writing_insights_or_chief_events() {
    let td = TestDir::new("observe-only");
    let signals = td.path().join("learn-signals.jsonl");
    let cursor = td.path().join("learn-signals.cursor");
    let insights = td.path().join("INSIGHTS.local.md");
    let proposals = td.path().join("learn-proposals.jsonl");
    let chief_events = td.path().join("chief-events.jsonl");

    let t0 = 1_798_000_000.0;
    let emitted = emit_signal(
        &signals,
        "repeat_failure",
        "watchdog:demo-relay:1",
        "Target demo-relay entered unhealed ALERTING",
        "timeout",
        "Investigate recurring/unhealed watchdog target demo-relay using alert-triage playbook",
        "pure-watchdog",
        "observe_only",
        Some(t0),
    );
    assert!(emitted.is_ok(), "emit observe_only failed: {emitted:?}");

    let res1 = process_signals(
        &signals,
        &cursor,
        &insights,
        &proposals,
        Some(&chief_events),
        40,
        DEDUP_WINDOW_S,
        0.0,
        None,
        Some(t0 + 1.0),
    )
    .expect("process run 1");
    assert_eq!(stat_f64(&res1, "written"), 0.0, "must not write insights: {res1:?}");
    assert_eq!(stat_f64(&res1, "proposals"), 1.0, "must record proposal: {res1:?}");
    assert_eq!(stat_f64(&res1, "rejected"), 0.0, "must not reject: {res1:?}");
    assert_eq!(stat_f64(&res1, "capped"), 0.0, "must not count as capped: {res1:?}");
    assert!(!insights.exists(), "INSIGHTS.local.md must not be created");
    assert!(
        !chief_events.exists(),
        "observe_only must not emit duplicate LEARN_PROPOSAL chief events"
    );

    let prop_txt = fs::read_to_string(&proposals).expect("read proposals");
    assert!(prop_txt.contains("\"status\":\"proposed\""), "got: {prop_txt}");
    assert!(prop_txt.contains("\"target\":\"observe_only\""), "got: {prop_txt}");

    // Emit duplicate inside 24h dedup window.
    emit_signal(
        &signals,
        "repeat_failure",
        "watchdog:demo-relay:2",
        "Target demo-relay entered unhealed ALERTING",
        "timeout",
        "Investigate recurring/unhealed watchdog target demo-relay using alert-triage playbook",
        "pure-watchdog",
        "observe_only",
        Some(t0 + 60.0),
    )
    .expect("emit dup");
    let res2 = process_signals(
        &signals,
        &cursor,
        &insights,
        &proposals,
        Some(&chief_events),
        40,
        DEDUP_WINDOW_S,
        0.0,
        None,
        Some(t0 + 61.0),
    )
    .expect("process run 2");
    assert_eq!(stat_f64(&res2, "written"), 0.0);
    assert_eq!(stat_f64(&res2, "deduped"), 1.0);
    assert!(!insights.exists());

    // Emit again >24h later (past dedup window): still proposal-only, never writes insights.
    let t_later = t0 + DEDUP_WINDOW_S + 120.0;
    emit_signal(
        &signals,
        "repeat_failure",
        "watchdog:demo-relay:3",
        "Target demo-relay entered unhealed ALERTING",
        "timeout",
        "Investigate recurring/unhealed watchdog target demo-relay using alert-triage playbook",
        "pure-watchdog",
        "observe_only",
        Some(t_later),
    )
    .expect("emit after 24h");
    let res3 = process_signals(
        &signals,
        &cursor,
        &insights,
        &proposals,
        Some(&chief_events),
        40,
        DEDUP_WINDOW_S,
        0.0,
        None,
        Some(t_later + 1.0),
    )
    .expect("process run 3");
    assert_eq!(stat_f64(&res3, "written"), 0.0, "must never write insights after 24h: {res3:?}");
    assert_eq!(stat_f64(&res3, "proposals"), 1.0, "must stay visible as proposal: {res3:?}");
    assert!(!insights.exists(), "INSIGHTS.local.md must still not exist after 24h");

    // Still discoverable via status.
    let status = get_status(&signals, &cursor, &insights, &proposals, 40, 0.85);
    assert_eq!(stat_f64(&status, "signals_count"), 3.0);
    assert_eq!(stat_f64(&status, "proposals_count"), 2.0);
    assert_eq!(stat_f64(&status, "insights_bullets"), 0.0);
}

#[test]
fn legacy_watchdog_repeat_failure_targeting_insights_is_diverted_to_proposal() {
    let td = TestDir::new("legacy-watchdog");
    let signals = td.path().join("learn-signals.jsonl");
    let cursor = td.path().join("learn-signals.cursor");
    let insights = td.path().join("INSIGHTS.local.md");
    let proposals = td.path().join("learn-proposals.jsonl");
    let chief_events = td.path().join("chief-events.jsonl");

    let t0 = 1_798_100_000.0;
    {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&signals)
            .expect("open signals");
        writeln!(
            f,
            r#"{{"epoch":{},"event_id":"wd1","evidence_ref":"watchdog:demo-agent-fds:1","kind":"repeat_failure","one_line_rule":"Investigate demo-agent-fds","root_cause":"fd leak","source":"pure-watchdog","summary":"Target demo-agent-fds ALERTING","target":"insights","ts":"2026-12-24T00:00:00+00:00"}}"#,
            t0 as i64
        )
        .expect("write legacy signal 1");
    }

    let res1 = process_signals(
        &signals,
        &cursor,
        &insights,
        &proposals,
        Some(&chief_events),
        40,
        DEDUP_WINDOW_S,
        0.0,
        None,
        Some(t0 + 1.0),
    )
    .expect("process legacy 1");
    assert_eq!(stat_f64(&res1, "written"), 0.0, "legacy watchdog must not write insights: {res1:?}");
    assert_eq!(stat_f64(&res1, "proposals"), 1.0, "legacy watchdog must record proposal: {res1:?}");
    assert!(!insights.exists(), "INSIGHTS.local.md must not be created");
    assert!(!chief_events.exists(), "must not spam chief-events with LEARN_PROPOSAL");

    let prop_txt = fs::read_to_string(&proposals).expect("read proposals");
    assert!(prop_txt.contains("\"target\":\"observe_only\""), "expected normalized target: {prop_txt}");
    assert!(prop_txt.contains("\"status\":\"proposed\""), "got: {prop_txt}");

    // Emit the same legacy watchdog line >24h later: still diverted.
    let t_later = t0 + DEDUP_WINDOW_S + 300.0;
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&signals)
            .expect("open signals append");
        writeln!(
            f,
            r#"{{"epoch":{},"event_id":"wd2","evidence_ref":"watchdog:demo-agent-fds:2","kind":"repeat_failure","one_line_rule":"Investigate demo-agent-fds","root_cause":"fd leak","source":"pure-watchdog","summary":"Target demo-agent-fds ALERTING","target":"insights","ts":"2026-12-25T00:05:00+00:00"}}"#,
            t_later as i64
        )
        .expect("write legacy signal 2");
    }
    let res2 = process_signals(
        &signals,
        &cursor,
        &insights,
        &proposals,
        Some(&chief_events),
        40,
        DEDUP_WINDOW_S,
        0.0,
        None,
        Some(t_later + 1.0),
    )
    .expect("process legacy 2");
    assert_eq!(stat_f64(&res2, "written"), 0.0);
    assert_eq!(stat_f64(&res2, "proposals"), 1.0);
    assert!(!insights.exists());
}

#[test]
fn non_watchdog_insights_signals_still_write_and_invalid_targets_reject() {
    let td = TestDir::new("non-watchdog-control");
    let signals = td.path().join("learn-signals.jsonl");
    let cursor = td.path().join("learn-signals.cursor");
    let insights = td.path().join("INSIGHTS.local.md");
    let proposals = td.path().join("learn-proposals.jsonl");
    let chief_events = td.path().join("chief-events.jsonl");

    let t0 = 1_798_200_000.0;
    emit_signal(
        &signals,
        "rule_delta",
        "owner:rule:1",
        "Check live traffic before restarting production",
        "prevent dropped connections",
        "Check live traffic before prod restart",
        "agent",
        "insights",
        Some(t0),
    )
    .expect("emit rule_delta insights");
    emit_signal(
        &signals,
        "repeat_failure",
        "owner:manual:2",
        "Manual distilled repeat failure lesson",
        "verified root cause",
        "Always rotate spool before replay",
        "owner",
        "insights",
        Some(t0 + 1.0),
    )
    .expect("emit non-watchdog repeat_failure insights");
    assert!(
        emit_signal(
            &signals,
            "rule_delta",
            "bad:1",
            "bad target",
            "",
            "",
            "agent",
            "not_a_target",
            Some(t0 + 2.0),
        )
        .is_err(),
        "invalid target must still be rejected"
    );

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
        Some(t0 + 5.0),
    )
    .expect("process control");
    assert_eq!(stat_f64(&res, "written"), 2.0, "non-watchdog insights must still write: {res:?}");
    assert_eq!(stat_f64(&res, "proposals"), 0.0);
    assert_eq!(stat_f64(&res, "rejected"), 0.0);

    let ins_txt = fs::read_to_string(&insights).expect("read insights");
    assert!(ins_txt.contains("Check live traffic before prod restart"), "got: {ins_txt}");
    assert!(ins_txt.contains("Always rotate spool before replay"), "got: {ins_txt}");
}
