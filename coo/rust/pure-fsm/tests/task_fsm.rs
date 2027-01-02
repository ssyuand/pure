//! TDD test suite for `pure_fsm::task_fsm` (PR 1 + review fixes).
//! Covers: spec constants, transition matrix, evidence gate, reopen, reject backoff,
//! lease expiry, WIP=1 (including `review`), iterative O(V+E) cycle detection, scheduler
//! determinism (`Z` vs `+08:00` tie-break), RFC3339/ISO-8601 UTC parser safety, strict
//! v1 JSONL replay, TOCTOU/symlink/FIFO/line-limit/size guards, secret + private/CGNAT
//! IPv4 redaction, `Unblock` retry reset, and CLI subcommands.

use pure_fsm::redact_secrets;
use pure_fsm::task_fsm::{
    BACKOFF_BASE_S, BACKOFF_MAX_S, DEFAULT_PRIORITY, DerivedState, LEASE_TTL_DEFAULT_S,
    LEASE_TTL_MAX_S, LEASE_TTL_MIN_S, MAX_ATTEMPTS, MAX_DEPS, MAX_LEDGER_LINES, MAX_REJECTED,
    Priority, TaskEvent, TaskFsmError, TaskRecord, TaskState, TransitionRequest, apply_transition,
    compute_backoff_s, detect_cycles, normalize_repo, parse_rfc3339_utc, pick_next_ready,
    replay_jsonl_str, task_conformance_report_json, verify_jsonl, verify_jsonl_str,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join(format!(
        "pure-task-fsm-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_task(id: &str, status: TaskState, repo: &str, prio: Priority, created_ts: &str) -> TaskRecord {
    TaskRecord {
        id: id.to_string(),
        title: format!("Task {id}"),
        status,
        repo: repo.to_string(),
        src_msg: String::new(),
        src_msgs: Vec::new(),
        priority: prio,
        depends_on: Vec::new(),
        attempts: 0,
        owner: None,
        lease_until: None,
        retry_after: None,
        evidence: String::new(),
        note: String::new(),
        why: String::new(),
        falsification: String::new(),
        rejected: Vec::new(),
        created_ts: created_ts.to_string(),
        updated_ts: created_ts.to_string(),
        goal: None,
        scope: None,
        acceptance: Vec::new(),
        adr_ref: None,
        lease_invalid: false,
        retry_after_invalid: false,
    }
}

fn req(event: TaskEvent, now_epoch_s: u64) -> TransitionRequest<'static> {
    TransitionRequest {
        event,
        target_state: None,
        now_epoch_s,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        note: None,
    }
}

#[test]
fn spec_constants_match_contract() {
    assert_eq!(MAX_ATTEMPTS, 3);
    assert_eq!(BACKOFF_BASE_S, 60);
    assert_eq!(BACKOFF_MAX_S, 3600);
    assert_eq!(LEASE_TTL_DEFAULT_S, 1800);
    assert_eq!(LEASE_TTL_MIN_S, 60);
    assert_eq!(LEASE_TTL_MAX_S, 86400);
    assert_eq!(MAX_DEPS, 16);
    assert_eq!(MAX_REJECTED, 8);
    assert_eq!(DEFAULT_PRIORITY, Priority::P2);
    assert_eq!(Priority::P0.rank(), 0);
    assert_eq!(Priority::P1.rank(), 1);
    assert_eq!(Priority::P2.rank(), 2);
    assert_eq!(Priority::P3.rank(), 3);
    assert!(TaskState::Open.is_wip_active());
    assert!(TaskState::Review.is_wip_active());
    assert!(!TaskState::Backlog.is_wip_active());
    assert!(!TaskState::BlockedOwner.is_wip_active());
    assert!(!TaskState::Done.is_wip_active());
    assert!(!TaskState::Dropped.is_wip_active());
}

#[test]
fn normalize_repo_defaults_and_lowercases() {
    assert_eq!(normalize_repo(""), "_default");
    assert_eq!(normalize_repo("   "), "_default");
    assert_eq!(normalize_repo("Pure"), "pure");
    assert_eq!(normalize_repo("  MyRepo  "), "myrepo");
}

#[test]
fn backoff_saturates_and_caps_without_overflow() {
    assert_eq!(compute_backoff_s(0), 0);
    assert_eq!(compute_backoff_s(1), 60);
    assert_eq!(compute_backoff_s(2), 120);
    assert_eq!(compute_backoff_s(3), 240);
    assert_eq!(compute_backoff_s(4), 480);
    assert_eq!(compute_backoff_s(10), 3600);
    assert_eq!(compute_backoff_s(64), 3600);
    assert_eq!(compute_backoff_s(1000), 3600);
    assert_eq!(compute_backoff_s(u32::MAX), 3600);
}

#[test]
fn rfc3339_utc_parser_strict_and_utf8_safe() {
    assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z").unwrap(), 0);
    assert_eq!(parse_rfc3339_utc("2026-12-30T05:00:00Z").unwrap(), 1_798_606_800);
    assert_eq!(
        parse_rfc3339_utc("2026-12-30T05:00:00.987Z").unwrap(),
        parse_rfc3339_utc("2026-12-30T05:00:00Z").unwrap()
    );
    assert_eq!(
        parse_rfc3339_utc("2026-12-30T13:00:00+08:00").unwrap(),
        parse_rfc3339_utc("2026-12-30T05:00:00Z").unwrap()
    );
    assert_eq!(
        parse_rfc3339_utc("2026-12-30T00:00:00-05:00").unwrap(),
        parse_rfc3339_utc("2026-12-30T05:00:00Z").unwrap()
    );
    assert!(parse_rfc3339_utc("2024-02-29T12:00:00Z").is_ok());
    assert!(parse_rfc3339_utc("2026-02-29T12:00:00Z").is_err());
    assert!(parse_rfc3339_utc("1900-02-29T12:00:00Z").is_err());
    assert!(parse_rfc3339_utc("2000-02-29T12:00:00Z").is_ok());

    for bad in [
        "",
        "   ",
        " 2026-12-30T05:00:00Z",
        "2026-12-30T05:00:00Z ",
        "2026-12-30 05:00:00Z",
        "not-a-date",
        "2026-12-30T05:00:00",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-12-30T24:00:00Z",
        "2026-12-30T05:60:00Z",
        "2026-12-30T05:00:60Z",
        "2026-12-30T05:00:00+24:00",
        "2026-12-30T05:00:00Zextra",
        "二〇二六-12-30T05:00:00Z",
        "😀😀😀😀😀😀😀😀😀😀😀😀",
        "2026-12-3０T05:00:00Z",
    ] {
        assert!(parse_rfc3339_utc(bad).is_err(), "expected error for {bad:?}");
    }
}

#[test]
fn evidence_gate_and_reopen_clears_evidence() {
    let tasks = BTreeMap::new();
    let t = make_task("t1", TaskState::Open, "pure", Priority::P2, "2026-12-30T01:00:00Z");

    let err = apply_transition(&t, &req(TaskEvent::Complete, 100), &tasks).unwrap_err();
    assert!(matches!(err, TaskFsmError::MissingEvidence(TaskState::Done)));

    let mut drop_req = req(TaskEvent::Drop, 100);
    drop_req.evidence = Some("   ");
    let err2 = apply_transition(&t, &drop_req, &tasks).unwrap_err();
    assert!(matches!(err2, TaskFsmError::MissingEvidence(TaskState::Dropped)));

    let mut done_req = req(TaskEvent::Complete, 100);
    done_req.evidence = Some("commit:abc1234");
    let done = apply_transition(&t, &done_req, &tasks).unwrap();
    assert_eq!(done.status, TaskState::Done);
    assert_eq!(done.evidence, "commit:abc1234");

    let mut done_with_attempts = done.clone();
    done_with_attempts.attempts = 2;
    let mut reopen_req = req(TaskEvent::Reopen, 200);
    reopen_req.target_state = Some(TaskState::Backlog);
    let reopened = apply_transition(&done_with_attempts, &reopen_req, &tasks).unwrap();
    assert_eq!(reopened.status, TaskState::Backlog);
    assert_eq!(reopened.evidence, "");
    assert_eq!(reopened.attempts, 0);
}

#[test]
fn unblock_resets_attempts_and_retry_after() {
    let tasks = BTreeMap::new();
    let mut blocked = make_task("t-blk", TaskState::BlockedOwner, "pure", Priority::P1, "2026-12-30T01:00:00Z");
    blocked.attempts = 3;
    blocked.retry_after = Some(9999);

    let mut u_req = req(TaskEvent::Unblock, 1500);
    u_req.target_state = Some(TaskState::Backlog);
    let unblocked = apply_transition(&blocked, &u_req, &tasks).unwrap();
    assert_eq!(unblocked.status, TaskState::Backlog);
    assert_eq!(unblocked.attempts, 0);
    assert_eq!(unblocked.retry_after, None);
}

#[test]
fn reject_backoff_caps_rejected_and_blocks_owner_at_max_attempts() {
    let tasks = BTreeMap::new();
    let mut t = make_task("t-rej", TaskState::Backlog, "pure", Priority::P1, "2026-12-30T01:00:00Z");

    t = apply_transition(&t, &req(TaskEvent::Promote, 1000), &tasks).unwrap();
    t = apply_transition(&t, &req(TaskEvent::SubmitReview, 1010), &tasks).unwrap();
    let mut r1 = req(TaskEvent::Reject, 1020);
    r1.reason = Some("needs tests");
    t = apply_transition(&t, &r1, &tasks).unwrap();
    assert_eq!(t.status, TaskState::Backlog);
    assert_eq!(t.attempts, 1);
    assert_eq!(t.retry_after, Some(1080));
    assert_eq!(t.rejected.len(), 1);

    t = apply_transition(&t, &req(TaskEvent::Promote, 1100), &tasks).unwrap();
    t = apply_transition(&t, &req(TaskEvent::SubmitReview, 1110), &tasks).unwrap();
    let mut r2 = req(TaskEvent::Reject, 1120);
    r2.reason = Some("clippy fail");
    t = apply_transition(&t, &r2, &tasks).unwrap();
    assert_eq!(t.status, TaskState::Backlog);
    assert_eq!(t.attempts, 2);
    assert_eq!(t.retry_after, Some(1240));
    assert_eq!(t.rejected.len(), 2);

    t = apply_transition(&t, &req(TaskEvent::Promote, 1300), &tasks).unwrap();
    t = apply_transition(&t, &req(TaskEvent::SubmitReview, 1310), &tasks).unwrap();
    let mut r3 = req(TaskEvent::Reject, 1320);
    r3.reason = Some("still broken");
    t = apply_transition(&t, &r3, &tasks).unwrap();
    assert_eq!(t.status, TaskState::BlockedOwner);
    assert_eq!(t.attempts, 3);
    assert_eq!(t.retry_after, None);
    assert_eq!(t.rejected.len(), 3);

    let mut many = make_task("t-cap", TaskState::Review, "pure", Priority::P2, "2026-12-30T01:00:00Z");
    for i in 0..12u64 {
        many.status = TaskState::Review;
        many.attempts = 0;
        let label = format!("r{i}");
        let rr = TransitionRequest {
            event: TaskEvent::Reject,
            target_state: None,
            now_epoch_s: 2000 + i,
            owner: None,
            lease_ttl_s: None,
            evidence: None,
            reason: Some(&label),
            note: None,
        };
        many = apply_transition(&many, &rr, &tasks).unwrap();
    }
    assert_eq!(many.rejected.len(), MAX_REJECTED);
    assert_eq!(many.rejected.first().map(String::as_str), Some("r4"));
    assert_eq!(many.rejected.last().map(String::as_str), Some("r11"));
}

#[test]
fn claim_and_expire_lease_enforce_ttl_and_backoff() {
    let tasks = BTreeMap::new();
    let t = make_task("t-lease", TaskState::Backlog, "pure", Priority::P2, "2026-12-30T01:00:00Z");

    let mut bad_low = req(TaskEvent::Claim, 1000);
    bad_low.owner = Some("worker-1");
    bad_low.lease_ttl_s = Some(10);
    assert!(matches!(
        apply_transition(&t, &bad_low, &tasks).unwrap_err(),
        TaskFsmError::InvalidLeaseTtl(10)
    ));

    let mut bad_high = req(TaskEvent::Claim, 1000);
    bad_high.owner = Some("worker-1");
    bad_high.lease_ttl_s = Some(LEASE_TTL_MAX_S + 1);
    assert!(matches!(
        apply_transition(&t, &bad_high, &tasks).unwrap_err(),
        TaskFsmError::InvalidLeaseTtl(_)
    ));

    let mut c_req = req(TaskEvent::Claim, 1000);
    c_req.owner = Some("worker-1");
    let claimed = apply_transition(&t, &c_req, &tasks).unwrap();
    assert_eq!(claimed.status, TaskState::Open);
    assert_eq!(claimed.owner.as_deref(), Some("worker-1"));
    assert_eq!(claimed.lease_until, Some(1000 + LEASE_TTL_DEFAULT_S));

    let err_early = apply_transition(&claimed, &req(TaskEvent::ExpireLease, 2000), &tasks).unwrap_err();
    assert!(matches!(err_early, TaskFsmError::LeaseNotExpired { .. }));

    let expired = apply_transition(&claimed, &req(TaskEvent::ExpireLease, 2800), &tasks).unwrap();
    assert_eq!(expired.status, TaskState::Backlog);
    assert_eq!(expired.owner, None);
    assert_eq!(expired.lease_until, None);
    assert_eq!(expired.attempts, 1);
    assert_eq!(expired.retry_after, Some(2860));
}

#[test]
fn wip_lock_includes_review_state() {
    let mut tasks = BTreeMap::new();
    tasks.insert(
        "t1".to_string(),
        make_task("t1", TaskState::Review, "Pure", Priority::P1, "2026-12-30T01:00:00Z"),
    );
    let t2 = make_task("t2", TaskState::Backlog, "pure", Priority::P0, "2026-12-30T02:00:00Z");
    tasks.insert("t2".to_string(), t2.clone());

    let err = apply_transition(&t2, &req(TaskEvent::Promote, 1000), &tasks).unwrap_err();
    assert!(matches!(err, TaskFsmError::WipConflict { .. }));

    let sched = pick_next_ready(&tasks, 1000);
    assert!(sched.wip_locked_repos.contains("pure"));
    assert_eq!(sched.derived.get("t2"), Some(&DerivedState::Ready));
    assert_eq!(sched.next_ready, None);
}

#[test]
fn illegal_transitions_rejected() {
    let tasks = BTreeMap::new();
    let bl = make_task("b", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    assert!(matches!(
        apply_transition(&bl, &req(TaskEvent::SubmitReview, 100), &tasks).unwrap_err(),
        TaskFsmError::InvalidEventForState { .. }
    ));

    let rev = make_task("rv", TaskState::Review, "r", Priority::P2, "2026-12-30T01:00:00Z");
    assert!(matches!(
        apply_transition(&rev, &req(TaskEvent::ExpireLease, 100), &tasks).unwrap_err(),
        TaskFsmError::InvalidEventForState { .. }
    ));

    let done = make_task("d", TaskState::Done, "r", Priority::P2, "2026-12-30T01:00:00Z");
    assert!(matches!(
        apply_transition(&done, &req(TaskEvent::SubmitReview, 100), &tasks).unwrap_err(),
        TaskFsmError::InvalidEventForState { .. }
    ));
}

#[test]
fn iterative_cycle_detection_handles_deep_chain_and_cycles() {
    let mut tasks = BTreeMap::new();
    let mut a = make_task("a", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    a.depends_on = vec!["a".to_string()];
    let mut b = make_task("b", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    b.depends_on = vec!["c".to_string()];
    let mut c = make_task("c", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    c.depends_on = vec!["b".to_string()];
    let mut tail = make_task("tail", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    tail.depends_on = vec!["b".to_string()];
    let clean = make_task("clean", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    tasks.insert("a".to_string(), a);
    tasks.insert("b".to_string(), b);
    tasks.insert("c".to_string(), c);
    tasks.insert("tail".to_string(), tail);
    tasks.insert("clean".to_string(), clean);

    let cycles = detect_cycles(&tasks);
    assert!(cycles.contains("a"));
    assert!(cycles.contains("b"));
    assert!(cycles.contains("c"));
    assert!(cycles.contains("tail"));
    assert!(!cycles.contains("clean"));

    let sched = pick_next_ready(&tasks, 1000);
    assert_eq!(sched.derived.get("a"), Some(&DerivedState::BlockedCycle));
    assert_eq!(sched.derived.get("b"), Some(&DerivedState::BlockedCycle));
    assert_eq!(sched.derived.get("c"), Some(&DerivedState::BlockedCycle));
    assert_eq!(sched.derived.get("tail"), Some(&DerivedState::BlockedCycle));
    assert_eq!(sched.derived.get("clean"), Some(&DerivedState::Ready));
    assert_eq!(sched.next_ready.as_deref(), Some("clean"));

    // Large acyclic chain (2000 nodes) + fan-in cycle (no O(V^2) blowup)
    let mut deep = BTreeMap::new();
    for i in 0..2000usize {
        let mut rec = make_task(
            &format!("n{i:04}"),
            TaskState::Backlog,
            "r",
            Priority::P2,
            "2026-12-30T01:00:00Z",
        );
        if i > 0 {
            rec.depends_on = vec![format!("n{:04}", i - 1)];
        }
        deep.insert(rec.id.clone(), rec);
    }
    assert!(detect_cycles(&deep).is_empty());

    // Fan-in into a cycle: 1000 nodes all depending on a 2-cycle must complete quickly
    let mut fan = BTreeMap::new();
    let mut cyc1 = make_task("cyc1", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    cyc1.depends_on = vec!["cyc2".to_string()];
    let mut cyc2 = make_task("cyc2", TaskState::Backlog, "r", Priority::P2, "2026-12-30T01:00:00Z");
    cyc2.depends_on = vec!["cyc1".to_string()];
    fan.insert(cyc1.id.clone(), cyc1);
    fan.insert(cyc2.id.clone(), cyc2);
    let mut prev = "cyc1".to_string();
    for i in 0..1000usize {
        let mut rec = make_task(
            &format!("f{i:04}"),
            TaskState::Backlog,
            "r",
            Priority::P2,
            "2026-12-30T01:00:00Z",
        );
        rec.depends_on = vec![prev.clone()];
        prev = rec.id.clone();
        fan.insert(rec.id.clone(), rec);
    }
    assert_eq!(detect_cycles(&fan).len(), 1002);
}

#[test]
fn scheduler_orders_by_priority_then_created_ts_then_id_including_tz_offsets() {
    let mut tasks = BTreeMap::new();
    let mut dep_missing = make_task("dep-miss", TaskState::Backlog, "r1", Priority::P0, "2026-12-30T00:01:00Z");
    dep_missing.depends_on = vec!["ghost".to_string()];

    let mut wait = make_task("wait", TaskState::Backlog, "r1", Priority::P0, "2026-12-30T00:02:00Z");
    wait.retry_after = Some(5000);

    let p2_old = make_task("p2-old", TaskState::Backlog, "r1", Priority::P2, "2026-12-30T00:03:00Z");
    let p1_b = make_task("p1-b", TaskState::Backlog, "r1", Priority::P1, "2026-12-30T01:00:00Z");
    let p1_a = make_task("p1-a", TaskState::Backlog, "r1", Priority::P1, "2026-12-30T01:00:00Z");

    for t in [dep_missing, wait, p2_old, p1_b, p1_a] {
        tasks.insert(t.id.clone(), t);
    }

    let sched = pick_next_ready(&tasks, 1000);
    assert_eq!(sched.derived.get("dep-miss"), Some(&DerivedState::BlockedDep));
    assert_eq!(sched.derived.get("wait"), Some(&DerivedState::RetryWait));
    assert_eq!(sched.derived.get("p1-a"), Some(&DerivedState::Ready));
    assert_eq!(sched.next_ready.as_deref(), Some("p1-a"));

    let sched_later = pick_next_ready(&tasks, 5000);
    assert_eq!(sched_later.derived.get("wait"), Some(&DerivedState::Ready));
    assert_eq!(sched_later.next_ready.as_deref(), Some("wait"));

    // Equal instant expressed as `Z` vs `+08:00` must tie-break strictly by `id`, not raw string!
    // "2026-12-30T13:00:00+08:00" == "2026-12-30T05:00:00Z"; raw string '0' < '1', so `id` must win.
    let mut tz_tasks = BTreeMap::new();
    let tz_a = make_task("alpha", TaskState::Backlog, "r1", Priority::P1, "2026-12-30T13:00:00+08:00");
    let tz_b = make_task("zeta", TaskState::Backlog, "r1", Priority::P1, "2026-12-30T05:00:00Z");
    tz_tasks.insert(tz_a.id.clone(), tz_a);
    tz_tasks.insert(tz_b.id.clone(), tz_b);
    let tz_sched = pick_next_ready(&tz_tasks, 1000);
    assert_eq!(tz_sched.next_ready.as_deref(), Some("alpha"));
}

#[test]
fn redact_secrets_masks_private_and_cgnat_ipv4_without_masking_public() {
    let ip4 = |a: u8, b: u8, c: u8, d: u8| format!("{a}.{b}.{c}.{d}");
    for priv_ip in [
        ip4(10, 0, 0, 1),
        ip4(172, 16, 5, 9),
        ip4(172, 31, 255, 254),
        ip4(192, 168, 1, 42),
        ip4(100, 64, 0, 1),
        ip4(100, 127, 255, 254),
    ] {
        let out = redact_secrets(&format!("host={priv_ip}:8080"));
        assert!(!out.contains(&priv_ip), "private/CGNAT IP leaked: {out}");
        assert!(out.contains("[REDACTED_IP]"), "missing marker: {out}");
    }
    for pub_ip in [
        ip4(8, 8, 8, 8),
        ip4(1, 1, 1, 1),
        ip4(172, 15, 0, 1),
        ip4(172, 32, 0, 1),
        ip4(100, 63, 0, 1),
        ip4(100, 128, 0, 1),
        ip4(192, 169, 0, 1),
    ] {
        let out = redact_secrets(&format!("dns={pub_ip}"));
        assert!(out.contains(&pub_ip), "public IP falsely redacted: {out}");
    }
}

#[test]
fn verify_jsonl_accepts_legacy_and_flags_violations_with_redaction() {
    let legacy = concat!(
        "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"Legacy task\",\"status\":\"open\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}\n",
        "{\"op\":\"set\",\"id\":\"t1\",\"status\":\"done\",\"evidence\":\"sha:abc123\",\"ts\":\"2026-12-30T02:00:00Z\"}\n",
        "{\"op\":\"add\",\"id\":\"t2\",\"title\":\"Followup\",\"status\":\"backlog\",\"repo\":\"pure\",\"ts\":\"2026-12-30T03:00:00Z\"}\n"
    );
    let rep = verify_jsonl_str(legacy, 1_800_000_000);
    assert!(rep.ok, "unexpected violations: {:?}", rep.to_json());
    assert_eq!(rep.task_count, 2);

    // P1 #3 fix: s3 enters `review` legally via `add open` + `set review` (direct `add review` is invalid initial!)
    let ip4 = |a: u8, b: u8, c: u8, d: u8| format!("{a}.{b}.{c}.{d}");
    let fake_secret = ["sk", "proj", "DEMO_SECRET_0123456789abcdef"].join("-");
    let fake_ip = ip4(10, 20, 30, 40);
    let bad = format!(
        "{}\n{}\n{}\n{}\n{{broken {fake_secret} {fake_ip}}}\n",
        "{\"op\":\"add\",\"id\":\"s1\",\"title\":\"bad\",\"status\":\"done\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}",
        "{\"op\":\"add\",\"id\":\"s2\",\"title\":\"k\",\"status\":\"open\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}",
        "{\"op\":\"add\",\"id\":\"s3\",\"title\":\"k\",\"status\":\"open\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}",
        "{\"op\":\"set\",\"id\":\"s3\",\"status\":\"review\",\"ts\":\"2026-12-30T01:01:00Z\"}",
    );
    let bad_rep = verify_jsonl_str(&bad, 1_800_000_000);
    assert!(!bad_rep.ok);
    assert!(!bad_rep.errors.is_empty(), "add into `done` must record invalid initial state error");
    assert!(!bad_rep.wip_violations.is_empty());
    let json = bad_rep.to_json();
    assert!(!json.contains("DEMO_SECRET_0123456789abcdef"), "secret leaked in report: {json}");
    assert!(!json.contains(&fake_ip), "private IP leaked in report: {json}");

    // P1 #2: secret / private / CGNAT IP inside `tid` and `repo` must be redacted across ALL report fields
    let cgnat_ip = ip4(100, 64, 1, 2);
    let rfc_repo_ip = ip4(192, 168, 10, 5);
    let rfc_tid_ip = ip4(172, 16, 0, 9);
    let ip_tid_repo = format!(
        "{{\"op\":\"add\",\"id\":\"t-{cgnat_ip}\",\"title\":\"a\",\"status\":\"open\",\"repo\":\"srv-{rfc_repo_ip}\",\"ts\":\"2026-12-30T01:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"t-{rfc_tid_ip}\",\"title\":\"b\",\"status\":\"open\",\"repo\":\"srv-{rfc_repo_ip}\",\"ts\":\"2026-12-30T01:00:00Z\"}}\n\
         {{\"op\":\"set\",\"id\":\"t-{cgnat_ip}\",\"status\":\"done\",\"ts\":\"2026-12-30T01:01:00Z\"}}\n"
    );
    let ip_rep = verify_jsonl_str(&ip_tid_repo, 1_800_000_000);
    let ip_json = ip_rep.to_json();
    assert!(!ip_rep.ok);
    assert!(!ip_json.contains(&cgnat_ip), "CGNAT IP leaked via tid: {ip_json}");
    assert!(!ip_json.contains(&rfc_repo_ip), "RFC1918 IP leaked via repo: {ip_json}");
    assert!(!ip_json.contains(&rfc_tid_ip), "RFC1918 IP leaked via second tid: {ip_json}");
}

#[test]
fn replay_jsonl_enforces_strict_v1_fields_and_updates_on_set() {
    // 1. Disallowed initial states (`done`, `review`, `dropped`) rejected on `add`
    for bad_st in ["done", "review", "dropped"] {
        let line = format!(
            "{{\"op\":\"add\",\"id\":\"bad1\",\"title\":\"x\",\"status\":\"{bad_st}\",\"evidence\":\"e\",\"repo\":\"r\",\"ts\":\"2026-12-30T01:00:00Z\"}}\n"
        );
        let (tasks, rep) = replay_jsonl_str(&line, 1000);
        assert!(!rep.ok, "add into {bad_st} must fail");
        assert!(!tasks.contains_key("bad1"), "invalid initial add must not enter task map");
    }

    // 2. Malformed retry_after / next_retry_at fails closed to Some(u64::MAX) -> RetryWait
    let bad_retry = "{\"op\":\"add\",\"id\":\"rt1\",\"title\":\"x\",\"status\":\"backlog\",\"repo\":\"r\",\"retry_after\":\"not-a-ts\",\"ts\":\"2026-12-30T01:00:00Z\"}\n";
    let (tasks, rep) = replay_jsonl_str(bad_retry, 1000);
    assert!(!rep.ok);
    assert_eq!(tasks.get("rt1").unwrap().retry_after, Some(u64::MAX));
    let sched = pick_next_ready(&tasks, 1000);
    assert_eq!(sched.derived.get("rt1"), Some(&DerivedState::RetryWait));
    assert_eq!(sched.next_ready, None);

    // 3. Attempts > u32::MAX must record error instead of silently truncating
    let big_att = "{\"op\":\"add\",\"id\":\"att1\",\"title\":\"x\",\"status\":\"backlog\",\"repo\":\"r\",\"attempts\":4294967296,\"ts\":\"2026-12-30T01:00:00Z\"}\n";
    let (_tasks, rep_att) = replay_jsonl_str(big_att, 1000);
    assert!(!rep_att.ok);

    // 4. `depends_on` > MAX_DEPS and self-dependency flagged
    let many_deps = (0..17).map(|i| format!("\"d{i}\"")).collect::<Vec<_>>().join(",");
    let dep_line = format!(
        "{{\"op\":\"add\",\"id\":\"dp1\",\"title\":\"x\",\"status\":\"backlog\",\"repo\":\"r\",\"depends_on\":[{many_deps}],\"ts\":\"2026-12-30T01:00:00Z\"}}\n"
    );
    let (_tasks, rep_dep) = replay_jsonl_str(&dep_line, 1000);
    assert!(!rep_dep.ok);

    // 5. `op == "set"` updates v1 fields (`priority`, `depends_on`, `attempts`, `owner`, `lease_until`, `retry_after`, `rejected`, `why`, `falsification`)
    let update_seq = concat!(
        "{\"op\":\"add\",\"id\":\"u1\",\"title\":\"x\",\"status\":\"backlog\",\"repo\":\"r\",\"ts\":\"2026-12-30T01:00:00Z\"}\n",
        "{\"op\":\"set\",\"id\":\"u1\",\"status\":\"open\",\"priority\":\"p0\",\"depends_on\":[\"d1\"],\"attempts\":2,\"owner\":\"w1\",\"lease_until\":2500,\"retry_after\":3000,\"rejected\":[\"bad\"],\"why\":\"needed\",\"falsification\":\"breaks X\",\"ts\":\"2026-12-30T02:00:00Z\"}\n"
    );
    let (tasks_u, rep_u) = replay_jsonl_str(update_seq, 1000);
    assert!(rep_u.ok, "unexpected errors: {}", rep_u.to_json());
    let rec = tasks_u.get("u1").unwrap();
    assert_eq!(rec.priority, Priority::P0);
    assert_eq!(rec.depends_on, vec!["d1".to_string()]);
    assert_eq!(rec.attempts, 2);
    assert_eq!(rec.owner.as_deref(), Some("w1"));
    assert_eq!(rec.lease_until, Some(2500));
    assert_eq!(rec.retry_after, Some(3000));
    assert_eq!(rec.rejected, vec!["bad".to_string()]);
    assert_eq!(rec.why, "needed");
    assert_eq!(rec.falsification, "breaks X");
}

#[cfg(unix)]
#[test]
fn verify_jsonl_rejects_symlink_fifo_and_handles_exact_line_limit() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("guards");
    let real = dir.join("real.jsonl");
    fs::write(&real, "").unwrap();
    let sym = dir.join("sym.jsonl");
    symlink(&real, &sym).unwrap();
    assert!(verify_jsonl(&sym, 1000).is_err(), "symlink ledger must be rejected");

    // FIFO must be rejected without blocking on open!
    let fifo = dir.join("pipe.jsonl");
    let mkfifo_ok = Command::new("mkfifo").arg(&fifo).status().unwrap().success();
    assert!(mkfifo_ok);
    assert!(verify_jsonl(&fifo, 1000).is_err(), "FIFO ledger must be rejected");

    // Exact MAX_LEDGER_LINES empty lines must PASS (no off-by-one!)
    let exact = dir.join("exact.jsonl");
    let mut exact_buf = String::with_capacity(MAX_LEDGER_LINES);
    for _ in 0..MAX_LEDGER_LINES {
        exact_buf.push('\n');
    }
    fs::write(&exact, &exact_buf).unwrap();
    let exact_rep = verify_jsonl(&exact, 1000).unwrap();
    assert!(exact_rep.ok, "exact MAX_LEDGER_LINES must pass: {}", exact_rep.to_json());

    // MAX_LEDGER_LINES + 1 must fail with line limit error
    exact_buf.push('\n');
    let over = dir.join("over.jsonl");
    fs::write(&over, &exact_buf).unwrap();
    let over_rep = verify_jsonl(&over, 1000).unwrap();
    assert!(!over_rep.ok, "MAX_LEDGER_LINES+1 must fail");
    assert!(
        over_rep.errors.iter().any(|e| e.contains("line limit")),
        "expected line limit error, got: {:?}",
        over_rep.errors
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_jsonl_file_and_cli_subcommands() {
    let dir = temp_dir("cli");
    let ledger = dir.join("tasks.jsonl");
    fs::write(
        &ledger,
        "{\"op\":\"add\",\"id\":\"ok1\",\"title\":\"ok\",\"status\":\"backlog\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}\n",
    )
    .unwrap();
    let rep = verify_jsonl(&ledger, 1_800_000_000).unwrap();
    assert!(rep.ok);

    let bin = env!("CARGO_BIN_EXE_pure-fsm");
    let out_verify = Command::new(bin)
        .args(["task-verify", ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out_verify.status.success(),
        "task-verify failed: {}",
        String::from_utf8_lossy(&out_verify.stderr)
    );

    let out_conf = Command::new(bin).arg("task-conformance").output().unwrap();
    assert!(
        out_conf.status.success(),
        "task-conformance failed: {}",
        String::from_utf8_lossy(&out_conf.stderr)
    );
    assert_eq!(
        String::from_utf8(out_conf.stdout).unwrap(),
        task_conformance_report_json().unwrap()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn task_verify_cli_optional_now_horizon_and_malformed_always_reported() {
    let dir = temp_dir("cli-now-opt");
    let bin = env!("CARGO_BIN_EXE_pure-fsm");

    // 1. Valid synthetic future lease_until=1800000601 (and retry_after=1800000601):
    //    omitting --now skips wall-clock horizon check so CI runners never false-fail.
    let ledger = dir.join("future-lease.jsonl");
    fs::write(
        &ledger,
        "{\"op\":\"add\",\"id\":\"t-lease\",\"title\":\"leased\",\"status\":\"open\",\"repo\":\"pure\",\"owner\":\"w1\",\"lease_until\":1800000601,\"ts\":\"2027-01-02T00:00:00Z\"}\n\
         {\"op\":\"add\",\"id\":\"t-retry\",\"title\":\"retry\",\"status\":\"backlog\",\"repo\":\"pure\",\"retry_after\":1800000601,\"ts\":\"2027-01-02T00:00:00Z\"}\n",
    )
    .unwrap();

    let out_no_now = Command::new(bin)
        .args(["task-verify", ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out_no_now.status.success(),
        "task-verify without --now should pass on synthetic future lease_until: stdout={} stderr={}",
        String::from_utf8_lossy(&out_no_now.stdout),
        String::from_utf8_lossy(&out_no_now.stderr),
    );
    let stdout_no_now = String::from_utf8_lossy(&out_no_now.stdout);
    assert!(stdout_no_now.contains("\"ok\":true"), "got {stdout_no_now}");
    assert!(stdout_no_now.contains("\"clock_skew\":[]"), "got {stdout_no_now}");

    // 2. Explicit --now 1770000000 (and --now=1770000000) flags both lease_until and retry_after as clock_skew!
    for now_args in [
        vec!["task-verify", ledger.to_str().unwrap(), "--now", "1770000000"],
        vec!["task-verify", ledger.to_str().unwrap(), "--now=1770000000"],
    ] {
        let out_with_now = Command::new(bin).args(&now_args).output().unwrap();
        assert!(
            !out_with_now.status.success(),
            "task-verify with --now 1770000000 must flag clock_skew: stdout={}",
            String::from_utf8_lossy(&out_with_now.stdout),
        );
        let s = String::from_utf8_lossy(&out_with_now.stdout);
        assert!(s.contains("\"ok\":false"), "got {s}");
        assert!(s.contains("t-lease:lease_until=1800000601"), "got {s}");
        assert!(s.contains("t-retry:retry_after=1800000601"), "got {s}");
    }

    // 3. Malformed lease_until / retry_after ALWAYS fail even when --now is omitted!
    let bad_ts = dir.join("malformed-ts.jsonl");
    fs::write(
        &bad_ts,
        "{\"op\":\"add\",\"id\":\"t-bad\",\"title\":\"bad\",\"status\":\"backlog\",\"repo\":\"pure\",\"retry_after\":\"not-a-timestamp\",\"ts\":\"2027-01-02T00:00:00Z\"}\n",
    )
    .unwrap();
    let out_bad = Command::new(bin)
        .args(["task-verify", bad_ts.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_bad.status.success(), "malformed retry_after must fail even without --now");
    let bad_s = String::from_utf8_lossy(&out_bad.stdout);
    assert!(bad_s.contains("clock_skew") && bad_s.contains("t-bad"), "got {bad_s}");

    // 4. Invalid --now (non-numeric, leading '+', empty) and duplicate --now fail closed with exit 1
    let ledger_s = ledger.to_str().unwrap();
    for bad_args in [
        vec!["task-verify", ledger_s, "--now", "bogus"],
        vec!["task-verify", ledger_s, "--now", "+1800000000"],
        vec!["task-verify", ledger_s, "--now=+1800000000"],
        vec!["task-verify", ledger_s, "--now="],
        vec!["task-verify", ledger_s, "--now", "1770000000", "--now", "1800000000"],
        vec!["task-verify", ledger_s, "--now=1770000000", "--now=1800000000"],
    ] {
        let out_inv = Command::new(bin).args(&bad_args).output().unwrap();
        assert!(
            !out_inv.status.success(),
            "expected failure for {bad_args:?}, got stdout={}",
            String::from_utf8_lossy(&out_inv.stdout)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn replay_jsonl_parses_and_unions_multi_src_msgs_across_add_and_link_msg() {
    use pure_fsm::task_fsm::{MAX_SRC_MSGS, normalize_src_msg_id};

    assert_eq!(normalize_src_msg_id("1001").as_deref(), Some("1001"));
    assert_eq!(normalize_src_msg_id("discord:1002").as_deref(), Some("1002"));
    assert_eq!(normalize_src_msg_id("DISCORD: 1003").as_deref(), Some("1003"));
    assert_eq!(normalize_src_msg_id("discord:"), None);
    assert_eq!(normalize_src_msg_id("discord:discord:1004"), None);
    assert_eq!(normalize_src_msg_id("bad id"), None);
    let priv_ip = ["10", "0", "0", "1"].join(".");
    assert_eq!(normalize_src_msg_id(&priv_ip), None);
    let fake_sk = ["sk", "AbCdEfGhIjKlMnOpQrStUvWx"].join("-");
    assert_eq!(normalize_src_msg_id(&fake_sk), None);

    let ok_seq = concat!(
        "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"multi\",\"status\":\"open\",\"repo\":\"r1\",\"src_msg\":\"discord:1001,1002\",\"ts\":\"2027-01-02T04:00:00Z\"}\n",
        "{\"op\":\"set\",\"id\":\"t1\",\"status\":\"done\",\"evidence\":\"sha:abc\",\"ts\":\"2027-01-02T04:10:00Z\"}\n",
        "{\"op\":\"set\",\"event\":\"link_msg\",\"id\":\"t1\",\"src_msgs\":[\"1002\",\"discord:1003\",\"1004\"],\"ts\":\"2027-01-02T04:20:00Z\"}\n",
        "{\"op\":\"add\",\"id\":\"t2\",\"title\":\"arr\",\"status\":\"backlog\",\"repo\":\"r2\",\"src_msg\":\"\",\"src_msgs\":[\"2001\",\"2002\"],\"ts\":\"2027-01-02T04:00:00Z\"}\n"
    );
    let (tasks, rep) = replay_jsonl_str(ok_seq, 1_800_000_000);
    assert!(rep.ok, "unexpected errors: {}", rep.to_json());
    let t1 = tasks.get("t1").unwrap();
    assert_eq!(t1.status, TaskState::Done);
    assert_eq!(t1.evidence, "sha:abc");
    assert_eq!(t1.src_msg, "1001");
    assert_eq!(t1.src_msgs, vec!["1001", "1002", "1003", "1004"]);
    let t2 = tasks.get("t2").unwrap();
    assert_eq!(t2.src_msg, "2001");
    assert_eq!(t2.src_msgs, vec!["2001", "2002"]);

    // Negative cases: non-array src_msgs, comma inside array elem, invalid id, over MAX_SRC_MSGS
    let many = (0..=MAX_SRC_MSGS)
        .map(|i| format!("\"m{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    for bad_line in [
        "{\"op\":\"add\",\"id\":\"b1\",\"title\":\"x\",\"status\":\"backlog\",\"src_msgs\":\"m1\",\"ts\":\"2027-01-02T04:00:00Z\"}\n".to_string(),
        "{\"op\":\"add\",\"id\":\"b2\",\"title\":\"x\",\"status\":\"backlog\",\"src_msgs\":[\"a,b\"],\"ts\":\"2027-01-02T04:00:00Z\"}\n".to_string(),
        "{\"op\":\"add\",\"id\":\"b3\",\"title\":\"x\",\"status\":\"backlog\",\"src_msg\":\"discord:\",\"ts\":\"2027-01-02T04:00:00Z\"}\n".to_string(),
        format!("{{\"op\":\"add\",\"id\":\"b4\",\"title\":\"x\",\"status\":\"backlog\",\"src_msgs\":[{many}],\"ts\":\"2027-01-02T04:00:00Z\"}}\n"),
    ] {
        let (_t, bad_rep) = replay_jsonl_str(&bad_line, 1_800_000_000);
        assert!(!bad_rep.ok, "expected failure for {bad_line}");
    }

    // Cross-language redaction parity: trailing-dot private IPv4, Slack xox[baprs]-, generic 3-segment token
    let p10_dot = format!("{}.", ["10", "0", "0", "1"].join("."));
    let p192_dot = format!("{}.", ["192", "168", "1", "1"].join("."));
    let pub_dot = format!("{}.", ["8", "8", "8", "8"].join("."));
    let fake_xoxb = ["xoxb", "1234567890-abcdef123456"].join("-");
    let fake_xoxp = ["xoxp", "abcdef1234567890_xyz"].join("-");
    let fake_3seg = ["A123456789012345", "abcd", "B123456789012345"].join(".");
    let safe_4seg = ["A123456789012345", "abcd", "B123456789012345", "extra"].join(".");
    for secret_tok in [&p10_dot, &p192_dot, &fake_xoxb, &fake_xoxp, &fake_3seg] {
        assert_eq!(
            normalize_src_msg_id(secret_tok),
            None,
            "must reject secret/private-IP token: {secret_tok}"
        );
    }
    assert_eq!(redact_secrets(&fake_xoxb), "[REDACTED_TOKEN]");
    assert_eq!(redact_secrets(&fake_xoxp), "[REDACTED_TOKEN]");
    assert_eq!(normalize_src_msg_id(&pub_dot).as_deref(), Some(pub_dot.as_str()));
    assert_eq!(normalize_src_msg_id(&safe_4seg).as_deref(), Some(safe_4seg.as_str()));
}

#[test]
fn redact_secrets_parity_headers_webhooks_kv_query_idempotency_and_pem_begin() {
    use pure_fsm::has_pem_private_key_begin;

    let pem_begin = ["-----", "BEGIN ", "PRIVATE ", "KEY-----"].concat();
    let pem_rsa_begin = ["-----", "BEGIN ", "RSA ", "PRIVATE ", "KEY-----"].concat();
    assert!(has_pem_private_key_begin(&format!("dangling {pem_begin} MIIEvg")));
    assert!(has_pem_private_key_begin(&format!("dangling {pem_rsa_begin}")));
    assert!(!has_pem_private_key_begin("normal text without private key"));
    assert!(!has_pem_private_key_begin("[REDACTED:PRIVATE_KEY]"));

    let auth_basic = format!("Authorization: {} {}", "Basic", "dXNlcjpzdXBlcnNlY3JldA==");
    let auth_digest = "Authorization: Digest username=\"u\", response=\"deadbeef123456\"";
    let auth_bearer = format!("Authorization: {} {}", "Bearer", "eyJhbGciOiJIUzI1NiJ9.abcdef");
    let auth_bot = format!("Authorization: {} {}", "Bot", "BotSecretToken123456");
    let auth_tok = format!("Authorization: {} {}", "Token", "OpaqueTokenValue123456");
    let auth_raw = "Authorization: RawOpaqueSecretValue999";
    let cookie_hdr = "Cookie: sid=abc123; csrf=xyz789; pref=dark";
    let set_cookie_hdr = "Set-Cookie: sess=secret999; Path=/; HttpOnly";
    let set_cookie_ml = "Set-Cookie: \nnextlineSecret";
    let lower_bot = format!("{} {}", "bot", "AbCdEfGhIjKlMnOpQr");
    let ptb_hook = ["https://ptb.discordapp.com", "api", "webhooks", "111", "PtbSecret_1"].join("/");
    let canary_hook = ["https://canary.discordapp.com", "api", "webhooks", "222", "CanarySecret_2"].join("/");
    let kv_cases = [
        "token=mySecretToken999",
        "apikey:mySecretApiKey888",
        "api-key=myHyphenApiKey777",
        "x-api-key: hdrSecretApiKey456",
        "x-auth-token:hdrTokenVal12345",
        "db-secret=myHyphenSecret123",
        "app-password:myHyphenPass123",
    ];
    let q_quote = "\"https://example.com/a?key=secretVal99\"";

    let sample = format!(
        "{auth_basic}\n{auth_digest}\n{auth_bearer}\n{auth_bot}\n{auth_tok}\n{auth_raw}\n{cookie_hdr}\n{set_cookie_hdr}\n{set_cookie_ml}\n{lower_bot}\n{ptb_hook}\n{canary_hook}\n{}\n{q_quote}",
        kv_cases.join("\n")
    );
    let red = redact_secrets(&sample);
    for leak in [
        "dXNlcjpzdXBlcnNlY3JldA==",
        "deadbeef123456",
        "eyJhbGciOiJIUzI1NiJ9.abcdef",
        "BotSecretToken123456",
        "OpaqueTokenValue123456",
        "RawOpaqueSecretValue999",
        "abc123",
        "xyz789",
        "pref=dark",
        "secret999",
        "nextlineSecret",
        "AbCdEfGhIjKlMnOpQr",
        "PtbSecret_1",
        "CanarySecret_2",
        "mySecretToken999",
        "mySecretApiKey888",
        "myHyphenApiKey777",
        "hdrSecretApiKey456",
        "hdrTokenVal12345",
        "myHyphenSecret123",
        "myHyphenPass123",
        "secretVal99",
    ] {
        assert!(!red.contains(leak), "secret leaked ({leak}) in:\n{red}");
    }
    assert!(red.contains("Authorization: Basic [REDACTED]"));
    assert!(red.contains("Authorization: Digest [REDACTED]"));
    assert!(red.contains("Authorization: Bearer [REDACTED]"));
    assert!(red.contains("Authorization: Bot [REDACTED]"));
    assert!(red.contains("Authorization: Token [REDACTED]"));
    assert!(red.contains("Authorization: [REDACTED]"));
    assert!(red.contains("Cookie: [REDACTED]"));
    assert!(red.contains("Set-Cookie: [REDACTED]; Path=/; HttpOnly"));
    assert!(red.contains("Set-Cookie: \n[REDACTED]"));
    assert!(red.contains("\"https://example.com/a?key=[REDACTED]\""));

    // Strict idempotency across the entire combined output and query edge cases.
    assert_eq!(redact_secrets(&red), red, "redact_secrets must be strictly idempotent");
    let q_idem = "https://example.com?key=[REDACTED]\\ndef";
    assert_eq!(redact_secrets(q_idem), q_idem);
}

#[test]
fn verify_jsonl_trailing_newline_dup_keys_nan_clock_skew_and_repo_filter() {
    use pure_fsm::task_fsm::pick_next_ready_filtered;

    let dir = temp_dir("strict-parity");
    // 1. Missing trailing newline fails closed (both in-memory and on disk).
    let no_nl = r#"{"op":"add","id":"t1","title":"ok","status":"backlog","ts":"2027-01-02T00:00:00Z"}"#;
    let rep_mem = verify_jsonl_str(no_nl, 1_800_000_000);
    assert!(!rep_mem.ok);
    assert!(rep_mem.errors.iter().any(|e| e.contains("trailing newline")));

    let no_nl_path = dir.join("nonl.jsonl");
    fs::write(&no_nl_path, no_nl).unwrap();
    let rep_file = verify_jsonl(&no_nl_path, 1_800_000_000).unwrap();
    assert!(!rep_file.ok);
    assert!(rep_file.errors.iter().any(|e| e.contains("trailing newline")));

    // 2. Duplicate keys and NaN/Infinity fail closed.
    let dup = "{\"op\":\"add\",\"op\":\"add\",\"id\":\"t1\",\"title\":\"x\",\"status\":\"backlog\",\"ts\":\"2027-01-02T00:00:00Z\"}\n";
    let rep_dup = verify_jsonl_str(dup, 1_800_000_000);
    assert!(!rep_dup.ok);
    assert!(rep_dup.errors.iter().any(|e| e.contains("duplicate")));

    for bad_const in ["NaN", "Infinity", "-Infinity"] {
        let line = format!(
            "{{\"op\":\"add\",\"id\":\"t1\",\"title\":\"x\",\"status\":\"backlog\",\"attempts\":{bad_const},\"ts\":\"2027-01-02T00:00:00Z\"}}\n"
        );
        let rep_nan = verify_jsonl_str(&line, 1_800_000_000);
        assert!(!rep_nan.ok, "expected failure for {bad_const}");
    }

    // 3. Separate clock_skew diagnostics (malformed retry_after, far-future lease/retry).
    let now = 1_800_000_000u64;
    let skew_lines = format!(
        "{{\"op\":\"add\",\"id\":\"t-bad-ra\",\"title\":\"a\",\"status\":\"backlog\",\"repo\":\"r1\",\"retry_after\":\"bogus\",\"ts\":\"2027-01-02T00:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"t-far-lease\",\"title\":\"b\",\"status\":\"open\",\"repo\":\"r2\",\"lease_until\":{},\"ts\":\"2027-01-02T00:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"t-far-retry\",\"title\":\"c\",\"status\":\"backlog\",\"repo\":\"r3\",\"retry_after\":{},\"ts\":\"2027-01-02T00:00:00Z\"}}\n",
        now + LEASE_TTL_MAX_S + 100,
        now + BACKOFF_MAX_S + 100,
    );
    let (_tasks, rep_skew) = replay_jsonl_str(&skew_lines, now);
    assert!(!rep_skew.ok);
    assert!(rep_skew.errors.is_empty(), "clock skew should be separated from errors: {:?}", rep_skew.errors);
    assert_eq!(rep_skew.clock_skew.len(), 3, "expected 3 clock_skew items: {:?}", rep_skew.clock_skew);

    // 4. pick_next_ready_filtered selects only matching normalized repo.
    let mut map = BTreeMap::new();
    map.insert("a".to_string(), make_task("a", TaskState::Backlog, "Alpha", Priority::P0, "2027-01-02T00:00:00Z"));
    map.insert("b".to_string(), make_task("b", TaskState::Backlog, "Beta", Priority::P2, "2027-01-02T00:00:00Z"));
    assert_eq!(pick_next_ready_filtered(&map, now, Some("beta")).next_ready.as_deref(), Some("b"));
    assert_eq!(pick_next_ready_filtered(&map, now, Some("ALPHA")).next_ready.as_deref(), Some("a"));
    assert_eq!(pick_next_ready_filtered(&map, now, Some("gamma")).next_ready, None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn openspec_fields_replay_clearing_legacy_acceptance_and_adr_validation() {
    use pure_fsm::task_fsm::{AcceptanceItem, MAX_ACCEPTANCE, is_valid_adr_ref};

    assert!(is_valid_adr_ref("ADR-0001"));
    assert!(is_valid_adr_ref("ADR-9999"));
    assert!(!is_valid_adr_ref("ADR-0000"));
    assert!(!is_valid_adr_ref("ADR-123"));
    assert!(!is_valid_adr_ref("ADR-00001"));
    assert!(!is_valid_adr_ref("adr-0001"));

    let seq = concat!(
        "{\"op\":\"add\",\"id\":\"t-os\",\"title\":\"OpenSpec task\",\"status\":\"backlog\",\"repo\":\"pure\",\"goal\":\"Ship fast\",\"scope\":\"pure-tasks crate\",\"adr_ref\":\"ADR-0001\",\"acceptance\":[\"legacy string\",{\"text\":\"obj item\",\"done\":true}],\"ts\":\"2027-01-02T00:00:00Z\"}\n",
        "{\"op\":\"set\",\"id\":\"t-os\",\"goal\":\"\",\"scope\":null,\"adr_ref\":\"ADR-0002\",\"acceptance\":[{\"text\":\"done now\",\"done\":true}],\"ts\":\"2027-01-02T01:00:00Z\"}\n",
        "{\"op\":\"add\",\"id\":\"t-leg\",\"title\":\"Legacy task\",\"status\":\"backlog\",\"repo\":\"pure\",\"ts\":\"2027-01-02T00:00:00Z\"}\n"
    );
    let (tasks, rep) = replay_jsonl_str(seq, 1_800_000_000);
    assert!(rep.ok, "unexpected errors: {}", rep.to_json());
    let os = tasks.get("t-os").unwrap();
    assert_eq!(os.goal, None, "empty string must clear goal");
    assert_eq!(os.scope, None, "null must clear scope");
    assert_eq!(os.adr_ref.as_deref(), Some("ADR-0002"));
    assert_eq!(
        os.acceptance,
        vec![AcceptanceItem {
            text: "done now".to_string(),
            done: true
        }]
    );
    let leg = tasks.get("t-leg").unwrap();
    assert_eq!(leg.goal, None);
    assert_eq!(leg.scope, None);
    assert!(leg.acceptance.is_empty());
    assert_eq!(leg.adr_ref, None);

    // Invalid ADR-0000 and > MAX_ACCEPTANCE rejected fail-closed.
    let bad_adr = "{\"op\":\"add\",\"id\":\"b1\",\"title\":\"x\",\"status\":\"backlog\",\"adr_ref\":\"ADR-0000\",\"ts\":\"2027-01-02T00:00:00Z\"}\n";
    assert!(!verify_jsonl_str(bad_adr, 1_800_000_000).ok);

    let many_acc = (0..=MAX_ACCEPTANCE)
        .map(|i| format!("\"c{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    let over_acc = format!(
        "{{\"op\":\"add\",\"id\":\"b2\",\"title\":\"x\",\"status\":\"backlog\",\"acceptance\":[{many_acc}],\"ts\":\"2027-01-02T00:00:00Z\"}}\n"
    );
    assert!(!verify_jsonl_str(&over_acc, 1_800_000_000).ok);
}

#[test]
fn verify_specs_positive_and_mutated_negative() {
    use pure_fsm::verify_specs::{verify_specs, verify_specs_bytes};

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap().parent().unwrap();
    let rep = verify_specs(Some(repo_root)).expect("live specs must verify cleanly");
    assert_eq!(rep.chat_states, 6);
    assert_eq!(rep.task_states, 6);
    let line = rep.summary_line();
    assert!(line.starts_with("FSM_SPECS_OK chat_sha256="), "{line}");
    assert!(line.contains("chat_states=6 task_states=6"), "{line}");

    // CLI binary invocation
    let bin = env!("CARGO_BIN_EXE_pure-fsm");
    let out = Command::new(bin)
        .args(["verify-specs", "--repo", repo_root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), line);

    // Negative 1: mutated chat spec fails SHA-256 check AND structural check.
    let chat_raw = fs::read(repo_root.join("coo/specs/chat-fsm.v2.json")).unwrap();
    let task_raw = fs::read(repo_root.join("coo/specs/task-fsm.v1.json")).unwrap();
    let mutated_chat = String::from_utf8(chat_raw.clone())
        .unwrap()
        .replace("\"active_tasks_max\": 32", "\"active_tasks_max\": 33");
    assert!(verify_specs_bytes(mutated_chat.as_bytes(), &task_raw, true).is_err());
    assert!(verify_specs_bytes(mutated_chat.as_bytes(), &task_raw, false).is_err());

    // Negative 2: mutated task spec (deadlock sink) fails even without SHA check.
    let mutated_task = String::from_utf8(task_raw.clone())
        .unwrap()
        .replace("\"max_attempts\": 3", "\"max_attempts\": 4");
    assert!(verify_specs_bytes(&chat_raw, mutated_task.as_bytes(), true).is_err());
    assert!(verify_specs_bytes(&chat_raw, mutated_task.as_bytes(), false).is_err());

    // Negative 3: CLI fails closed on tampered temp repo copy.
    let bad_repo = temp_dir("bad-spec");
    fs::create_dir_all(bad_repo.join("coo/specs")).unwrap();
    fs::write(bad_repo.join("coo/specs/chat-fsm.v2.json"), mutated_chat.as_bytes()).unwrap();
    fs::write(bad_repo.join("coo/specs/task-fsm.v1.json"), &task_raw).unwrap();
    let bad_out = Command::new(bin)
        .args(["verify-specs", "--repo", bad_repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success(), "tampered spec must fail closed");
    let _ = fs::remove_dir_all(&bad_repo);
}

#[test]
fn review_fixes_redaction_idempotency_webhook_boundary_control_chars_and_spec_guards() {
    use pure_fsm::verify_specs::verify_specs_bytes;

    // P2-4: [REDACTED:PRIVATE_KEY] idempotency + webhook boundary punctuation
    let colon_marker = "Bearer [REDACTED:PRIVATE_KEY]";
    assert_eq!(redact_secrets(colon_marker), colon_marker);

    let hook_a = ["https://discord.com", "api", "webhooks", "123456", "secret_tok-1"].join("/");
    let hook_b = ["https://ptb.discordapp.com", "api", "webhooks", "789", "tok_2"].join("/");
    let wrapped = format!("url=({hook_a}), \"{hook_b}\"");
    let red_wrapped = redact_secrets(&wrapped);
    assert_eq!(
        red_wrapped,
        "url=([REDACTED_WEBHOOK]), \"[REDACTED_WEBHOOK]\""
    );
    assert_eq!(redact_secrets(&red_wrapped), red_wrapped);

    // P2-4: CLI `--repo=<path>` equals syntax + empty `--repo=` rejection
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap().parent().unwrap();
    let bin = env!("CARGO_BIN_EXE_pure-fsm");
    let eq_ok = Command::new(bin)
        .args(["verify-specs", &format!("--repo={}", repo_root.display())])
        .output()
        .unwrap();
    assert!(eq_ok.status.success(), "{}", String::from_utf8_lossy(&eq_ok.stderr));

    let eq_empty = Command::new(bin)
        .args(["verify-specs", "--repo="])
        .output()
        .unwrap();
    assert!(!eq_empty.status.success(), "--repo= must fail closed");

    // P2-3: verify_specs_bytes structural checks even when check_sha == false
    let chat_raw = fs::read(repo_root.join("coo/specs/chat-fsm.v2.json")).unwrap();
    let task_raw = fs::read(repo_root.join("coo/specs/task-fsm.v1.json")).unwrap();
    let task_str = String::from_utf8(task_raw.clone()).unwrap();
    let chat_str = String::from_utf8(chat_raw.clone()).unwrap();

    // Mutated schema_version
    let bad_task_ver = task_str.replacen("\"schema_version\": 1", "\"schema_version\": 2", 1);
    assert_ne!(bad_task_ver, task_str);
    assert!(verify_specs_bytes(&chat_raw, bad_task_ver.as_bytes(), false).is_err());
    let bad_chat_ver = chat_str.replacen("\"schema_version\": 1", "\"schema_version\": 9", 1);
    assert_ne!(bad_chat_ver, chat_str);
    assert!(verify_specs_bytes(bad_chat_ver.as_bytes(), &task_raw, false).is_err());

    // Mutated events.create.allowed_from (non-empty)
    let bad_create = task_str.replacen("\"allowed_from\": []", "\"allowed_from\": [\"backlog\"]", 1);
    assert_ne!(bad_create, task_str);
    assert!(verify_specs_bytes(&chat_raw, bad_create.as_bytes(), false).is_err());

    // Mutated clears_evidence on reopen (true -> false)
    let bad_reopen = task_str.replacen("\"clears_evidence\": true", "\"clears_evidence\": false", 1);
    assert_ne!(bad_reopen, task_str);
    assert!(verify_specs_bytes(&chat_raw, bad_reopen.as_bytes(), false).is_err());

    // Unescaped control char (< 0x20) inside JSON string in spec
    let mut bad_ctrl = task_raw.clone();
    let pos = task_str.find("\"backlog\"").expect("find backlog token");
    bad_ctrl.insert(pos + 2, 0x07);
    assert!(verify_specs_bytes(&chat_raw, &bad_ctrl, false).is_err());

    // P1-1: replay rejects C0/C1 control chars in goal, scope, and acceptance (object + legacy string)
    let ctrl_cases = [
        r#"{"op":"add","id":"c1","title":"ok","status":"backlog","goal":"bad\u0000nul","ts":"2027-01-02T00:00:00Z"}"#,
        r#"{"op":"add","id":"c2","title":"ok","status":"backlog","goal":"bad\u001b[31m","ts":"2027-01-02T00:00:00Z"}"#,
        r#"{"op":"add","id":"c3","title":"ok","status":"backlog","scope":"bad\u0007bel","ts":"2027-01-02T00:00:00Z"}"#,
        r#"{"op":"add","id":"c4","title":"ok","status":"backlog","scope":"line1\nline2","ts":"2027-01-02T00:00:00Z"}"#,
        r#"{"op":"add","id":"c5","title":"ok","status":"backlog","acceptance":[{"text":"csi\u009b31m","done":false}],"ts":"2027-01-02T00:00:00Z"}"#,
        r#"{"op":"add","id":"c6","title":"ok","status":"backlog","acceptance":["legacy\rcr"],"ts":"2027-01-02T00:00:00Z"}"#,
    ];
    for line in ctrl_cases {
        let with_nl = format!("{line}\n");
        let rep = verify_jsonl_str(&with_nl, 1_800_000_000);
        assert!(
            !rep.ok && !rep.errors.is_empty(),
            "control char in OpenSpec field must fail closed: {line} -> {}",
            rep.to_json()
        );
    }

    // Positive: clean UTF-8 + CJK OpenSpec fields still replay cleanly
    let clean = "{\"op\":\"add\",\"id\":\"ok1\",\"title\":\"ok\",\"status\":\"backlog\",\"goal\":\"完成 Wave 3A 修復\",\"scope\":\"pure-fsm + pure-tasks\",\"acceptance\":[{\"text\":\"測試全過\",\"done\":true}],\"ts\":\"2027-01-02T00:00:00Z\"}\n";
    let rep_ok = verify_jsonl_str(clean, 1_800_000_000);
    assert!(rep_ok.ok, "{}", rep_ok.to_json());
}
