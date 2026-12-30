use pure_reflect::json::JsonValue;
use pure_reflect::{INSIGHTS_HEADER, prune_insights};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let p = env::temp_dir().join(format!(
            "pure-reflect-dup-wd-{label}-{}-{id}",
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

fn dup_insight_refs(report: &JsonValue) -> Vec<String> {
    report
        .as_object()
        .and_then(|o| o.get("candidates"))
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let obj = item.as_object()?;
                    if obj.get("reason").and_then(JsonValue::as_str) == Some("dup_insight") {
                        obj.get("ref")
                            .and_then(JsonValue::as_str)
                            .map(ToOwned::to_owned)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn dup_insight_skips_distinct_watchdog_targets_but_dedups_same_target() {
    let dir = TestDir::new("distinct-vs-same");
    let insights = dir.path().join("INSIGHTS.local.md");
    let agents = dir.path().join("AGENTS.md");
    let archive = dir.path().join("archive.jsonl");
    fs::write(&agents, "").unwrap();

    // Case 1: distinct explicit watchdog:<target> identifiers sharing boilerplate phrasing.
    let distinct_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target demo-alpha using alert-triage playbook** — Target demo-alpha entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:demo-alpha:1700000001`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target demo-beta using alert-triage playbook** — Target demo-beta entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:demo-beta:1700000002`, repeat_failure)\n"
    );
    fs::write(&insights, &distinct_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    assert!(
        dup_insight_refs(&rep).is_empty(),
        "distinct watchdog targets must not be marked dup_insight: {rep:?}"
    );

    // Case 2: distinct watchdog:<target> without trailing timestamp suffix.
    let no_ts_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target svc-one using alert-triage playbook** — Target svc-one entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:svc-one`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target svc-two using alert-triage playbook** — Target svc-two entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:svc-two`, repeat_failure)\n"
    );
    fs::write(&insights, &no_ts_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    assert!(
        dup_insight_refs(&rep).is_empty(),
        "distinct watchdog targets without ts must not be marked dup_insight: {rep:?}"
    );

    // Case 3: SAME watchdog target MUST still dedup as dup_insight.
    let same_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target demo-alpha using alert-triage playbook** — Target demo-alpha entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:demo-alpha:1700000001`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target demo-alpha using alert-triage playbook** — Target demo-alpha entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:demo-alpha:1700000002`, repeat_failure)\n"
    );
    fs::write(&insights, &same_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    let same_dups = dup_insight_refs(&rep);
    assert_eq!(same_dups.len(), 1, "same watchdog target must still dedup: {rep:?}");

    // Case 4: only one bullet has watchdog: prefix -> normal dup_insight applies.
    let mixed_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target demo-alpha using alert-triage playbook** — Target demo-alpha entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:demo-alpha:1700000001`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target demo-alpha using alert-triage playbook** — Target demo-alpha entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `sha:deadbeef`, repeat_failure)\n"
    );
    fs::write(&insights, &mixed_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    let mixed_dups = dup_insight_refs(&rep);
    assert_eq!(mixed_dups.len(), 1, "mixed watchdog/non-watchdog duplicate must still dedup: {rep:?}");

    // Case 5: distinct colon-containing watchdog targets must NOT be grouped as duplicates.
    let colon_distinct_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target host:svc-a using alert-triage playbook** — Target host:svc-a entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:host:svc-a:1700000001`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target host:svc-b using alert-triage playbook** — Target host:svc-b entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:host:svc-b:1700000002`, repeat_failure)\n"
    );
    fs::write(&insights, &colon_distinct_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    assert!(
        dup_insight_refs(&rep).is_empty(),
        "distinct colon-containing watchdog targets must not be marked dup_insight: {rep:?}"
    );

    // Case 6: SAME colon-containing watchdog target with different timestamps MUST still dedup.
    let colon_same_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target host:svc-a using alert-triage playbook** — Target host:svc-a entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:host:svc-a:1700000001`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target host:svc-a using alert-triage playbook** — Target host:svc-a entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:host:svc-a:1700000002`, repeat_failure)\n"
    );
    fs::write(&insights, &colon_same_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    assert_eq!(
        dup_insight_refs(&rep).len(),
        1,
        "same colon-containing watchdog target must still dedup: {rep:?}"
    );

    // Case 7: empty target with timestamp (`watchdog::1700000001`) yields None and falls back to normal dedup.
    let empty_target_md = format!(
        "{INSIGHTS_HEADER}\n## 2026-12-20\n\
        - **Investigate recurring/unhealed watchdog target empty-case using alert-triage playbook** — Target empty-case entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog::1700000001`, repeat_failure)\n\
        - **Investigate recurring/unhealed watchdog target empty-case using alert-triage playbook** — Target empty-case entered unhealed ALERTING (3 consecutive failure(s)): timeout (ref: `watchdog:empty-case:1700000002`, repeat_failure)\n"
    );
    fs::write(&insights, &empty_target_md).unwrap();
    let (ok, rep) = prune_insights(
        &insights, &agents, &archive, false, 40, 0.85, 0.75, 14, 10, "", "", Some(1_798_000_000.0),
    );
    assert!(ok, "prune dry-run failed: {rep:?}");
    assert_eq!(
        dup_insight_refs(&rep).len(),
        1,
        "watchdog::ts empty target must not break or suppress normal dedup: {rep:?}"
    );
}
