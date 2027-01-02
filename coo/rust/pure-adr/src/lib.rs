//! Zero-dependency schema-first Architectural Decision Record (ADR) subsystem.
//!
//! Bidirectional subsystem of the Symptom Map:
//! - Canonical structured JSON source of truth under `<repo>/docs/adr/ADR-XXXX-<slug>.json`
//! - Deterministically rendered Markdown pages (`ADR-XXXX-<slug>.md`) + `INDEX.md` reverse index
//! - Repo-confined `openat`/`mkdirat`/`renameat`/`flock` storage (safe on macOS symlinked temp/repo ancestors,
//!   strictly rejecting internal symlink escapes and TOCTOU)
//! - Fail-closed validation (`pure-adr check`) across strict duplicate-key JSON, schema, control chars,
//!   hygiene, symlinks, symmetric supersession graph, Markdown drift, `coo/specs/adr-schema.v1.json` sync,
//!   and Symptom-Map / wildcard `alert-map.json` references
//! - Unified incident lookup (`pure-adr lookup`) and ultra-fast hook context (`pure-adr context`)

pub mod hygiene;
pub mod render;
pub mod schema;
pub mod search;
pub mod sources;
pub mod storage;

use schema::{AdrRecord, RejectedAlternative, SCHEMA_VERSION, SymptomEntry};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SELFTEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base_raw = env::temp_dir();
    let base = fs::canonicalize(&base_raw).unwrap_or(base_raw);
    let pid = std::process::id();
    let seq = SELFTEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = base.join(format!("{prefix}-{pid}-{seq}-{ns}"));
    fs::create_dir_all(&dir).map_err(|e| format!("create tempdir failed: {e}"))?;
    Ok(dir)
}

fn sample_draft(slug: &str, title: &str) -> AdrRecord {
    AdrRecord {
        schema_version: SCHEMA_VERSION.to_string(),
        id: "ADR-0001".to_string(),
        slug: slug.to_string(),
        title: title.to_string(),
        status: "accepted".to_string(),
        date: "2027-01-02".to_string(),
        owner: "selftest".to_string(),
        symptoms: vec![SymptomEntry {
            id: "chief-listener".to_string(),
            summary: "Listener stops while daemon reports ready".to_string(),
            symptom_ref: Some("alert:chief-listener".to_string()),
        }],
        proactive: false,
        paths: vec![
            "coo/scripts/pre-push".to_string(),
            "coo/rust/pure-adr".to_string(),
        ],
        context: "Repeated incident triage required unified symptom and decision traceability."
            .to_string(),
        decision: "Store canonical ADRs as schema-checked JSON paired with rendered Markdown."
            .to_string(),
        alternatives_rejected: vec![RejectedAlternative {
            option: "Freeform markdown only".to_string(),
            why_rejected: "Allows silent schema drift and breaks machine-checked symptom linkage."
                .to_string(),
        }],
        tradeoff_why: "Strict JSON schema adds small authoring friction but eliminates drift and enables <5ms hook lookups."
            .to_string(),
        positive_effect: "Automated check catches drift, leaks, and broken alert references in milliseconds."
            .to_string(),
        caveats: vec![
            "Authors must run pure-adr render after manual JSON edits to keep Markdown in sync."
                .to_string(),
        ],
        enforced_by: vec![
            "coo/rust/pure-adr/src/storage.rs:check_repo".to_string(),
            "coo/scripts/pre-push".to_string(),
        ],
        rollback: "git revert HEAD && pure-adr check --repo . --allow-empty".to_string(),
        evidence: vec!["selftest:pure-adr".to_string()],
        supersedes: None,
        superseded_by: None,
    }
}

/// Self-contained positive + negative + mutation selftest in an isolated tempdir.
pub fn run_selftest() -> Result<String, String> {
    let root = make_temp_dir("pure-adr-selftest")?;
    let res = (|| -> Result<String, String> {
        fs::create_dir_all(root.join("docs")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("config")).map_err(|e| e.to_string())?;
        fs::write(
            root.join("docs/SYMPTOM-MAP.md"),
            "# Symptom Map\n\n## `pure` / `chief`\n\n\
             | Symptom | Root Cause | 1-Line Check | Fix | Hard Guard |\n\
             |---|---|---|---|---|\n\
             | `chief-listener` missing while daemon ready | wait-event stopped | `pure-discord health --json` | re-arm listener | `watchdog.json` `chief-listener` |\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("config/alert-map.json"),
            r#"[
  {"key":"chief-listener","source":"watchdog","mode":"heal","verify_cmd":"pure-discord health --json","fix":"re-arm wait-event","guard_file":"coo/scripts/pre-push","guard_symbol":"check_adr"},
  {"key":"unit:*","source":"livepilot","mode":"auto","verify_cmd":"systemctl status","fix":"restart unit","guard_file":"coo/rust/pure-adr/src/storage.rs","guard_symbol":"check_repo"}
]"#,
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("docs/DECISIONS.md"),
            "# Decisions\n\n### 2026-12-28 — Legacy listener decision\n- **Decision / Change**: Add chief-listener watchdog probe.\n- **Enforced By**: `watchdog.json`\n",
        )
        .map_err(|e| e.to_string())?;

        // 1. init (idempotent + writes docs/adr/.gitignore)
        let (_, created1) = storage::init_repo(&root)?;
        let (_, created2) = storage::init_repo(&root)?;
        if !created1 || created2 || !root.join("docs/adr/.gitignore").is_file() {
            return Err("init idempotency or .gitignore creation failed".to_string());
        }

        // 2. new positive (ADR-0001) + proactive (ADR-0002) + wildcard symptom (ADR-0003)
        let adr1 = storage::create_new_adr(
            &root,
            sample_draft("listener-guard", "Enforce listener liveness guard"),
        )
        .map_err(|e| format!("create ADR-0001 failed: {}", e.join("; ")))?;
        if adr1.id != "ADR-0001" {
            return Err(format!("expected ADR-0001, got {}", adr1.id));
        }

        let mut d2 = sample_draft("proactive-cache-policy", "Proactive cache boundary policy");
        d2.proactive = true;
        d2.symptoms.clear();
        d2.paths = vec!["coo/specs/*.json".to_string()];
        let adr2 = storage::create_new_adr(&root, d2)
            .map_err(|e| format!("create ADR-0002 failed: {}", e.join("; ")))?;
        if adr2.id != "ADR-0002" {
            return Err(format!("expected ADR-0002, got {}", adr2.id));
        }

        // 3. new negative cases (fail closed without touching disk)
        let mut bad_ip = sample_draft("bad-ip-leak", "Leaky private address test");
        bad_ip.context = format!(
            "Observed failure talking to internal node {} during failover test.",
            ["192", ".168", ".10.5"].concat()
        );
        if storage::create_new_adr(&root, bad_ip).is_ok() {
            return Err("negative private IP leak was accepted".to_string());
        }

        let mut bad_secret = sample_draft("bad-secret-leak", "Leaky token secret test");
        bad_secret.rollback = format!(
            "Rotate leaked credential {}",
            ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat()
        );
        if storage::create_new_adr(&root, bad_secret).is_ok() {
            return Err("negative GitHub token leak was accepted".to_string());
        }

        let mut bad_date = sample_draft("bad-calendar-date", "Invalid leap day test");
        bad_date.date = "2026-02-29".to_string();
        if storage::create_new_adr(&root, bad_date).is_ok() {
            return Err("negative invalid calendar date 2026-02-29 was accepted".to_string());
        }

        let mut bad_path = sample_draft("bad-path-traversal", "Path traversal rejection test");
        bad_path.paths = vec!["../etc/passwd".to_string()];
        if storage::create_new_adr(&root, bad_path).is_ok() {
            return Err("negative .. path traversal was accepted".to_string());
        }

        let mut bad_nosym =
            sample_draft("bad-missing-symptom", "Missing symptoms non-proactive test");
        bad_nosym.symptoms.clear();
        bad_nosym.proactive = false;
        if storage::create_new_adr(&root, bad_nosym).is_ok() {
            return Err("negative non-proactive empty symptoms was accepted".to_string());
        }

        let mut bad_ctrl = sample_draft("bad-control-char", "Control char\x1b[31m injection");
        bad_ctrl.proactive = true;
        bad_ctrl.symptoms.clear();
        if storage::create_new_adr(&root, bad_ctrl).is_ok() {
            return Err("negative ANSI ESC control char in title was accepted".to_string());
        }

        let dup_slug = sample_draft("listener-guard", "Duplicate slug rejection test");
        if storage::create_new_adr(&root, dup_slug).is_ok() {
            return Err("negative duplicate slug was accepted".to_string());
        }

        // 4. check clean repo PASSES
        let chk_ok = storage::check_repo(&root, None, None, false);
        if !chk_ok.ok || chk_ok.adr_count != 2 || chk_ok.matched_alert_keys < 1 {
            return Err(format!("clean check failed: {:?}", chk_ok));
        }

        // 5. render --check drift detection + repair
        let md1_path = root.join("docs/adr/ADR-0001-listener-guard.md");
        fs::write(&md1_path, "# drifted markdown\n").map_err(|e| e.to_string())?;
        let drift_rep = storage::render_repo(&root, true).map_err(|e| e.join("; "))?;
        if drift_rep.drifted_files.is_empty() {
            return Err("render --check failed to catch markdown drift".to_string());
        }
        if storage::check_repo(&root, None, None, false).ok {
            return Err("check_repo failed to catch markdown drift".to_string());
        }
        let repair_rep = storage::render_repo(&root, false).map_err(|e| e.join("; "))?;
        if repair_rep.updated_files.is_empty() {
            return Err("render failed to repair drifted markdown".to_string());
        }

        // 6. check negative mutations: orphan .md, broken alert ref
        let orphan = root.join("docs/adr/ADR-9999-orphan.md");
        fs::write(&orphan, "# orphan\n").map_err(|e| e.to_string())?;
        if storage::check_repo(&root, None, None, false).ok {
            return Err("check_repo failed to reject orphan markdown".to_string());
        }
        let _ = fs::remove_file(&orphan);

        let broken_alert_json = root.join("docs/adr/ADR-0003-broken-alert.json");
        let mut ba = sample_draft("broken-alert", "Broken alert cross-ref test");
        ba.id = "ADR-0003".to_string();
        ba.symptoms[0].symptom_ref = Some("alert:nonexistent-key".to_string());
        fs::write(&broken_alert_json, ba.to_canonical_json()).map_err(|e| e.to_string())?;
        let chk_ba = storage::check_repo(&root, None, None, false);
        if chk_ba.ok
            || !chk_ba
                .errors
                .iter()
                .any(|e| e.contains("unresolved alert reference"))
        {
            return Err(format!(
                "check_repo failed to catch unresolved alert ref: {:?}",
                chk_ba.errors
            ));
        }
        let _ = fs::remove_file(&broken_alert_json);

        // 7. lookup unified search (ADR + SYMPTOM-MAP + alert-map + legacy DECISIONS.md + wildcard alert)
        let lk = search::lookup_repo(&root, "chief-listener", None, None, 5)?;
        if lk.adrs.is_empty()
            || lk.symptoms.is_empty()
            || lk.alerts.is_empty()
            || lk.legacy.is_empty()
        {
            return Err(format!(
                "lookup missing unified hits: adrs={} symptoms={} alerts={} legacy={}",
                lk.adrs.len(),
                lk.symptoms.len(),
                lk.alerts.len(),
                lk.legacy.len()
            ));
        }
        search::parse_output_json(&lk.to_json())?;

        let lk_wc = search::lookup_repo(&root, "unit:netlog", None, None, 5)?;
        if lk_wc.alerts.is_empty() || lk_wc.alerts[0].entry.key != "unit:*" {
            return Err("lookup failed to resolve wildcard alert unit:*".to_string());
        }

        // 8. context hook-ready resolver (path, glob, alert-key, wildcard alert, unrelated & short non-path word)
        let ctx_path = search::context_repo(
            &root,
            &["coo/rust/pure-adr/src/lib.rs".to_string()],
            &[],
            None,
            None,
            5,
        )?;
        if ctx_path.matches.len() != 1 || ctx_path.matches[0].record.id != "ADR-0001" {
            return Err(format!("context --path mismatch: {:?}", ctx_path.matches));
        }
        search::parse_output_json(&ctx_path.to_json())?;

        let ctx_glob = search::context_repo(
            &root,
            &["coo/specs/adr-schema.v1.json".to_string()],
            &[],
            None,
            None,
            5,
        )?;
        if ctx_glob.matches.len() != 1 || ctx_glob.matches[0].record.id != "ADR-0002" {
            return Err(format!("context glob mismatch: {:?}", ctx_glob.matches));
        }

        let ctx_alert =
            search::context_repo(&root, &[], &["chief-listener".to_string()], None, None, 5)?;
        if ctx_alert.matches.is_empty()
            || ctx_alert.alert_matches.is_empty()
            || ctx_alert.symptom_matches.is_empty()
        {
            return Err("context --alert-key missed unified matches".to_string());
        }

        let ctx_word = search::context_repo(&root, &["rust".to_string()], &[], None, None, 5)?;
        if ctx_word.total_hits() != 0 || !ctx_word.format_text().is_empty() {
            return Err("context short non-path word 'rust' must return 0 hits".to_string());
        }

        let ctx_empty = search::context_repo(
            &root,
            &["unrelated/other/file.txt".to_string()],
            &[],
            None,
            None,
            5,
        )?;
        if ctx_empty.total_hits() != 0 || !ctx_empty.format_text().is_empty() {
            return Err("context unrelated path must return 0 hits and empty plain text".to_string());
        }

        Ok(
            "PURE_ADR_SELFTEST_OK init=2 new_pos=2 new_neg=7 drift=ok check_neg=2 lookup=5 context=5"
                .to_string(),
        )
    })();

    let _ = fs::remove_dir_all(&root);
    res
}
