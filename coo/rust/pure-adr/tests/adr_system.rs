//! Comprehensive integration tests for `pure-adr` (positive, negative, mutation,
//! determinism, secret/IP hygiene, symlink safety, drift detection, bidirectional
//! Symptom-Map / alert-map lookup, legacy fallback, and hook-ready `context`).

use pure_common::json::{JsonValue, parse as parse_json};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pure-adr"))
}

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base_raw = env::temp_dir();
        let base = fs::canonicalize(&base_raw).unwrap_or(base_raw);
        let dir = base.join(format!(
            "pure-adr-it-{label}-{}-{seq}-{ns}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create tempdir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_adr(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn pure-adr")
}

fn stdout_str(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr_str(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn seed_symptom_and_alerts(repo: &Path) {
    fs::create_dir_all(repo.join("docs/20-decisions")).expect("mkdir docs/20-decisions");
    fs::create_dir_all(repo.join("config")).expect("mkdir config");
    fs::write(
        repo.join("docs/SYMPTOM-MAP.md"),
        "# Symptom Map\n\n## `pure` / `chief`\n\n\
         | Symptom | Root Cause | 1-Line Check | Fix | Hard Guard |\n\
         |---|---|---|---|---|\n\
         | `chief-listener` silent while gateway reports READY | `pure-watch wait-event` stopped | `pure-discord health --json` | Re-arm listener safely | `watchdog.json` `chief-listener` |\n\
         | Config drift on `pre-push` hook | Hook updated without regression test | `bash -n coo/scripts/pre-push` | Run `ops-eval.py` and re-link | `coo/scripts/pre-push` |\n",
    )
    .expect("write SYMPTOM-MAP.md");

    fs::write(
        repo.join("config/alert-map.json"),
        r#"[
  {
    "key": "chief-listener",
    "source": "watchdog",
    "mode": "heal",
    "verify_cmd": "pure-discord health --json",
    "fix": "re-arm wait-event cleanly",
    "guard_file": "coo/scripts/pre-push",
    "guard_symbol": "resolve_pure_adr_bin"
  },
  {
    "key": "disk-quota-high",
    "source": "probe",
    "mode": "warn",
    "verify_cmd": "df -h /",
    "fix": "prune old logs",
    "guard_file": "coo/rust/pure-patrol/src/lib.rs",
    "guard_symbol": "check_disk"
  }
]"#,
    )
    .expect("write alert-map.json");

    fs::write(
        repo.join("docs/DECISIONS.md"),
        "# Decisions\n\n\
         ### 2026-12-28 — Enforce chief-listener liveness loop\n\
         - **Decision / Change**: Add 5s liveness check for chief-listener wait-event.\n\
         - **Trade-off & Why**: Avoids silent deaf daemon vs heartbeat-only checks.\n\
         - **Enforced By**: `watchdog.json` `chief-listener`\n",
    )
    .expect("write DECISIONS.md");

    fs::write(
        repo.join("docs/20-decisions/ADR-0099-legacy-note.md"),
        "# ADR-0099: Legacy chief-listener fallback note\n\nHistorical markdown-only decision before JSON schema.\n",
    )
    .expect("write legacy ADR");
}

fn create_sample_adr(repo: &Path, slug: &str, title: &str, extra_args: &[&str]) -> Output {
    let repo_s = repo.to_string_lossy().into_owned();
    let mut args = vec![
        "new",
        "--repo",
        &repo_s,
        "--slug",
        slug,
        "--title",
        title,
        "--date",
        "2027-01-02",
        "--owner",
        "maintainer",
        "--context",
        "Repeated incidents surfaced without linking symptom triage to prior rejected options.",
        "--decision",
        "Persist structured JSON ADRs under docs/adr and pair them with deterministic Markdown.",
        "--tradeoff",
        "Schema validation adds slight upfront structure while preventing silent drift and lost trade-offs.",
        "--effect",
        "Incident triage surfaces root causes, rejected alternatives, caveats, and rollback in under 5ms.",
        "--rollback",
        "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt",
        "Freeform markdown only::Cannot mechanically enforce required fields or symptom cross-references.",
        "--caveat",
        "Manual edits to JSON files require running pure-adr render before push.",
        "--enforced-by",
        "coo/rust/pure-adr/src/storage.rs:check_repo",
        "--enforced-by",
        "coo/scripts/pre-push",
        "--evidence",
        "cargo test -p pure-adr",
        "--symptom",
        "chief-listener::Listener stopped while gateway stayed ready::alert:chief-listener",
        "--path",
        "coo/scripts/pre-push",
        "--path",
        "coo/rust/pure-adr",
    ];
    args.extend_from_slice(extra_args);
    run_adr(&args)
}

#[test]
fn init_new_render_check_determinism_and_selftest() {
    // Selftest passes end-to-end
    let st = run_adr(&["--selftest"]);
    assert_eq!(st.status.code(), Some(0), "selftest stderr: {}", stderr_str(&st));
    assert!(stdout_str(&st).contains("PURE_ADR_SELFTEST_OK"));

    let tmp = TempRepo::new("lifecycle");
    seed_symptom_and_alerts(tmp.path());
    let repo_s = tmp.path().to_string_lossy().into_owned();

    // Idempotent init
    let i1 = run_adr(&["init", "--repo", &repo_s, "--json"]);
    assert_eq!(i1.status.code(), Some(0), "{}", stderr_str(&i1));
    let j1 = parse_json(&stdout_str(&i1)).expect("valid init json");
    assert_eq!(j1.as_object().unwrap().get("index_created"), Some(&JsonValue::Bool(true)));

    let i2 = run_adr(&["init", "--repo", &repo_s, "--json"]);
    assert_eq!(i2.status.code(), Some(0));
    let j2 = parse_json(&stdout_str(&i2)).expect("valid init2 json");
    assert_eq!(j2.as_object().unwrap().get("index_created"), Some(&JsonValue::Bool(false)));

    // Create ADR-0001 + check passes
    let c1 = create_sample_adr(
        tmp.path(),
        "listener-liveness-adr",
        "Enforce listener liveness and schema ADR",
        &["--json"],
    );
    assert_eq!(c1.status.code(), Some(0), "stderr: {}", stderr_str(&c1));
    let jc1 = parse_json(&stdout_str(&c1)).expect("new json");
    assert_eq!(
        jc1.as_object().unwrap().get("id").and_then(JsonValue::as_str),
        Some("ADR-0001")
    );

    // Deterministic byte-for-byte render parity across repeat runs
    let md_path = tmp.path().join("docs/adr/ADR-0001-listener-liveness-adr.md");
    let idx_path = tmp.path().join("docs/adr/INDEX.md");
    let md_bytes_1 = fs::read(&md_path).expect("read md1");
    let idx_bytes_1 = fs::read(&idx_path).expect("read idx1");

    let rc_ok = run_adr(&["render", "--repo", &repo_s, "--check"]);
    assert_eq!(rc_ok.status.code(), Some(0), "{}", stderr_str(&rc_ok));

    let chk = run_adr(&["check", "--repo", &repo_s, "--json"]);
    assert_eq!(chk.status.code(), Some(0), "{}", stderr_str(&chk));
    let jchk = parse_json(&stdout_str(&chk)).expect("check json");
    assert_eq!(jchk.as_object().unwrap().get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(jchk.as_object().unwrap().get("adrs").and_then(JsonValue::as_u64_exact), Some(1));
    assert_eq!(
        jchk.as_object().unwrap().get("matched_alert_keys").and_then(JsonValue::as_u64_exact),
        Some(1)
    );

    // Mutation: tamper rendered Markdown -> render --check AND check both FAIL, render restores exact bytes
    fs::write(&md_path, "# tampered content\n").expect("tamper md");
    assert_eq!(run_adr(&["render", "--repo", &repo_s, "--check"]).status.code(), Some(1));
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(1));

    let rr = run_adr(&["render", "--repo", &repo_s]);
    assert_eq!(rr.status.code(), Some(0), "{}", stderr_str(&rr));
    assert_eq!(fs::read(&md_path).expect("read md2"), md_bytes_1);
    assert_eq!(fs::read(&idx_path).expect("read idx2"), idx_bytes_1);
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));
}

#[test]
fn negative_schema_hygiene_paths_dates_and_policy_only() {
    let tmp = TempRepo::new("neg-schema");
    let repo_s = tmp.path().to_string_lossy().into_owned();

    // 1. Private IPv4 leak rejected without touching disk
    let priv_ip = ["192", ".168", ".55.10"].concat();
    let bad_ctx = format!("Failure talking to private host {priv_ip} on internal bridge.");
    let o_ip = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "ip-leak-test",
        "--title", "Reject private IP leak",
        "--date", "2027-01-02",
        "--owner", "tester",
        "--context", &bad_ctx,
        "--decision", "Block RFC1918 and CGNAT IPv4 addresses in all ADR text fields.",
        "--tradeoff", "Prevents accidental infrastructure leaks into public repositories.",
        "--effect", "Zero private IP leaks survive schema validation or pre-push checks.",
        "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt", "Manual review::Humans miss embedded private IPs inside long incident notes.",
        "--caveat", "Public RFC 5737 documentation IPs remain allowed for generic examples.",
        "--enforced-by", "coo/rust/pure-adr/src/hygiene.rs:scan_text",
        "--evidence", "cargo test -p pure-adr",
        "--proactive",
    ]);
    assert_eq!(o_ip.status.code(), Some(2));
    assert!(stderr_str(&o_ip).contains("private IPv4 192.168/16"));
    assert!(!stderr_str(&o_ip).contains(&priv_ip), "error must not echo leaked IP");
    assert!(!tmp.path().join("docs/adr").exists(), "failed new must not touch disk");

    // 2. GitHub token & CGNAT IP rejected
    let fake_gh = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    let bad_rb = format!("Revoke {fake_gh} and restore backup state cleanly.");
    let o_tok = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "tok-leak-test",
        "--title", "Reject GitHub token leak",
        "--date", "2027-01-02",
        "--owner", "tester",
        "--context", "Testing fail-closed token detection across every string field.",
        "--decision", "Reject credential-shaped strings before writing any ADR JSON file.",
        "--tradeoff", "Blocks tokens at creation time rather than waiting for pre-push hygiene.",
        "--effect", "Prevents secrets from ever touching disk or git history.",
        "--rollback", &bad_rb,
        "--alt", "Post-hoc scrubbing::Secrets committed to git history remain exposed.",
        "--caveat", "Pattern matching targets standard token prefixes and key headers.",
        "--enforced-by", "coo/rust/pure-adr/src/hygiene.rs:scan_text",
        "--evidence", "cargo test -p pure-adr",
        "--proactive",
    ]);
    assert_eq!(o_tok.status.code(), Some(2));
    assert!(stderr_str(&o_tok).contains("GitHub token"));
    assert!(!stderr_str(&o_tok).contains(&fake_gh), "error must not echo raw token");

    // 3. Invalid calendar date (2026-02-29 non-leap year) rejected
    let o_date = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "bad-date-case",
        "--title", "Reject non-leap Feb 29 date",
        "--date", "2026-02-29",
        "--owner", "tester",
        "--context", "Testing strict calendar date validation on non-leap February 29.",
        "--decision", "Validate every ADR date against the real Gregorian calendar.",
        "--tradeoff", "Catches typos immediately instead of accepting impossible dates.",
        "--effect", "All persisted ADR dates sort and parse cleanly across tools.",
        "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt", "Regex only::Regex YYYY-MM-DD allows 2026-02-29 and 2026-99-99.",
        "--caveat", "Dates outside 1970..=2100 are rejected fail-closed.",
        "--enforced-by", "coo/rust/pure-adr/src/schema.rs:is_valid_iso_date",
        "--evidence", "cargo test -p pure-adr",
        "--proactive",
    ]);
    assert_eq!(o_date.status.code(), Some(2));
    assert!(stderr_str(&o_date).contains("invalid ISO calendar date"));

    // 4. Non-proactive ADR with zero symptoms rejected
    let o_sym = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "missing-symptom",
        "--title", "Reject missing symptoms when not proactive",
        "--date", "2027-01-02",
        "--owner", "tester",
        "--context", "Reactive ADRs must link back to at least one Symptom Map entry.",
        "--decision", "Require non-empty symptoms array whenever proactive is false.",
        "--tradeoff", "Ensures bidirectional incident-to-decision traceability.",
        "--effect", "Every reactive decision shows up during incident triage lookup.",
        "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt", "Optional symptoms::Allows disconnected ADRs that triage never finds.",
        "--caveat", "Genuinely proactive decisions must explicitly pass --proactive.",
        "--enforced-by", "coo/rust/pure-adr/src/schema.rs:validate",
        "--evidence", "cargo test -p pure-adr",
    ]);
    assert_eq!(o_sym.status.code(), Some(2));
    assert!(stderr_str(&o_sym).contains("symptoms: must have >= 1 entry"));

    // 5. Path traversal `..` and absolute path in `paths[]` rejected in schema
    for bad_p in ["../secrets.env", "coo/../etc/passwd", "/etc/passwd", "~/private"] {
        let o_path = run_adr(&[
            "new", "--repo", &repo_s,
            "--slug", "bad-path-case",
            "--title", "Reject unsafe paths pattern",
            "--date", "2027-01-02",
            "--owner", "tester",
            "--context", "Hook path matching must never accept traversal or host-absolute paths.",
            "--decision", "Reject .., ., leading /, ~, and backslashes in ADR paths arrays.",
            "--tradeoff", "Keeps hook context matching strictly repo-scoped and deterministic.",
            "--effect", "Prevents directory escape and ambiguous path rules.",
            "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
            "--alt", "Unchecked strings::Allows broken or unsafe paths inside ADR metadata.",
            "--caveat", "All paths must use clean forward-slash repo-relative prefixes or globs.",
            "--enforced-by", "coo/rust/pure-adr/src/schema.rs:validate_relative_path_pattern",
            "--evidence", "cargo test -p pure-adr",
            "--proactive",
            "--path", bad_p,
        ]);
        assert_eq!(o_path.status.code(), Some(2), "bad path {bad_p} was accepted!");
    }

    // 6. Bare POLICY-ONLY without concrete reason rejected; POLICY-ONLY: <reason> accepted
    let o_pol_bad = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "policy-bare-bad",
        "--title", "Reject bare POLICY-ONLY guard",
        "--date", "2027-01-02",
        "--owner", "tester",
        "--context", "POLICY-ONLY entries must explain why mechanical enforcement is not possible.",
        "--decision", "Require 'POLICY-ONLY: <reason>' with at least 8 non-whitespace chars.",
        "--tradeoff", "Prevents lazy POLICY-ONLY labels without honest boundary justification.",
        "--effect", "Keeps the enforcement boundary transparent and auditable.",
        "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt", "Accept bare string::Lets unverified prose masquerade as justified policy.",
        "--caveat", "Reason quality itself remains subject to dual-axis review.",
        "--enforced-by", "POLICY-ONLY",
        "--evidence", "cargo test -p pure-adr",
        "--proactive",
    ]);
    assert_eq!(o_pol_bad.status.code(), Some(2));
    assert!(stderr_str(&o_pol_bad).contains("POLICY-ONLY"));
}

#[test]
fn check_rejects_orphans_duplicates_cycles_broken_refs_invalid_enum_and_symlinks() {
    let tmp = TempRepo::new("neg-check");
    seed_symptom_and_alerts(tmp.path());
    let repo_s = tmp.path().to_string_lossy().into_owned();

    let c1 = create_sample_adr(tmp.path(), "alpha-base", "Alpha baseline ADR record", &[]);
    assert_eq!(c1.status.code(), Some(0), "{}", stderr_str(&c1));

    // 1. Orphan markdown file rejected
    let orphan = tmp.path().join("docs/adr/ADR-0099-orphan.md");
    fs::write(&orphan, "# orphan\n").expect("write orphan");
    let o_orph = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_orph.status.code(), Some(1));
    assert!(stderr_str(&o_orph).contains("orphan Markdown file"));
    fs::remove_file(&orphan).expect("rm orphan");

    // 2. Duplicate ID rejected (two files both claiming ADR-0001)
    let orig_json = fs::read_to_string(tmp.path().join("docs/adr/ADR-0001-alpha-base.json"))
        .expect("read adr1");
    let dup_json = orig_json.replace("\"alpha-base\"", "\"beta-dup\"");
    let dup_path = tmp.path().join("docs/adr/ADR-0001-beta-dup.json");
    fs::write(&dup_path, dup_json).expect("write dup");
    let o_dup = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_dup.status.code(), Some(1));
    assert!(stderr_str(&o_dup).contains("duplicate ADR id"));
    fs::remove_file(&dup_path).expect("rm dup");

    // 3. Invalid status enum rejected
    let bad_status = orig_json.replace("\"accepted\"", "\"shipped\"");
    let bad_st_path = tmp.path().join("docs/adr/ADR-0001-alpha-base.json");
    fs::write(&bad_st_path, bad_status).expect("write bad status");
    let o_st = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_st.status.code(), Some(1));
    assert!(stderr_str(&o_st).contains("invalid status"));
    fs::write(&bad_st_path, &orig_json).expect("restore adr1");

    // 4. Dangling supersedes ref rejected
    let dangling = orig_json.replace("\"supersedes\": null", "\"supersedes\": \"ADR-0042\"");
    fs::write(&bad_st_path, dangling).expect("write dangling");
    let o_dang = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_dang.status.code(), Some(1));
    assert!(stderr_str(&o_dang).contains("dangling supersedes"));
    fs::write(&bad_st_path, &orig_json).expect("restore adr1");

    // 5. Supersession symmetry & cycle A <-> B rejected
    let c2 = create_sample_adr(
        tmp.path(),
        "beta-next",
        "Beta superseding ADR record",
        &["--supersedes", "ADR-0001"],
    );
    assert_eq!(c2.status.code(), Some(0), "{}", stderr_str(&c2));
    // ADR-0001 was symmetrically transitioned to superseded -> ADR-0002, so check PASSES!
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));
    let adr1_superseded = fs::read_to_string(&bad_st_path).expect("read superseded adr1");
    assert!(adr1_superseded.contains("\"status\": \"superseded\""));
    assert!(adr1_superseded.contains("\"superseded_by\": \"ADR-0002\""));

    // Asymmetric supersession: reverting ADR-0001 back to accepted while ADR-0002 supersedes it FAILS!
    fs::write(&bad_st_path, &orig_json).expect("write asymmetric adr1");
    assert_eq!(run_adr(&["render", "--repo", &repo_s]).status.code(), Some(0));
    let o_asym = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_asym.status.code(), Some(1));
    assert!(stderr_str(&o_asym).contains("asymmetric supersession"));

    // Cycle A <-> B rejected
    let cyclic = adr1_superseded.replace("\"supersedes\": null", "\"supersedes\": \"ADR-0002\"");
    fs::write(&bad_st_path, cyclic).expect("write cyclic");
    let o_cyc = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_cyc.status.code(), Some(1));
    assert!(stderr_str(&o_cyc).contains("supersession cycle"));
    fs::write(&bad_st_path, &adr1_superseded).expect("restore superseded adr1");
    assert_eq!(run_adr(&["render", "--repo", &repo_s]).status.code(), Some(0));

    // 6. Broken alert:<key> cross-reference against alert-map.json fails closed
    let bad_alert = adr1_superseded.replace("alert:chief-listener", "alert:does-not-exist");
    fs::write(&bad_st_path, bad_alert).expect("write bad alert ref");
    assert_eq!(run_adr(&["render", "--repo", &repo_s]).status.code(), Some(0));
    let o_ba = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_ba.status.code(), Some(1));
    assert!(stderr_str(&o_ba).contains("unresolved alert reference"));
    fs::write(&bad_st_path, &adr1_superseded).expect("restore superseded adr1");
    assert_eq!(run_adr(&["render", "--repo", &repo_s]).status.code(), Some(0));

    // 7. Symlink entry inside docs/adr rejected fail-closed
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_path = tmp.path().join("docs/adr/ADR-0050-link.md");
        symlink(tmp.path().join("docs/DECISIONS.md"), &sym_path).expect("create symlink");
        let o_sym = run_adr(&["check", "--repo", &repo_s]);
        assert_eq!(o_sym.status.code(), Some(1));
        assert!(stderr_str(&o_sym).contains("symlink"));
        fs::remove_file(&sym_path).expect("rm symlink");
    }

    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));
}

#[test]
fn lookup_and_context_unify_adrs_symptom_map_alerts_and_legacy_cleanly() {
    let tmp = TempRepo::new("search-ctx");
    seed_symptom_and_alerts(tmp.path());
    let repo_s = tmp.path().to_string_lossy().into_owned();

    let c1 = create_sample_adr(
        tmp.path(),
        "listener-guard",
        "Enforce listener liveness guard",
        &[],
    );
    assert_eq!(c1.status.code(), Some(0), "{}", stderr_str(&c1));

    // Unified lookup hits ALL 4 sources (ADR, SYMPTOM-MAP, alert-map, legacy DECISIONS + 20-decisions)
    let lk = run_adr(&["lookup", "chief-listener", "--repo", &repo_s, "--json"]);
    assert_eq!(lk.status.code(), Some(0), "{}", stderr_str(&lk));
    let jlk = parse_json(&stdout_str(&lk)).expect("lookup json");
    let root = jlk.as_object().unwrap();
    assert!(!root.get("adrs").unwrap().as_array().unwrap().is_empty());
    assert!(!root.get("symptoms").unwrap().as_array().unwrap().is_empty());
    assert!(!root.get("alerts").unwrap().as_array().unwrap().is_empty());
    let legacy = root.get("legacy").unwrap().as_array().unwrap();
    assert!(legacy.len() >= 2, "expected DECISIONS.md + 20-decisions legacy hits");
    assert!(legacy.iter().all(|it| it.as_object().unwrap().get("legacy") == Some(&JsonValue::Bool(true))));

    // Human-readable lookup output shows decision, rejected alternatives, caveats, rollback
    let lk_txt = run_adr(&["lookup", "chief-listener", "--repo", &repo_s]);
    assert_eq!(lk_txt.status.code(), Some(0));
    let txt = stdout_str(&lk_txt);
    assert!(txt.contains("Matched Symptoms"));
    assert!(txt.contains("Matched Alerts"));
    assert!(txt.contains("Linked ADRs"));
    assert!(txt.contains("Rejected:"));
    assert!(txt.contains("Rollback:"));
    assert!(txt.contains("[legacy]"));

    // Hook-ready `context --path` matches via `paths[]` prefix (both relative and absolute paths!)
    let abs_file = tmp.path().join("coo/rust/pure-adr/src/storage.rs");
    let abs_s = abs_file.to_string_lossy().into_owned();
    for path_arg in ["coo/scripts/pre-push", "coo/rust/pure-adr/src/lib.rs", abs_s.as_str()] {
        let ctx = run_adr(&["context", "--repo", &repo_s, "--path", path_arg, "--json"]);
        assert_eq!(ctx.status.code(), Some(0), "path={path_arg} err={}", stderr_str(&ctx));
        let jctx = parse_json(&stdout_str(&ctx)).expect("context json");
        let obj = jctx.as_object().unwrap();
        assert_eq!(obj.get("match_count").and_then(JsonValue::as_u64_exact), Some(1));
        assert!(!obj.get("caveats").unwrap().as_array().unwrap().is_empty());
        assert!(!obj.get("alternatives_rejected").unwrap().as_array().unwrap().is_empty());
        assert!(!obj.get("rollback").unwrap().as_array().unwrap().is_empty());
    }

    // Prefix boundary safety: `coo/rust/pure-adr-other/src/lib.rs` must NOT match `coo/rust/pure-adr`!
    let ctx_sib = run_adr(&[
        "context",
        "--repo",
        &repo_s,
        "--path",
        "coo/rust/pure-adr-other/src/lib.rs",
        "--json",
    ]);
    assert_eq!(ctx_sib.status.code(), Some(0));
    let jsib = parse_json(&stdout_str(&ctx_sib)).expect("sibling json");
    assert_eq!(jsib.as_object().unwrap().get("match_count").and_then(JsonValue::as_u64_exact), Some(0));

    // Hook-ready `context --alert-key` matches ADR + symptom + alert
    let ctx_ak = run_adr(&["context", "--repo", &repo_s, "--alert-key", "chief-listener", "--json"]);
    assert_eq!(ctx_ak.status.code(), Some(0));
    let jak = parse_json(&stdout_str(&ctx_ak)).expect("alert-key json");
    let ak_obj = jak.as_object().unwrap();
    assert_eq!(ak_obj.get("match_count").and_then(JsonValue::as_u64_exact), Some(1));
    assert!(!ak_obj.get("symptom_matches").unwrap().as_array().unwrap().is_empty());
    assert!(!ak_obj.get("alert_matches").unwrap().as_array().unwrap().is_empty());

    // Unrelated path exits 0 with empty matches and ZERO plain-text hook noise
    let ctx_unrel_txt = run_adr(&["context", "--repo", &repo_s, "--path", "README.md"]);
    assert_eq!(ctx_unrel_txt.status.code(), Some(0));
    assert!(stdout_str(&ctx_unrel_txt).is_empty(), "expected zero plain-text noise on unrelated path");

    let ctx_unrel_json = run_adr(&["context", "--repo", &repo_s, "--path", "README.md", "--json"]);
    assert_eq!(ctx_unrel_json.status.code(), Some(0));
    let junrel = parse_json(&stdout_str(&ctx_unrel_json)).expect("unrelated json");
    assert_eq!(junrel.as_object().unwrap().get("match_count").and_then(JsonValue::as_u64_exact), Some(0));

    // Traversal `..` in `context --path` fails closed with rc=2
    let ctx_trav = run_adr(&["context", "--repo", &repo_s, "--path", "../etc/passwd"]);
    assert_eq!(ctx_trav.status.code(), Some(2));
}

#[test]
fn check_enforces_spec_sync_filename_match_unknown_fields_and_superseded_invariants() {
    let tmp = TempRepo::new("spec-invariants");
    seed_symptom_and_alerts(tmp.path());
    let repo_s = tmp.path().to_string_lossy().into_owned();

    // Copy real canonical spec from pure repo into temp repo and verify check validates it
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let real_spec = manifest_dir.join("../../specs/adr-schema.v1.json");
    assert!(real_spec.is_file(), "missing {}", real_spec.display());
    fs::create_dir_all(tmp.path().join("coo/specs")).expect("mkdir specs");
    let dst_spec = tmp.path().join("coo/specs/adr-schema.v1.json");
    fs::copy(&real_spec, &dst_spec).expect("copy real spec");

    let c1 = create_sample_adr(tmp.path(), "baseline-spec-check", "Baseline spec check record", &[]);
    assert_eq!(c1.status.code(), Some(0), "{}", stderr_str(&c1));
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));

    // Mutation 1: drift spec schema_version or additionalProperties -> check FAILS closed
    let spec_orig = fs::read_to_string(&dst_spec).expect("read spec");
    fs::write(&dst_spec, spec_orig.replace("\"schema_version\": \"1.0\"", "\"schema_version\": \"9.9\""))
        .expect("tamper spec");
    let o_spec = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_spec.status.code(), Some(1));
    assert!(stderr_str(&o_spec).contains("schema_version mismatch"));
    fs::write(&dst_spec, spec_orig.replacen("\"additionalProperties\": false", "\"additionalProperties\": true", 1))
        .expect("tamper additionalProperties");
    let o_ap = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_ap.status.code(), Some(1));
    assert!(stderr_str(&o_ap).contains("additionalProperties: false"));
    fs::write(&dst_spec, &spec_orig).expect("restore spec");

    // Mutation 2: unknown top-level field (additionalProperties: false) rejected
    let adr1_path = tmp.path().join("docs/adr/ADR-0001-baseline-spec-check.json");
    let adr1_orig = fs::read_to_string(&adr1_path).expect("read adr1");
    let with_extra = adr1_orig.replace("\"superseded_by\": null", "\"superseded_by\": null,\n  \"rogue_field\": true");
    fs::write(&adr1_path, with_extra).expect("write rogue field");
    let o_extra = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_extra.status.code(), Some(1));
    assert!(stderr_str(&o_extra).contains("unknown field 'rogue_field'"));
    fs::write(&adr1_path, &adr1_orig).expect("restore adr1");

    // Mutation 3: filename mismatch rejected
    let renamed = tmp.path().join("docs/adr/ADR-0001-wrong-slug.json");
    fs::rename(&adr1_path, &renamed).expect("rename to wrong slug");
    let o_fn = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_fn.status.code(), Some(1));
    assert!(stderr_str(&o_fn).contains("filename mismatch"));
    fs::rename(&renamed, &adr1_path).expect("restore filename");

    // Mutation 4: status=superseded requires non-null superseded_by
    let bad_sup = adr1_orig.replace("\"status\": \"accepted\"", "\"status\": \"superseded\"");
    fs::write(&adr1_path, bad_sup).expect("write superseded without superseded_by");
    let o_sup = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_sup.status.code(), Some(1));
    assert!(stderr_str(&o_sup).contains("superseded_by: required non-null"));
    fs::write(&adr1_path, &adr1_orig).expect("restore adr1");

    // Positive: context matches via enforced_by even when ADR has empty paths[]
    let no_paths_json = adr1_orig
        .replace(
            "  \"paths\": [\n    \"coo/scripts/pre-push\",\n    \"coo/rust/pure-adr\"\n  ],\n",
            "",
        );
    fs::write(&adr1_path, no_paths_json).expect("remove paths");
    assert_eq!(run_adr(&["render", "--repo", &repo_s]).status.code(), Some(0));
    let ctx_enf = run_adr(&[
        "context",
        "--repo",
        &repo_s,
        "--path",
        "coo/rust/pure-adr/src/storage.rs",
        "--json",
    ]);
    assert_eq!(ctx_enf.status.code(), Some(0));
    let jenf = parse_json(&stdout_str(&ctx_enf)).expect("ctx enf json");
    assert_eq!(
        jenf.as_object().unwrap().get("match_count").and_then(JsonValue::as_u64_exact),
        Some(1),
        "expected enforced_by path fallback match"
    );
    fs::write(&adr1_path, &adr1_orig).expect("restore adr1");
    assert_eq!(run_adr(&["render", "--repo", &repo_s]).status.code(), Some(0));
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));
}

#[test]
fn p0_relative_repo_and_symlinked_ancestor_succeed_while_internal_docs_symlink_fails_closed() {
    let tmp = TempRepo::new("p0-symlink");
    let real_parent = tmp.path().join("real_parent");
    let repo = real_parent.join("myrepo");
    let sibling = real_parent.join("sibling");
    fs::create_dir_all(&repo).expect("mkdir repo");
    fs::create_dir_all(&sibling).expect("mkdir sibling");
    seed_symptom_and_alerts(&repo);

    // 1. Symlinked ancestor ABOVE repo (mirrors macOS /var -> /private/var) MUST succeed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_parent = tmp.path().join("sym_parent");
        symlink(&real_parent, &sym_parent).expect("create ancestor symlink");
        let repo_via_sym = sym_parent.join("myrepo");
        let sym_s = repo_via_sym.to_string_lossy().into_owned();

        let o_init = run_adr(&["init", "--repo", &sym_s]);
        assert_eq!(o_init.status.code(), Some(0), "init via symlink ancestor failed: {}", stderr_str(&o_init));
        assert!(repo.join("docs/adr/.gitignore").is_file());

        let o_new = create_sample_adr(&repo_via_sym, "sym-ancestor-ok", "Symlink ancestor compatibility ADR", &[]);
        assert_eq!(o_new.status.code(), Some(0), "new via symlink ancestor failed: {}", stderr_str(&o_new));

        let o_chk = run_adr(&["check", "--repo", &sym_s]);
        assert_eq!(o_chk.status.code(), Some(0), "check via symlink ancestor failed: {}", stderr_str(&o_chk));

        // Non-existent new file under symlinked workspace (PreToolUse write_file scenario) MUST match!
        let new_file_via_sym = repo_via_sym.join("coo/rust/pure-adr/src/brand_new_unwritten.rs");
        let o_ctx = run_adr(&[
            "context",
            "--repo",
            &sym_s,
            "--path",
            &new_file_via_sym.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(o_ctx.status.code(), Some(0), "{}", stderr_str(&o_ctx));
        let jctx = parse_json(&stdout_str(&o_ctx)).expect("ctx json");
        assert_eq!(jctx.as_object().unwrap().get("match_count").and_then(JsonValue::as_u64_exact), Some(1));

        // 2. Relative `--repo ../myrepo` from sibling directory MUST succeed!
        let rel_chk = Command::new(bin())
            .current_dir(&sibling)
            .args(["check", "--repo", "../myrepo"])
            .output()
            .expect("spawn relative check");
        assert_eq!(rel_chk.status.code(), Some(0), "relative --repo ../myrepo failed: {}", stderr_str(&rel_chk));

        // 3. Internal `repo/docs` symlink pointing outside repo MUST fail closed & write ZERO files outside!
        for precreate_adr in [false, true] {
            let repo2 = tmp.path().join(format!("escape_repo_{precreate_adr}"));
            let outside = tmp.path().join(format!("outside_{precreate_adr}"));
            fs::create_dir_all(&repo2).expect("mkdir repo2");
            fs::create_dir_all(&outside).expect("mkdir outside");
            if precreate_adr {
                fs::create_dir_all(outside.join("adr")).expect("mkdir outside/adr");
            }
            symlink(&outside, repo2.join("docs")).expect("create docs symlink escape");
            let r2_s = repo2.to_string_lossy().into_owned();

            assert_ne!(run_adr(&["init", "--repo", &r2_s]).status.code(), Some(0), "init escaped symlink");
            assert_ne!(
                create_sample_adr(&repo2, "escape-attempt", "Attempt escape via docs symlink", &[]).status.code(),
                Some(0),
                "new escaped symlink"
            );
            assert_ne!(run_adr(&["render", "--repo", &r2_s]).status.code(), Some(0), "render escaped symlink");
            assert_ne!(run_adr(&["check", "--repo", &r2_s]).status.code(), Some(0), "check accepted docs symlink");

            // Confirm ZERO files written inside `outside` or `outside/adr`
            let files_in_out: Vec<_> = fs::read_dir(&outside)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name() != "adr")
                .collect();
            assert!(files_in_out.is_empty(), "unexpected write in outside dir: {files_in_out:?}");
            if precreate_adr {
                assert_eq!(fs::read_dir(outside.join("adr")).unwrap().count(), 0, "unexpected write in outside/adr");
            } else {
                assert!(!outside.join("adr").exists(), "init/new created outside/adr through symlink!");
            }
        }
    }
}

#[test]
fn p1_duplicate_json_keys_control_chars_max_len_and_symptom_ref_schemes_rejected() {
    let tmp = TempRepo::new("p1-strict");
    seed_symptom_and_alerts(tmp.path());
    let repo_s = tmp.path().to_string_lossy().into_owned();

    let c1 = create_sample_adr(tmp.path(), "strict-base", "Strict validation baseline ADR", &[]);
    assert_eq!(c1.status.code(), Some(0), "{}", stderr_str(&c1));
    let adr1_path = tmp.path().join("docs/adr/ADR-0001-strict-base.json");
    let orig = fs::read_to_string(&adr1_path).expect("read adr1");

    // P1-1: Duplicate JSON key smuggling escaped token in first key MUST fail closed!
    let smuggled_tok = ["\\u0067hp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    let dup_key_json = orig.replace(
        "\"context\": \"",
        &format!("\"context\": \"leaked {smuggled_tok} first context value\",\n  \"context\": \""),
    );
    fs::write(&adr1_path, dup_key_json).expect("write dup key json");
    let o_dup = run_adr(&["check", "--repo", &repo_s]);
    assert_eq!(o_dup.status.code(), Some(1));
    assert!(stderr_str(&o_dup).contains("duplicate object key"), "stderr={}", stderr_str(&o_dup));
    fs::write(&adr1_path, &orig).expect("restore");

    // P1-2: NUL, ANSI ESC, embedded newline in title, and whitespace-padded maxLength bypass rejected!
    for (label, needle, repl) in [
        ("nul_in_context", "Repeated incidents", "Repeated\\u0000incidents"),
        ("esc_in_title", "Strict validation baseline ADR", "Strict\\u001b[31m validation"),
        ("newline_in_title", "Strict validation baseline ADR", "Strict\\nvalidation baseline"),
        (
            "padded_owner_max",
            "\"owner\": \"maintainer\"",
            &format!("\"owner\": \"{}\"", " ".repeat(45) + "ok"),
        ),
    ] {
        let mut_json = orig.replace(needle, repl);
        assert_ne!(mut_json, orig, "mutation {label} was no-op");
        fs::write(&adr1_path, mut_json).expect("write mutated");
        let o = run_adr(&["check", "--repo", &repo_s]);
        assert_eq!(o.status.code(), Some(1), "case {label} was accepted!");
        fs::write(&adr1_path, &orig).expect("restore");
    }

    // P1-3: Leading whitespace or unknown scheme in symptom_ref rejected fail-closed!
    for (label, bad_ref) in [
        ("leading_space", " alert:nonexistent"),
        ("unknown_scheme", "alerts:nonexistent"),
        ("no_scheme", "chief-listener"),
    ] {
        let mut_json = orig.replace("alert:chief-listener", bad_ref);
        fs::write(&adr1_path, mut_json).expect("write bad symptom_ref");
        let o = run_adr(&["check", "--repo", &repo_s]);
        assert_eq!(o.status.code(), Some(1), "symptom_ref case {label} bypassed check!");
        fs::write(&adr1_path, &orig).expect("restore");
    }

    // P2-3: Trailing-slash duplicate paths, case-insensitive duplicate symptom IDs, and POLICY_ONLY variants rejected!
    let dup_slash = orig.replace(
        "\"coo/rust/pure-adr\"",
        "\"coo/rust/pure-adr\",\n    \"coo/rust/pure-adr/\"",
    );
    fs::write(&adr1_path, dup_slash).expect("write dup slash path");
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(1));
    fs::write(&adr1_path, &orig).expect("restore");

    let policy_var = orig.replace(
        "\"coo/scripts/pre-push\"",
        "\"`POLICY_ONLY`\"",
    );
    fs::write(&adr1_path, policy_var).expect("write policy variant");
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(1));
    fs::write(&adr1_path, &orig).expect("restore");

    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));
}

#[test]
fn p1_wildcard_alerts_legacy_frontmatter_ranking_non_path_noise_and_p2_escaping() {
    let tmp = TempRepo::new("p1-p2-full");
    seed_symptom_and_alerts(tmp.path());
    let repo_s = tmp.path().to_string_lossy().into_owned();

    // Add wildcard entries to alert-map.json and frontmatter legacy ADR with deep body mention
    fs::write(
        tmp.path().join("config/alert-map.json"),
        r#"[
  {"key":"chief-listener","source":"watchdog","mode":"heal","verify_cmd":"pure-discord health --json","fix":"re-arm wait-event","guard_file":"coo/scripts/pre-push","guard_symbol":"resolve_pure_adr_bin"},
  {"key":"unit:*","source":"livepilot","mode":"auto","verify_cmd":"systemctl status","fix":"restart unit cleanly","guard_file":"coo/rust/pure-adr/src/storage.rs","guard_symbol":"check_repo"},
  {"key":"unit:*:oom","source":"livepilot","mode":"manual","verify_cmd":"dmesg | grep oom","fix":"raise memory limit","guard_file":"coo/rust/pure-adr/src/search.rs","guard_symbol":"context_repo"}
]"#,
    )
    .expect("write wildcard alert-map");

    fs::write(
        tmp.path().join("docs/20-decisions/ADR-0039-ops-hub.md"),
        "---\ntitle: \"ADR-0039: Central Ops Hub\"\ndate: 2026-12-11\nstatus: accepted\n---\n\n\
         # ADR-0039: Central Ops Hub\n\n\
         - Line 1\n- Line 2\n- Line 3\n- Line 4\n- Line 5\n- Line 6\n- Line 7\n- Line 8\n- Line 9\n\
         - Deep body invariant: never restart netlogd mid-stream.\n",
    )
    .expect("write frontmatter legacy ADR");

    // Create ADR-0001 with wildcard symptom `unit:*:oom` AND GFM special chars (`foo\|bar`, embedded backticks)
    let o1 = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "wildcard-oom-v1",
        "--title", "Enforce unit OOM wildcard guard v1",
        "--date", "2027-01-02",
        "--owner", "maintainer",
        "--context", "Services hit OOM kills without matching wildcard alert rules in triage.",
        "--decision", "Match single-segment colon wildcards cleanly across check, lookup, and context.",
        "--tradeoff", "Exact specificity ranking avoids generic wildcards masking OOM alerts.",
        "--effect", "Wildcard alert keys resolve deterministically in under 2ms with zero false matches.",
        "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt", "Substring match on foo\\|bar::Causes cross-alert collisions and breaks GFM pipes.",
        "--caveat", "Bare wildcard * or double ** remain disallowed by schema validation.",
        "--enforced-by", "coo/rust/pure-adr/src/sources.rs:`resolve_alert_entry`",
        "--enforced-by", "coo/scripts/pre-push",
        "--evidence", "cargo test -p pure-adr",
        "--symptom", "unit:*:oom::Service OOM killer triggered on foo\\|bar::alert:unit:*:oom",
        "--path", "coo/scripts/pre-push",
        "--path", "coo/rust/pure-adr",
    ]);
    assert_eq!(o1.status.code(), Some(0), "wildcard ADR create failed: {}", stderr_str(&o1));

    // Verify P2-2 GFM escaping & dynamic backtick fences in rendered Markdown
    let md1 = fs::read_to_string(tmp.path().join("docs/adr/ADR-0001-wildcard-oom-v1.md")).expect("read md1");
    assert!(md1.contains(r"foo\\\|bar"), "expected escaped backslash+pipe in md1: {md1}");
    assert!(md1.contains("`` coo/rust/pure-adr/src/sources.rs:`resolve_alert_entry` ``"), "expected dynamic fence in md1: {md1}");

    // Reject bare `*` and `**` in symptom ID
    let o_bad_wc = run_adr(&[
        "new", "--repo", &repo_s,
        "--slug", "bad-wildcard-id",
        "--title", "Reject bare wildcard symptom id",
        "--date", "2027-01-02",
        "--owner", "maintainer",
        "--context", "Overly broad wildcard patterns would match every unrelated alert.",
        "--decision", "Disallow bare star and double-star wildcard patterns in ADR symptom IDs.",
        "--tradeoff", "Preserves targeted incident triage instead of noisy catch-all matches.",
        "--effect", "Every symptom ID maps cleanly to a bounded family of alerts.",
        "--rollback", "git revert HEAD && pure-adr check --repo . --allow-empty",
        "--alt", "Allow **::Matches arbitrary unrelated alerts across namespaces.",
        "--caveat", "Multi-segment wildcards must be listed explicitly by family.",
        "--enforced-by", "coo/rust/pure-adr/src/schema.rs:is_valid_symptom_id",
        "--evidence", "cargo test -p pure-adr",
        "--symptom", "unit:**:oom::Invalid double star wildcard",
    ]);
    assert_eq!(o_bad_wc.status.code(), Some(2));

    // Create ADR-0002 superseding ADR-0001 (symmetric update) and verify ADR-0002 outranks superseded ADR-0001!
    let o2 = create_sample_adr(
        tmp.path(),
        "wildcard-oom-v2",
        "Enforce unit OOM wildcard guard v2",
        &["--supersedes", "ADR-0001"],
    );
    assert_eq!(o2.status.code(), Some(0), "{}", stderr_str(&o2));
    assert_eq!(run_adr(&["check", "--repo", &repo_s]).status.code(), Some(0));

    // Superseding already-superseded ADR-0001 again MUST fail closed!
    let o3_dup_sup = create_sample_adr(
        tmp.path(),
        "wildcard-oom-v3",
        "Conflicting superseder for ADR-0001",
        &["--supersedes", "ADR-0001"],
    );
    assert_eq!(o3_dup_sup.status.code(), Some(2));
    assert!(stderr_str(&o3_dup_sup).contains("already superseded"));

    // Context ranking: ADR-0002 [accepted] MUST rank ahead of ADR-0001 [superseded] & surface superseded_by!
    let ctx_rank = run_adr(&["context", "--repo", &repo_s, "--path", "coo//scripts/./pre-push", "--json"]);
    assert_eq!(ctx_rank.status.code(), Some(0), "{}", stderr_str(&ctx_rank));
    let jrank = parse_json(&stdout_str(&ctx_rank)).expect("rank json");
    let matches = jrank.as_object().unwrap().get("matches").unwrap().as_array().unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].as_object().unwrap().get("id").and_then(JsonValue::as_str), Some("ADR-0002"));
    assert_eq!(matches[1].as_object().unwrap().get("id").and_then(JsonValue::as_str), Some("ADR-0001"));
    assert_eq!(
        matches[1].as_object().unwrap().get("superseded_by").and_then(JsonValue::as_str),
        Some("ADR-0002")
    );

    // P1-6: Short non-path words like "rust" or "ci" MUST return 0 matches cleanly (zero false positives)
    for word in ["rust", "ci"] {
        let o_w = run_adr(&["context", "--repo", &repo_s, "--path", word, "--json"]);
        assert_eq!(o_w.status.code(), Some(0), "word={word} err={}", stderr_str(&o_w));
        let jw = parse_json(&stdout_str(&o_w)).expect("word json");
        assert_eq!(
            jw.as_object().unwrap().get("match_count").and_then(JsonValue::as_u64_exact),
            Some(0),
            "short non-path word '{word}' falsely matched!"
        );
    }

    // P1-4: Wildcard alert resolution in context (`unit:netlog` -> `unit:*`, `unit:netlog:oom` -> `unit:*:oom` + ADR-0001)
    let o_wc1 = run_adr(&["context", "--repo", &repo_s, "--alert-key", "unit:netlog", "--json"]);
    assert_eq!(o_wc1.status.code(), Some(0));
    let jwc1 = parse_json(&stdout_str(&o_wc1)).expect("wc1 json");
    let a1 = jwc1.as_object().unwrap().get("alert_matches").unwrap().as_array().unwrap();
    assert_eq!(a1[0].as_object().unwrap().get("key").and_then(JsonValue::as_str), Some("unit:*"));

    let o_wc2 = run_adr(&["context", "--repo", &repo_s, "--alert-key", "unit:netlog:oom", "--json"]);
    assert_eq!(o_wc2.status.code(), Some(0));
    let jwc2 = parse_json(&stdout_str(&o_wc2)).expect("wc2 json");
    let a2 = jwc2.as_object().unwrap().get("alert_matches").unwrap().as_array().unwrap();
    assert_eq!(a2[0].as_object().unwrap().get("key").and_then(JsonValue::as_str), Some("unit:*:oom"));
    assert!(jwc2.as_object().unwrap().get("match_count").and_then(JsonValue::as_u64_exact).unwrap() >= 1);

    // P1-5: Legacy frontmatter date + deep body search (`netlogd` past line 8!)
    let o_leg = run_adr(&["lookup", "netlogd", "--repo", &repo_s, "--json"]);
    assert_eq!(o_leg.status.code(), Some(0));
    let jleg = parse_json(&stdout_str(&o_leg)).expect("leg json");
    let leg_arr = jleg.as_object().unwrap().get("legacy").unwrap().as_array().unwrap();
    let hit_39 = leg_arr
        .iter()
        .find(|v| v.as_object().unwrap().get("id").and_then(JsonValue::as_str) == Some("ADR-0039-ops-hub"))
        .expect("expected ADR-0039-ops-hub hit via full-body search");
    assert_eq!(
        hit_39.as_object().unwrap().get("date").and_then(JsonValue::as_str),
        Some("2026-12-11")
    );

    // P2-6: `--` end-of-options allows dash-prefixed queries in lookup
    let o_dd = run_adr(&["lookup", "--repo", &repo_s, "--", "--selftest"]);
    assert_eq!(o_dd.status.code(), Some(0), "lookup -- --selftest failed: {}", stderr_str(&o_dd));

    // P2-5: Corrupt ADR JSON emits explicit warning instead of silent skip during lookup/context
    let corrupt_path = tmp.path().join("docs/adr/ADR-0098-corrupt.json");
    fs::write(&corrupt_path, "{broken json").expect("write corrupt");
    let o_warn = run_adr(&["context", "--repo", &repo_s, "--path", "coo/scripts/pre-push", "--json"]);
    assert_eq!(o_warn.status.code(), Some(0));
    let jw = parse_json(&stdout_str(&o_warn)).expect("warn json");
    assert!(!jw.as_object().unwrap().get("warnings").unwrap().as_array().unwrap().is_empty());
    let o_warn_txt = run_adr(&["context", "--repo", &repo_s, "--path", "coo/scripts/pre-push"]);
    assert!(stderr_str(&o_warn_txt).contains("WARN:"));
    fs::remove_file(&corrupt_path).expect("rm corrupt");
}

#[test]
fn symptom_map_skips_template_placeholder_rows() {
    let tmp = TempRepo::new("symptom-template-skip");
    let repo_s = tmp.path().to_string_lossy().into_owned();
    fs::create_dir_all(tmp.path().join("docs")).expect("mkdir docs");
    fs::write(
        tmp.path().join("docs/SYMPTOM-MAP.md"),
        "# Symptom Map\n\n\
         | Symptom | Root Cause | Verification | Fix | Guard |\n\
         |---|---|---|---|---|\n\
         | `<placeholder-row>` | Template row should be ignored | noop | noop | noop |\n\
         | `real-symptom-row` | Real operational failure | check cmd | real fix | real guard |\n",
    )
    .expect("write symptom map");

    let o_tpl = run_adr(&["lookup", "placeholder-row", "--repo", &repo_s, "--json"]);
    assert_eq!(o_tpl.status.code(), Some(0));
    let jtpl = parse_json(&stdout_str(&o_tpl)).expect("tpl json");
    assert!(
        jtpl.as_object()
            .unwrap()
            .get("symptoms")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty(),
        "template placeholder row should be skipped: {jtpl:?}"
    );

    let o_real = run_adr(&["lookup", "real-symptom-row", "--repo", &repo_s, "--json"]);
    assert_eq!(o_real.status.code(), Some(0));
    let jreal = parse_json(&stdout_str(&o_real)).expect("real json");
    assert_eq!(
        jreal
            .as_object()
            .unwrap()
            .get("symptoms")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
