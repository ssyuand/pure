//! Deterministic `learn-proposals.jsonl` digest, triage, and crash-safe compaction.

use crate::json::{self, JsonValue, to_json_compact};
use crate::{
    ALLOWED_KINDS, FlockGuard, MAX_EVIDENCE_REF_LEN, MAX_ROOT_CAUSE_LEN, MAX_RULE_LEN,
    MAX_SOURCE_LEN, MAX_SUMMARY_LEN, append_bullet_to_insights_locked, clean_text,
    count_insights_bullets, format_insight_bullet, has_meta_injection, normalize_fp_part, now_ts,
    obj_insert_bool, obj_insert_num, obj_insert_str, obj_str, resolve_lock_path, resolve_real_path,
    today_iso, utc_now_iso, watchdog_target_id,
};
use pure_common::time::parse_iso_epoch;
use pure_fsm::{redact_secrets, write_atomic_private};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use pure_common::fs::{O_NOFOLLOW, O_NONBLOCK};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub const DEFAULT_PROPOSALS_KEEP_APPLIED_DAYS: i64 = 7;
pub const DEFAULT_PROPOSALS_KEEP_TRIAGED_DAYS: i64 = 0;
pub const PROPOSALS_COMPACT_BYTES_THRESHOLD: u64 = 32_768;
pub const PROPOSALS_COMPACT_ARCHIVABLE_THRESHOLD: usize = 20;
pub const MAX_TRIAGE_REASON_LEN: usize = 240;
pub const MAX_GUARD_REF_LEN: usize = 240;
pub const MIN_FP_PREFIX_LEN: usize = 8;
/// Maximum valid UNIX timestamp accepted by `--now-ts` (`9999-12-31T23:59:59Z`).
pub const MAX_VALID_NOW_TS: f64 = 253_402_300_799.0;

pub const PENDING_PROPOSAL_STATUSES: [&str; 3] = ["proposed", "deferred_cap", "deferred"];
pub const TERMINAL_PROPOSAL_STATUSES: [&str; 4] = [
    "dismissed",
    "graduated",
    "rolled_back",
    "rejected",
];
pub const ALLOWED_DIGEST_STATUS_FILTERS: [&str; 11] = [
    "pending",
    "all",
    "proposed",
    "deferred_cap",
    "deferred",
    "applied",
    "dismissed",
    "graduated",
    "rolled_back",
    "rejected",
    "unknown",
];

pub fn is_valid_now_ts(ts: f64) -> bool {
    ts.is_finite() && (0.0..=MAX_VALID_NOW_TS).contains(&ts)
}

pub fn is_pending_status(status: &str) -> bool {
    PENDING_PROPOSAL_STATUSES.contains(&status)
}

pub fn is_terminal_status(status: &str) -> bool {
    TERMINAL_PROPOSAL_STATUSES.contains(&status)
}

enum ProposalLine {
    Parsed {
        raw: String,
        map: BTreeMap<String, JsonValue>,
    },
    Malformed {
        raw: String,
    },
}

/// Anchors relative paths against `current_dir()`, normalizes `.`/`..` components,
/// and canonicalizes every existing prefix so aliases such as `./newdir/p`, `newdir/p`,
/// and `newsub/../p` resolve to one canonical path even before parent dirs exist.
fn canonicalize_logical_path(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("resolve current_dir failed: {e}"))?
            .join(path)
    };
    let mut resolved = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::RootDir => resolved.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(c) => {
                resolved.push(c);
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    resolved = canon;
                }
            }
        }
    }
    Ok(resolved)
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b))
        && (ma.dev(), ma.ino()) == (mb.dev(), mb.ino())
    {
        return true;
    }
    false
}

fn validate_file_target(path: &Path, must_exist: bool) -> Result<PathBuf, String> {
    let raw_str = path.to_string_lossy();
    if raw_str.trim().is_empty() {
        return Err("refusing empty file path".to_string());
    }
    if raw_str.ends_with('/')
        || raw_str == "."
        || raw_str == ".."
        || raw_str.ends_with("/.")
        || raw_str.ends_with("/..")
        || path.file_name().is_none()
    {
        return Err(format!("refusing path without filename: {}", path.display()));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                match fs::metadata(path) {
                    Ok(target_meta) => {
                        if !target_meta.file_type().is_file() {
                            return Err(format!(
                                "refusing non-regular symlink target: {}",
                                path.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(format!("refusing dangling symlink: {}", path.display()));
                    }
                    Err(e) => {
                        return Err(format!("stat symlink target {} failed: {e}", path.display()));
                    }
                }
            } else if !meta.file_type().is_file() {
                return Err(format!("refusing non-regular file: {}", path.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if must_exist {
                return Err(format!("proposals file not found: {}", path.display()));
            }
        }
        Err(e) => {
            return Err(format!("lstat {} failed: {e}", path.display()));
        }
    }
    let resolved = canonicalize_logical_path(&resolve_real_path(path))?;
    if resolved.file_name().is_none() {
        return Err(format!(
            "refusing resolved path without filename: {}",
            resolved.display()
        ));
    }
    if let Ok(rmeta) = fs::symlink_metadata(&resolved) {
        if rmeta.file_type().is_symlink() {
            return Err(format!(
                "refusing unresolved symlink chain: {}",
                path.display()
            ));
        }
        if !rmeta.file_type().is_file() {
            return Err(format!("refusing non-regular file: {}", resolved.display()));
        }
    }
    Ok(resolved)
}

/// Acquires two symlink-resolved blocking `FlockGuard`s in deterministic canonical path order
/// to prevent AB-BA lock inversion deadlocks. Refuses identical, aliased, or hardlinked
/// targets and lockfiles BEFORE taking the second blocking flock.
fn acquire_two_locks(a: &Path, b: &Path) -> Result<(FlockGuard, FlockGuard), String> {
    if paths_refer_to_same_file(a, b) {
        return Err(format!(
            "refusing identical or hardlinked source and destination paths: {}",
            a.display()
        ));
    }
    let lock_a = canonicalize_logical_path(&resolve_lock_path(a))?;
    let lock_b = canonicalize_logical_path(&resolve_lock_path(b))?;
    if paths_refer_to_same_file(&lock_a, &lock_b) {
        return Err(format!(
            "refusing identical or hardlinked lock targets: {}",
            lock_a.display()
        ));
    }
    let (first_lock, second_lock, swapped) = if lock_a < lock_b {
        (lock_a, lock_b, false)
    } else {
        (lock_b, lock_a, true)
    };
    let g_first = FlockGuard::acquire(&first_lock, true)?;
    #[cfg(unix)]
    {
        let m1 = fs::symlink_metadata(&first_lock)
            .map_err(|e| format!("lstat lock {} failed: {e}", first_lock.display()))?;
        if let Ok(m2) = fs::symlink_metadata(&second_lock)
            && (m1.dev(), m1.ino()) == (m2.dev(), m2.ino())
        {
            return Err(format!(
                "refusing hardlinked/aliased lockfiles: {} and {}",
                first_lock.display(),
                second_lock.display()
            ));
        }
    }
    let g_second = FlockGuard::acquire(&second_lock, true)?;
    if swapped {
        Ok((g_second, g_first))
    } else {
        Ok((g_first, g_second))
    }
}

fn read_proposal_lines(real_path: &Path) -> Result<(Vec<ProposalLine>, u64), String> {
    let bytes =
        fs::read(real_path).map_err(|e| format!("read {} failed: {e}", real_path.display()))?;
    let byte_len = bytes.len() as u64;
    let raw = String::from_utf8(bytes)
        .map_err(|e| format!("invalid UTF-8 in {}: {e}", real_path.display()))?;
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match json::parse(trimmed) {
            Ok(JsonValue::Object(map)) => lines.push(ProposalLine::Parsed {
                raw: line.to_string(),
                map,
            }),
            _ => lines.push(ProposalLine::Malformed {
                raw: line.to_string(),
            }),
        }
    }
    Ok((lines, byte_len))
}

fn append_jsonl_records_0600_locked(real: &Path, records: &[JsonValue]) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    if let Some(parent) = real.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    }
    let mut payload = String::new();
    for rec in records {
        payload.push_str(&to_json_compact(rec));
        payload.push('\n');
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW | O_NONBLOCK);
    let mut file = opts
        .open(real)
        .map_err(|e| format!("open archive {} failed: {e}", real.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat archive {} failed: {e}", real.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular archive: {}", real.display()));
    }
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod archive {} failed: {e}", real.display()))?;
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("write archive {} failed: {e}", real.display()))?;
    file.sync_all()
        .map_err(|e| format!("fsync archive {} failed: {e}", real.display()))?;
    Ok(())
}

fn record_created_epoch(map: &BTreeMap<String, JsonValue>) -> f64 {
    let ts_s = obj_str(map, "ts");
    if let Some(ep) = parse_iso_epoch(&ts_s)
        && ep.is_finite()
    {
        return ep;
    }
    map.get("epoch")
        .and_then(JsonValue::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(0.0)
}

fn effective_retention_epoch(map: &BTreeMap<String, JsonValue>) -> f64 {
    let triaged_s = obj_str(map, "triaged_ts");
    if let Some(ep) = parse_iso_epoch(&triaged_s)
        && ep.is_finite()
    {
        return ep;
    }
    if let Some(ep) = map
        .get("triaged_epoch")
        .and_then(JsonValue::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        return ep;
    }
    record_created_epoch(map)
}

fn normalize_cluster_token(raw: &str, max_len: usize) -> String {
    let cleaned = clean_text(raw, max_len)
        .to_lowercase()
        .replace('|', "/");
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

/// Computes the deterministic canonical dedup cluster key for a proposal record.
///
/// - When `evidence_ref` carries a `watchdog:<target>[:<ts>]` target subject, clusters by
///   normalized `(source, kind, watchdog:<target_subject>)` so duplicate targets across
///   `deferred_cap` (`insights`) and `proposed` (`observe_only`) collapse into one cluster.
/// - Otherwise clusters by normalized `(source, kind, one_line_rule)` (falling back to
///   `summary`, `reason`, or `fingerprint`).
pub fn compute_proposal_cluster_key(record: &BTreeMap<String, JsonValue>) -> String {
    let source = normalize_cluster_token(&obj_str(record, "source"), MAX_SOURCE_LEN);
    let kind = normalize_cluster_token(&obj_str(record, "kind"), 64);

    let ev_ref_raw = obj_str(record, "evidence_ref");
    let ev_ref_trimmed = ev_ref_raw.trim();
    if let Some(wd_target) = watchdog_target_id(ev_ref_trimmed) {
        let norm_subj = normalize_fp_part(&clean_text(wd_target, MAX_EVIDENCE_REF_LEN))
            .replace('|', "/");
        if !norm_subj.is_empty() {
            return format!("{source}|{kind}|watchdog:{norm_subj}");
        }
    }

    let rule_raw = obj_str(record, "one_line_rule");
    let summary_raw = obj_str(record, "summary");
    let reason_raw = obj_str(record, "reason");
    let fp_raw = obj_str(record, "fingerprint");
    let basis = if !rule_raw.trim().is_empty() {
        rule_raw.as_str()
    } else if !summary_raw.trim().is_empty() {
        summary_raw.as_str()
    } else if !reason_raw.trim().is_empty() {
        reason_raw.as_str()
    } else {
        fp_raw.as_str()
    };
    let norm_basis = normalize_fp_part(&clean_text(basis, MAX_RULE_LEN)).replace('|', "/");
    let subj = if norm_basis.is_empty() {
        "empty".to_string()
    } else {
        norm_basis
    };
    format!("{source}|{kind}|{subj}")
}

// ---------------------------------------------------------------------------
// digest
// ---------------------------------------------------------------------------

struct ClusterMember {
    epoch: f64,
    ts: String,
    status: String,
    source: String,
    kind: String,
    target: String,
    fingerprint: String,
    one_line_rule: String,
    summary: String,
    reason: String,
    evidence_ref: String,
    root_cause: String,
}

fn member_recency_cmp(a: &ClusterMember, b: &ClusterMember) -> Ordering {
    a.epoch
        .total_cmp(&b.epoch)
        .then_with(|| a.ts.cmp(&b.ts))
        .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        .then_with(|| a.evidence_ref.cmp(&b.evidence_ref))
        .then_with(|| a.status.cmp(&b.status))
        .then_with(|| a.source.cmp(&b.source))
        .then_with(|| a.kind.cmp(&b.kind))
        .then_with(|| a.target.cmp(&b.target))
        .then_with(|| a.one_line_rule.cmp(&b.one_line_rule))
        .then_with(|| a.summary.cmp(&b.summary))
        .then_with(|| a.reason.cmp(&b.reason))
        .then_with(|| a.root_cause.cmp(&b.root_cause))
}

fn recommended_action_for_cluster(
    count: usize,
    statuses: &BTreeMap<String, usize>,
    kinds: &BTreeSet<String>,
    targets: &BTreeSet<String>,
) -> &'static str {
    if count >= 2 || kinds.contains("repeat_failure") || kinds.contains("owner_correction") {
        "graduate_guard"
    } else if statuses.contains_key("deferred_cap") && targets.contains("insights") {
        "promote_insight"
    } else {
        "review_or_dismiss"
    }
}

pub fn digest_proposals(proposals_path: &Path, status_filter: &str) -> Result<JsonValue, String> {
    let filter = status_filter.trim().to_ascii_lowercase();
    if !ALLOWED_DIGEST_STATUS_FILTERS.contains(&filter.as_str()) {
        return Err(format!(
            "invalid --status: {:?} (expected one of {})",
            redact_secrets(status_filter.trim()),
            ALLOWED_DIGEST_STATUS_FILTERS.join(", ")
        ));
    }
    let real = validate_file_target(proposals_path, false)?;
    let (lines, _) = if real.is_file() {
        read_proposal_lines(&real)?
    } else {
        (Vec::new(), 0)
    };

    let mut total_records = 0usize;
    let mut matched_records = 0usize;
    let mut skipped_malformed = 0usize;
    let mut matched_statuses: BTreeMap<String, usize> = BTreeMap::new();
    let mut grouped: BTreeMap<String, Vec<ClusterMember>> = BTreeMap::new();

    for line in lines {
        let map = match line {
            ProposalLine::Parsed { map, .. } => map,
            ProposalLine::Malformed { .. } => {
                skipped_malformed += 1;
                continue;
            }
        };
        total_records += 1;
        let raw_status = obj_str(&map, "status");
        let status = if raw_status.trim().is_empty() {
            "unknown".to_string()
        } else {
            clean_text(&raw_status, 64)
        };
        let matches = match filter.as_str() {
            "pending" => is_pending_status(&status),
            "all" => true,
            exact => status == exact,
        };
        if !matches {
            continue;
        }
        matched_records += 1;
        *matched_statuses.entry(status.clone()).or_insert(0) += 1;

        let cluster_key = compute_proposal_cluster_key(&map);
        let member = ClusterMember {
            epoch: record_created_epoch(&map),
            ts: clean_text(&obj_str(&map, "ts"), 64),
            status,
            source: clean_text(&obj_str(&map, "source"), MAX_SOURCE_LEN),
            kind: clean_text(&obj_str(&map, "kind"), 64),
            target: clean_text(&obj_str(&map, "target"), 64),
            fingerprint: clean_text(&obj_str(&map, "fingerprint"), 64),
            one_line_rule: clean_text(&obj_str(&map, "one_line_rule"), MAX_RULE_LEN),
            summary: clean_text(&obj_str(&map, "summary"), MAX_SUMMARY_LEN),
            reason: clean_text(&obj_str(&map, "reason"), MAX_SUMMARY_LEN),
            evidence_ref: clean_text(&obj_str(&map, "evidence_ref"), MAX_EVIDENCE_REF_LEN),
            root_cause: clean_text(&obj_str(&map, "root_cause"), MAX_ROOT_CAUSE_LEN),
        };
        grouped.entry(cluster_key).or_default().push(member);
    }

    struct BuiltCluster {
        cluster_key: String,
        count: usize,
        latest_epoch: f64,
        last_ts: String,
        json_obj: BTreeMap<String, JsonValue>,
    }

    let mut built: Vec<BuiltCluster> = Vec::with_capacity(grouped.len());
    for (cluster_key, mut members) in grouped {
        members.sort_by(member_recency_cmp);
        let count = members.len();
        let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
        let mut sources: BTreeSet<String> = BTreeSet::new();
        let mut kinds: BTreeSet<String> = BTreeSet::new();
        let mut targets: BTreeSet<String> = BTreeSet::new();
        let mut fingerprints: BTreeSet<String> = BTreeSet::new();

        for m in &members {
            *statuses.entry(m.status.clone()).or_insert(0) += 1;
            if !m.source.is_empty() {
                sources.insert(m.source.clone());
            }
            if !m.kind.is_empty() {
                kinds.insert(m.kind.clone());
            }
            if !m.target.is_empty() {
                targets.insert(m.target.clone());
            }
            if !m.fingerprint.is_empty() {
                fingerprints.insert(m.fingerprint.clone());
            }
        }

        let first_ts = members
            .iter()
            .find(|m| !m.ts.is_empty())
            .map(|m| m.ts.clone())
            .unwrap_or_default();
        let last_member = members.last().expect("non-empty cluster");
        let latest_epoch = last_member.epoch;
        let last_ts = members
            .iter()
            .rev()
            .find(|m| !m.ts.is_empty())
            .map(|m| m.ts.clone())
            .unwrap_or_default();
        let representative_fingerprint = members
            .iter()
            .rev()
            .find(|m| !m.fingerprint.is_empty())
            .map(|m| m.fingerprint.clone())
            .or_else(|| fingerprints.iter().next().cloned())
            .unwrap_or_default();
        let one_line_rule = members
            .iter()
            .rev()
            .find(|m| !m.one_line_rule.is_empty())
            .map(|m| m.one_line_rule.clone())
            .or_else(|| {
                members
                    .iter()
                    .rev()
                    .find(|m| !m.summary.is_empty())
                    .map(|m| m.summary.clone())
            })
            .or_else(|| {
                members
                    .iter()
                    .rev()
                    .find(|m| !m.reason.is_empty())
                    .map(|m| m.reason.clone())
            })
            .unwrap_or_default();
        let sample_evidence_ref = members
            .iter()
            .rev()
            .find(|m| !m.evidence_ref.is_empty())
            .map(|m| m.evidence_ref.clone())
            .unwrap_or_default();
        let sample_root_cause = members
            .iter()
            .rev()
            .find(|m| !m.root_cause.is_empty())
            .map(|m| m.root_cause.clone())
            .unwrap_or_default();
        let recommended_action = recommended_action_for_cluster(count, &statuses, &kinds, &targets);

        let mut statuses_json = BTreeMap::new();
        for (k, v) in &statuses {
            statuses_json.insert(redact_secrets(k), JsonValue::Number(*v as f64));
        }

        let mut cobj = BTreeMap::new();
        obj_insert_str(&mut cobj, "cluster_key", redact_secrets(&cluster_key));
        obj_insert_num(&mut cobj, "count", count as f64);
        cobj.insert("statuses".to_string(), JsonValue::Object(statuses_json));
        cobj.insert(
            "sources".to_string(),
            JsonValue::Array(
                sources
                    .into_iter()
                    .map(|s| JsonValue::String(redact_secrets(&s)))
                    .collect(),
            ),
        );
        cobj.insert(
            "kinds".to_string(),
            JsonValue::Array(
                kinds
                    .into_iter()
                    .map(|s| JsonValue::String(redact_secrets(&s)))
                    .collect(),
            ),
        );
        cobj.insert(
            "targets".to_string(),
            JsonValue::Array(
                targets
                    .into_iter()
                    .map(|s| JsonValue::String(redact_secrets(&s)))
                    .collect(),
            ),
        );
        cobj.insert(
            "fingerprints".to_string(),
            JsonValue::Array(
                fingerprints
                    .into_iter()
                    .map(|s| JsonValue::String(redact_secrets(&s)))
                    .collect(),
            ),
        );
        obj_insert_str(
            &mut cobj,
            "representative_fingerprint",
            redact_secrets(&representative_fingerprint),
        );
        obj_insert_str(&mut cobj, "one_line_rule", redact_secrets(&one_line_rule));
        obj_insert_str(&mut cobj, "first_ts", redact_secrets(&first_ts));
        obj_insert_str(&mut cobj, "last_ts", redact_secrets(&last_ts));
        obj_insert_str(
            &mut cobj,
            "sample_evidence_ref",
            redact_secrets(&sample_evidence_ref),
        );
        obj_insert_str(
            &mut cobj,
            "sample_root_cause",
            redact_secrets(&sample_root_cause),
        );
        obj_insert_str(&mut cobj, "recommended_action", recommended_action);

        built.push(BuiltCluster {
            cluster_key,
            count,
            latest_epoch,
            last_ts,
            json_obj: cobj,
        });
    }

    // Deterministic sort: count desc, latest_ts desc, cluster_key asc.
    built.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.latest_epoch.total_cmp(&a.latest_epoch))
            .then_with(|| b.last_ts.cmp(&a.last_ts))
            .then_with(|| a.cluster_key.cmp(&b.cluster_key))
    });

    let mut statuses_summary = BTreeMap::new();
    for (k, v) in matched_statuses {
        statuses_summary.insert(redact_secrets(&k), JsonValue::Number(v as f64));
    }

    let cluster_count = built.len();
    let clusters_arr: Vec<JsonValue> = built
        .into_iter()
        .map(|b| JsonValue::Object(b.json_obj))
        .collect();

    let mut out = BTreeMap::new();
    obj_insert_bool(&mut out, "ok", true);
    obj_insert_str(
        &mut out,
        "proposals_path",
        redact_secrets(&real.to_string_lossy()),
    );
    obj_insert_str(&mut out, "status_filter", redact_secrets(&filter));
    obj_insert_num(&mut out, "total_records", total_records as f64);
    obj_insert_num(&mut out, "matched_records", matched_records as f64);
    obj_insert_num(&mut out, "skipped_malformed", skipped_malformed as f64);
    obj_insert_num(&mut out, "cluster_count", cluster_count as f64);
    out.insert("statuses".to_string(), JsonValue::Object(statuses_summary));
    out.insert("clusters".to_string(), JsonValue::Array(clusters_arr));
    Ok(JsonValue::Object(out))
}

fn json_str_list(obj: &BTreeMap<String, JsonValue>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn sanitize_md_inline(raw: &str) -> String {
    let redacted = redact_secrets(raw);
    let stripped = crate::strip_ctrl_bidi(&redacted);
    let spaced = stripped.replace(['\r', '\n', '\t'], " ");
    crate::collapse_ws(&spaced).replace('`', "'")
}

pub fn render_digest_markdown(digest: &JsonValue) -> String {
    let Some(obj) = digest.as_object() else {
        return "# Proposal Digest\n\n_Invalid digest payload._\n".to_string();
    };
    let filter = sanitize_md_inline(&obj_str(obj, "status_filter"));
    let total = obj
        .get("total_records")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0) as usize;
    let matched = obj
        .get("matched_records")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0) as usize;
    let malformed = obj
        .get("skipped_malformed")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0) as usize;
    let clusters = obj
        .get("clusters")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);

    let mut md = String::new();
    md.push_str(&format!("# Proposal Digest (status: {filter})\n\n"));
    if malformed > 0 {
        md.push_str(&format!(
            "Matched {matched}/{total} records across {} cluster(s) (skipped_malformed={malformed}).\n",
            clusters.len()
        ));
    } else {
        md.push_str(&format!(
            "Matched {matched}/{total} records across {} cluster(s).\n",
            clusters.len()
        ));
    }

    if clusters.is_empty() {
        md.push_str("\n_No matching proposals._\n");
        return redact_secrets(&md);
    }

    for (idx, cval) in clusters.iter().enumerate() {
        let Some(c) = cval.as_object() else {
            continue;
        };
        let key = sanitize_md_inline(&obj_str(c, "cluster_key"));
        let count = c.get("count").and_then(JsonValue::as_f64).unwrap_or(0.0) as usize;
        let rec_act = sanitize_md_inline(&obj_str(c, "recommended_action"));
        let rule = sanitize_md_inline(&obj_str(c, "one_line_rule"));
        let rep_fp = sanitize_md_inline(&obj_str(c, "representative_fingerprint"));
        let first_ts = sanitize_md_inline(&obj_str(c, "first_ts"));
        let last_ts = sanitize_md_inline(&obj_str(c, "last_ts"));
        let sample_ref = sanitize_md_inline(&obj_str(c, "sample_evidence_ref"));
        let sample_rc = sanitize_md_inline(&obj_str(c, "sample_root_cause"));
        let sources = json_str_list(c, "sources")
            .into_iter()
            .map(|s| sanitize_md_inline(&s))
            .collect::<Vec<_>>()
            .join(", ");
        let kinds = json_str_list(c, "kinds")
            .into_iter()
            .map(|s| sanitize_md_inline(&s))
            .collect::<Vec<_>>()
            .join(", ");
        let targets = json_str_list(c, "targets")
            .into_iter()
            .map(|s| sanitize_md_inline(&s))
            .collect::<Vec<_>>()
            .join(", ");
        let fps = json_str_list(c, "fingerprints")
            .into_iter()
            .map(|s| sanitize_md_inline(&s))
            .collect::<Vec<_>>()
            .join(", ");

        let statuses = c
            .get("statuses")
            .and_then(JsonValue::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        format!(
                            "{}={}",
                            sanitize_md_inline(k),
                            v.as_f64().unwrap_or(0.0) as usize
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();

        md.push_str(&format!(
            "\n## {}. [{}] {} (count={})\n",
            idx + 1,
            rec_act,
            key,
            count
        ));
        if !rule.is_empty() {
            md.push_str(&format!("- Rule: {rule}\n"));
        }
        md.push_str(&format!(
            "- Statuses: {statuses} | Kinds: {kinds} | Targets: {targets} | Sources: {sources}\n"
        ));
        if !rep_fp.is_empty() {
            md.push_str(&format!("- Fingerprints: `{rep_fp}` (all: {fps})\n"));
        }
        if !first_ts.is_empty() || !last_ts.is_empty() {
            md.push_str(&format!("- Window: {first_ts} .. {last_ts}\n"));
        }
        if !sample_ref.is_empty() {
            md.push_str(&format!("- Sample ref: `{sample_ref}`\n"));
        }
        if !sample_rc.is_empty() {
            md.push_str(&format!("- Root cause: {sample_rc}\n"));
        }
    }
    redact_secrets(&md)
}

// ---------------------------------------------------------------------------
// triage
// ---------------------------------------------------------------------------

fn triage_err(code: &str, msg: &str, extra: &[(&str, JsonValue)]) -> (bool, JsonValue) {
    let mut m = BTreeMap::new();
    obj_insert_bool(&mut m, "ok", false);
    obj_insert_str(&mut m, "code", code);
    obj_insert_str(&mut m, "error", redact_secrets(msg));
    for (k, v) in extra {
        m.insert((*k).to_string(), v.clone());
    }
    (false, JsonValue::Object(m))
}

fn serialize_proposal_lines(lines: &[ProposalLine], modified_indices: &BTreeSet<usize>) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        match line {
            ProposalLine::Parsed { raw, map } => {
                if modified_indices.contains(&idx) {
                    out.push_str(&to_json_compact(&JsonValue::Object(map.clone())));
                } else {
                    out.push_str(raw);
                }
                out.push('\n');
            }
            ProposalLine::Malformed { raw } => {
                out.push_str(raw);
                out.push('\n');
            }
        }
    }
    out
}

fn resolve_fingerprint_in_lines(
    lines: &[ProposalLine],
    selector: &str,
) -> Result<String, (String, String, Vec<String>)> {
    let clean_sel = selector.trim().to_ascii_lowercase();
    if clean_sel.is_empty() {
        return Err((
            "empty_fingerprint".to_string(),
            "fingerprint selector must be non-empty".to_string(),
            Vec::new(),
        ));
    }

    let mut all_fps: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if let ProposalLine::Parsed { map, .. } = line {
            let fp = obj_str(map, "fingerprint");
            if !fp.is_empty() {
                all_fps.entry(fp.to_ascii_lowercase()).or_insert(fp);
            }
        }
    }

    if let Some(exact) = all_fps.get(&clean_sel) {
        return Ok(exact.clone());
    }

    if clean_sel.len() < MIN_FP_PREFIX_LEN {
        return Err((
            "fingerprint_not_found".to_string(),
            format!(
                "fingerprint '{}' not found (prefixes require >= {} hex chars)",
                redact_secrets(selector.trim()),
                MIN_FP_PREFIX_LEN
            ),
            Vec::new(),
        ));
    }

    if !clean_sel.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            "fingerprint_not_found".to_string(),
            format!(
                "fingerprint '{}' not found (prefix matching requires hex characters)",
                redact_secrets(selector.trim())
            ),
            Vec::new(),
        ));
    }

    let matches: Vec<String> = all_fps
        .iter()
        .filter(|(lc, _)| lc.starts_with(&clean_sel))
        .map(|(_, orig)| orig.clone())
        .collect();

    match matches.len() {
        0 => Err((
            "fingerprint_not_found".to_string(),
            format!(
                "fingerprint prefix '{}' matched no proposals",
                redact_secrets(selector.trim())
            ),
            Vec::new(),
        )),
        1 => Ok(matches[0].clone()),
        _ => Err((
            "ambiguous_fingerprint_prefix".to_string(),
            format!(
                "fingerprint prefix '{}' is ambiguous ({} matches)",
                redact_secrets(selector.trim()),
                matches.len()
            ),
            matches,
        )),
    }
}

fn target_status_for_action(action: &str) -> Option<&'static str> {
    match action {
        "dismiss" => Some("dismissed"),
        "graduate" => Some("graduated"),
        "defer" => Some("deferred"),
        "promote" => Some("applied"),
        _ => None,
    }
}

fn record_matches_idempotent_state(
    map: &BTreeMap<String, JsonValue>,
    action: &str,
    clean_reason: &str,
    clean_guard_ref: &str,
) -> bool {
    let status = obj_str(map, "status");
    match action {
        "graduate" => {
            status == "graduated"
                && obj_str(map, "guard_ref") == clean_guard_ref
                && obj_str(map, "triage_reason") == clean_reason
        }
        "dismiss" => status == "dismissed" && obj_str(map, "triage_reason") == clean_reason,
        "defer" => status == "deferred" && obj_str(map, "triage_reason") == clean_reason,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn triage_proposals(
    proposals_path: &Path,
    insights_path: &Path,
    fingerprint: Option<&str>,
    cluster_key: Option<&str>,
    action: &str,
    reason: &str,
    guard_ref: &str,
    insights_cap: usize,
    now: Option<f64>,
) -> (bool, JsonValue) {
    let clean_action = action.trim();
    let Some(target_status) = target_status_for_action(clean_action) else {
        return triage_err(
            "invalid_action",
            &format!(
                "invalid --action {:?} (expected one of dismiss, graduate, promote, defer)",
                clean_action
            ),
            &[],
        );
    };

    let fp_sel = fingerprint.map(str::trim).filter(|s| !s.is_empty());
    let cluster_sel = cluster_key.map(str::trim).filter(|s| !s.is_empty());
    match (fp_sel, cluster_sel) {
        (Some(_), Some(_)) => {
            return triage_err(
                "conflicting_selector",
                "specify either <fingerprint> or --cluster, not both",
                &[],
            );
        }
        (None, None) => {
            return triage_err(
                "missing_selector",
                "missing selector: provide <fingerprint> or --cluster <cluster_key>",
                &[],
            );
        }
        _ => {}
    }

    if cluster_sel.is_some() && clean_action == "promote" {
        return triage_err(
            "cluster_promote_forbidden",
            "--cluster cannot be combined with --action promote (promote single fingerprints to avoid bulk-flooding INSIGHTS.local.md)",
            &[],
        );
    }

    let clean_reason = clean_text(reason, MAX_TRIAGE_REASON_LEN);
    let clean_guard_ref = clean_text(guard_ref, MAX_GUARD_REF_LEN);
    if clean_action == "graduate" && clean_guard_ref.is_empty() {
        return triage_err(
            "missing_guard_ref",
            "--action graduate requires a non-empty --guard-ref",
            &[],
        );
    }
    if clean_action == "dismiss" && clean_reason.is_empty() {
        return triage_err(
            "missing_reason",
            "--action dismiss requires a non-empty --reason",
            &[],
        );
    }

    let ts = now.unwrap_or_else(now_ts);
    if !is_valid_now_ts(ts) {
        return triage_err(
            "invalid_now_ts",
            "invalid --now-ts timestamp (must be finite and in 0..=253402300799)",
            &[],
        );
    }
    let ts_iso = utc_now_iso(ts);
    let day_str = today_iso(ts);

    let real_proposals = match validate_file_target(proposals_path, true) {
        Ok(p) => p,
        Err(e) => return triage_err("invalid_proposals_path", &e, &[]),
    };

    let real_insights = if clean_action == "promote" {
        match validate_file_target(insights_path, false) {
            Ok(p) => Some(p),
            Err(e) => return triage_err("invalid_insights_path", &e, &[]),
        }
    } else {
        None
    };

    // Acquire symlink-resolved FlockGuard(s) before reading or mutating.
    let _locks: (FlockGuard, Option<FlockGuard>) = if let Some(ref ri) = real_insights {
        match acquire_two_locks(&real_proposals, ri) {
            Ok((g1, g2)) => (g1, Some(g2)),
            Err(e) => return triage_err("lock_failed", &e, &[]),
        }
    } else {
        let lp = resolve_lock_path(&real_proposals);
        match FlockGuard::acquire(&lp, true) {
            Ok(g) => (g, None),
            Err(e) => return triage_err("lock_failed", &e, &[]),
        }
    };

    let (mut lines, _) = match read_proposal_lines(&real_proposals) {
        Ok(v) => v,
        Err(e) => return triage_err("read_proposals_failed", &e, &[]),
    };

    // Resolve target line indices.
    let (matched_indices, resolved_cluster_key, resolved_fp_label): (Vec<usize>, Option<String>, Option<String>) =
        if let Some(sel) = fp_sel {
            let resolved_fp = match resolve_fingerprint_in_lines(&lines, sel) {
                Ok(fp) => fp,
                Err((code, msg, cands)) => {
                    let mut extra = Vec::new();
                    if !cands.is_empty() {
                        extra.push((
                            "candidates",
                            JsonValue::Array(cands.into_iter().map(JsonValue::String).collect()),
                        ));
                    }
                    return triage_err(&code, &msg, &extra);
                }
            };
            let idxs: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| match l {
                    ProposalLine::Parsed { map, .. }
                        if obj_str(map, "fingerprint").eq_ignore_ascii_case(&resolved_fp) =>
                    {
                        Some(i)
                    }
                    _ => None,
                })
                .collect();
            (idxs, None, Some(resolved_fp))
        } else {
            let ckey = cluster_sel.expect("validated above");
            let idxs: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| match l {
                    ProposalLine::Parsed { map, .. }
                        if compute_proposal_cluster_key(map) == ckey =>
                    {
                        Some(i)
                    }
                    _ => None,
                })
                .collect();
            if idxs.is_empty() {
                return triage_err(
                    "cluster_not_found",
                    &format!("cluster '{}' matched no proposals", redact_secrets(ckey)),
                    &[],
                );
            }
            (idxs, Some(ckey.to_string()), None)
        };

    let mut pending_indices = Vec::new();
    let mut non_pending_indices = Vec::new();
    for idx in &matched_indices {
        if let ProposalLine::Parsed { map, .. } = &lines[*idx] {
            let st = obj_str(map, "status");
            if is_pending_status(&st) {
                pending_indices.push(*idx);
            } else {
                non_pending_indices.push(*idx);
            }
        }
    }

    // Handle cases where no pending records remain for the selector.
    if pending_indices.is_empty() {
        let latest_idx = *non_pending_indices.last().expect("matched_indices non-empty");
        let latest_status = match &lines[latest_idx] {
            ProposalLine::Parsed { map, .. } => obj_str(map, "status"),
            ProposalLine::Malformed { .. } => String::new(),
        };

        // Check if selector only holds applied / rolled_back records -> guide to `rollback`.
        let has_rollback_managed = non_pending_indices.iter().any(|&i| {
            matches!(&lines[i], ProposalLine::Parsed { map, .. }
                if matches!(obj_str(map, "status").as_str(), "applied" | "rolled_back"))
        });

        // For non-promote actions, if every non-applied record (and at least one record) is already
        // in the exact target status with the exact same guard_ref & triage_reason, return idempotent no-op.
        let non_applied_idxs: Vec<usize> = non_pending_indices
            .iter()
            .copied()
            .filter(|&i| {
                matches!(&lines[i], ProposalLine::Parsed { map, .. }
                    if !matches!(obj_str(map, "status").as_str(), "applied" | "rolled_back"))
            })
            .collect();
        let all_idempotent = clean_action != "promote"
            && !non_applied_idxs.is_empty()
            && non_applied_idxs.iter().all(|&i| {
                matches!(&lines[i], ProposalLine::Parsed { map, .. }
                    if record_matches_idempotent_state(map, clean_action, &clean_reason, &clean_guard_ref))
            })
            && (resolved_cluster_key.is_some() || !has_rollback_managed);

        if all_idempotent {
            let mut fps = BTreeSet::new();
            for &i in &non_applied_idxs {
                if let ProposalLine::Parsed { map, .. } = &lines[i] {
                    let f = obj_str(map, "fingerprint");
                    if !f.is_empty() {
                        fps.insert(f);
                    }
                }
            }
            let mut out = BTreeMap::new();
            obj_insert_bool(&mut out, "ok", true);
            obj_insert_str(&mut out, "action", clean_action);
            obj_insert_str(&mut out, "target_status", target_status);
            obj_insert_bool(&mut out, "changed", false);
            obj_insert_bool(&mut out, "idempotent", true);
            obj_insert_num(&mut out, "updated_count", 0.0);
            out.insert(
                "fingerprints".to_string(),
                JsonValue::Array(fps.into_iter().map(JsonValue::String).collect()),
            );
            if let Some(ck) = resolved_cluster_key {
                obj_insert_str(&mut out, "cluster_key", redact_secrets(&ck));
            }
            obj_insert_str(
                &mut out,
                "proposals_path",
                redact_secrets(&real_proposals.to_string_lossy()),
            );
            return (true, JsonValue::Object(out));
        }

        if non_applied_idxs.is_empty() || matches!(latest_status.as_str(), "applied" | "rolled_back")
        {
            let st_label = if matches!(latest_status.as_str(), "applied" | "rolled_back") {
                latest_status.as_str()
            } else {
                "applied"
            };
            let mut extra = vec![("status", JsonValue::String(st_label.to_string()))];
            if let Some(fp) = resolved_fp_label {
                extra.push(("fingerprint", JsonValue::String(fp)));
            }
            return triage_err(
                "non_triagable_status",
                &format!(
                    "cannot triage proposal in status '{st_label}'; use `pure-reflect rollback <id>` instead"
                ),
                &extra,
            );
        }

        let mut extra = vec![("status", JsonValue::String(latest_status.clone()))];
        if let Some(fp) = resolved_fp_label {
            extra.push(("fingerprint", JsonValue::String(fp)));
        }
        return triage_err(
            "non_triagable_status",
            &format!("cannot triage proposal in terminal status '{latest_status}'"),
            &extra,
        );
    }

    // Special case: `defer` where every pending matched entry is already `deferred` with identical reason.
    if clean_action == "defer"
        && pending_indices.iter().all(|&i| {
            matches!(&lines[i], ProposalLine::Parsed { map, .. }
                if record_matches_idempotent_state(map, "defer", &clean_reason, ""))
        })
    {
        let mut fps = BTreeSet::new();
        for &i in &pending_indices {
            if let ProposalLine::Parsed { map, .. } = &lines[i] {
                let f = obj_str(map, "fingerprint");
                if !f.is_empty() {
                    fps.insert(f);
                }
            }
        }
        let mut out = BTreeMap::new();
        obj_insert_bool(&mut out, "ok", true);
        obj_insert_str(&mut out, "action", "defer");
        obj_insert_str(&mut out, "target_status", "deferred");
        obj_insert_bool(&mut out, "changed", false);
        obj_insert_bool(&mut out, "idempotent", true);
        obj_insert_num(&mut out, "updated_count", 0.0);
        out.insert(
            "fingerprints".to_string(),
            JsonValue::Array(fps.into_iter().map(JsonValue::String).collect()),
        );
        if let Some(ck) = resolved_cluster_key {
            obj_insert_str(&mut out, "cluster_key", redact_secrets(&ck));
        }
        obj_insert_str(
            &mut out,
            "proposals_path",
            redact_secrets(&real_proposals.to_string_lossy()),
        );
        return (true, JsonValue::Object(out));
    }

    // Execute `--action promote` (single fingerprint only, under held proposals + insights locks).
    if clean_action == "promote" {
        // Guard against appending a duplicate bullet when this fingerprint already has an active
        // (non-rolled-back) `applied` record.
        let rolled_back_shas: BTreeSet<String> = non_pending_indices
            .iter()
            .filter_map(|&i| match &lines[i] {
                ProposalLine::Parsed { map, .. } if obj_str(map, "status") == "rolled_back" => {
                    let sha = obj_str(map, "after_sha256");
                    if sha.is_empty() { None } else { Some(sha) }
                }
                _ => None,
            })
            .collect();
        let has_any_rolled_back = non_pending_indices.iter().any(|&i| {
            matches!(
                &lines[i],
                ProposalLine::Parsed { map, .. } if obj_str(map, "status") == "rolled_back"
            )
        });
        let has_active_applied = non_pending_indices.iter().any(|&i| {
            if let ProposalLine::Parsed { map, .. } = &lines[i]
                && obj_str(map, "status") == "applied"
            {
                let sha = obj_str(map, "after_sha256");
                if sha.is_empty() {
                    !has_any_rolled_back
                } else {
                    !rolled_back_shas.contains(&sha)
                }
            } else {
                false
            }
        });
        if has_active_applied {
            let mut extra = Vec::new();
            if let Some(fp) = resolved_fp_label {
                extra.push(("fingerprint", JsonValue::String(fp)));
            }
            return triage_err(
                "already_applied",
                "cannot promote: fingerprint already has an active applied entry in INSIGHTS.local.md; dismiss the stale pending entry or run `pure-reflect rollback <id>` first",
                &extra,
            );
        }

        let ri = real_insights.expect("insights resolved for promote");
        let target_idx = *pending_indices.last().expect("pending_indices non-empty");
        let target_map = match &lines[target_idx] {
            ProposalLine::Parsed { map, .. } => map.clone(),
            ProposalLine::Malformed { .. } => {
                return triage_err("internal_error", "unexpected malformed line", &[]);
            }
        };

        let existing_insights = if ri.is_file() {
            match fs::read_to_string(&ri) {
                Ok(s) => s,
                Err(e) => {
                    return triage_err(
                        "read_insights_failed",
                        &format!("read {} failed: {e}", ri.display()),
                        &[],
                    );
                }
            }
        } else {
            String::new()
        };
        let bullet_count = count_insights_bullets(&existing_insights);
        if bullet_count >= insights_cap {
            return triage_err(
                "insights_cap_reached",
                &format!(
                    "cannot promote: insights cap reached ({bullet_count}/{insights_cap}); run `pure-reflect prune --dry-run` first"
                ),
                &[
                    ("insights_bullets", JsonValue::Number(bullet_count as f64)),
                    ("insights_cap", JsonValue::Number(insights_cap as f64)),
                ],
            );
        }

        let kind = obj_str(&target_map, "kind").trim().to_string();
        if !ALLOWED_KINDS.contains(&kind.as_str()) {
            return triage_err(
                "invalid_proposal_kind",
                &format!("cannot promote proposal with invalid kind {:?}", kind),
                &[],
            );
        }
        let raw_ref = obj_str(&target_map, "evidence_ref");
        let raw_sum = obj_str(&target_map, "summary");
        let raw_rule = obj_str(&target_map, "one_line_rule");
        let raw_src = obj_str(&target_map, "source");
        if has_meta_injection(&[&raw_ref, &raw_sum, &raw_rule, &raw_src]) {
            return triage_err(
                "meta_injection",
                "refusing to promote proposal containing meta-injection pattern",
                &[],
            );
        }
        let clean_ref = clean_text(&raw_ref, MAX_EVIDENCE_REF_LEN);
        let clean_rule = clean_text(&raw_rule, MAX_RULE_LEN);
        let mut clean_summary = clean_text(&raw_sum, MAX_SUMMARY_LEN);
        if clean_summary.is_empty() {
            clean_summary = clean_rule.clone();
        }
        if clean_ref.is_empty() || clean_summary.is_empty() {
            return triage_err(
                "incomplete_proposal",
                "cannot promote proposal missing evidence_ref or summary/one_line_rule",
                &[],
            );
        }

        let bullet = format_insight_bullet(&kind, &clean_ref, &clean_summary, &clean_rule);
        let outcome = match append_bullet_to_insights_locked(&ri, &bullet, &day_str) {
            Ok(v) => v,
            Err(e) => return triage_err("write_insights_failed", &e, &[]),
        };
        let snap = outcome.snap;
        let before_existed = outcome.before_existed;
        let before_bytes = outcome.before_bytes;

        let before_sha = obj_str(&snap, "before_sha256");
        let after_sha = obj_str(&snap, "after_sha256");
        let prev_status = obj_str(&target_map, "status");
        let fp = obj_str(&target_map, "fingerprint");

        let mut modified_indices = BTreeSet::new();
        if let ProposalLine::Parsed { map, .. } = &mut lines[target_idx] {
            obj_insert_str(map, "status", "applied");
            obj_insert_str(map, "promoted_from_status", &prev_status);
            if obj_str(map, "reason") == "insights_cap_reached" {
                map.remove("reason");
            }
            obj_insert_str(map, "bullet", &bullet);
            obj_insert_str(map, "triaged_ts", &ts_iso);
            obj_insert_num(map, "triaged_epoch", (ts as i64) as f64);
            if !clean_reason.is_empty() {
                obj_insert_str(map, "triage_reason", &clean_reason);
            }
            for (k, v) in snap {
                map.insert(k, v);
            }
            modified_indices.insert(target_idx);
        }
        // If duplicate earlier pending records share the exact same fingerprint, mark them superseded.
        for &idx in &pending_indices {
            if idx == target_idx {
                continue;
            }
            if let ProposalLine::Parsed { map, .. } = &mut lines[idx] {
                obj_insert_str(map, "status", "dismissed");
                obj_insert_str(map, "triage_reason", "superseded_by_promote");
                obj_insert_str(map, "triaged_ts", &ts_iso);
                obj_insert_num(map, "triaged_epoch", (ts as i64) as f64);
                modified_indices.insert(idx);
            }
        }

        let payload = serialize_proposal_lines(&lines, &modified_indices);
        if let Err(e) = write_atomic_private(&real_proposals, payload.as_bytes()) {
            // Best-effort rollback of INSIGHTS.local.md under the held lock; report honestly.
            let restore_res: Result<(), String> = if !before_existed && before_bytes.is_empty() {
                fs::remove_file(&ri).map_err(|re| re.to_string())
            } else {
                write_atomic_private(&ri, &before_bytes).map_err(|re| re.to_string())
            };
            let msg = match restore_res {
                Ok(()) => format!("write proposals failed (insights restored): {e}"),
                Err(re) => format!("write proposals failed ({e}); insights restore ALSO failed: {re}"),
            };
            return triage_err("write_proposals_failed", &msg, &[]);
        }

        let mut out = BTreeMap::new();
        obj_insert_bool(&mut out, "ok", true);
        obj_insert_str(&mut out, "action", "promote");
        obj_insert_str(&mut out, "target_status", "applied");
        obj_insert_bool(&mut out, "changed", true);
        obj_insert_bool(&mut out, "idempotent", false);
        obj_insert_num(&mut out, "updated_count", modified_indices.len() as f64);
        out.insert(
            "fingerprints".to_string(),
            JsonValue::Array(vec![JsonValue::String(fp)]),
        );
        obj_insert_str(&mut out, "bullet", bullet);
        obj_insert_str(&mut out, "before_sha256", before_sha);
        obj_insert_str(&mut out, "after_sha256", after_sha);
        obj_insert_num(&mut out, "insights_bullets", (bullet_count + 1) as f64);
        obj_insert_num(&mut out, "insights_cap", insights_cap as f64);
        obj_insert_str(&mut out, "triaged_ts", ts_iso);
        if !clean_reason.is_empty() {
            obj_insert_str(&mut out, "triage_reason", clean_reason);
        }
        obj_insert_str(
            &mut out,
            "insights_path",
            redact_secrets(&ri.to_string_lossy()),
        );
        obj_insert_str(
            &mut out,
            "proposals_path",
            redact_secrets(&real_proposals.to_string_lossy()),
        );
        return (true, JsonValue::Object(out));
    }

    // Execute `dismiss`, `graduate`, or `defer` across all pending matched entries.
    let mut modified_indices = BTreeSet::new();
    let mut touched_fps = BTreeSet::new();
    for &idx in &pending_indices {
        if let ProposalLine::Parsed { map, .. } = &mut lines[idx] {
            if record_matches_idempotent_state(map, clean_action, &clean_reason, &clean_guard_ref) {
                continue;
            }
            obj_insert_str(map, "status", target_status);
            obj_insert_str(map, "triaged_ts", &ts_iso);
            obj_insert_num(map, "triaged_epoch", (ts as i64) as f64);
            match clean_action {
                "graduate" => {
                    obj_insert_str(map, "guard_ref", &clean_guard_ref);
                    obj_insert_str(map, "triage_reason", &clean_reason);
                }
                "dismiss" => {
                    obj_insert_str(map, "triage_reason", &clean_reason);
                }
                "defer" if !clean_reason.is_empty() || map.contains_key("triage_reason") => {
                    obj_insert_str(map, "triage_reason", &clean_reason);
                }
                _ => {}
            }
            let fp = obj_str(map, "fingerprint");
            if !fp.is_empty() {
                touched_fps.insert(fp);
            }
            modified_indices.insert(idx);
        }
    }

    if !modified_indices.is_empty() {
        let payload = serialize_proposal_lines(&lines, &modified_indices);
        if let Err(e) = write_atomic_private(&real_proposals, payload.as_bytes()) {
            return triage_err(
                "write_proposals_failed",
                &format!("write proposals failed: {e}"),
                &[],
            );
        }
    }

    let mut out = BTreeMap::new();
    obj_insert_bool(&mut out, "ok", true);
    obj_insert_str(&mut out, "action", clean_action);
    obj_insert_str(&mut out, "target_status", target_status);
    obj_insert_bool(&mut out, "changed", !modified_indices.is_empty());
    obj_insert_bool(&mut out, "idempotent", modified_indices.is_empty());
    obj_insert_num(&mut out, "updated_count", modified_indices.len() as f64);
    out.insert(
        "fingerprints".to_string(),
        JsonValue::Array(touched_fps.into_iter().map(JsonValue::String).collect()),
    );
    if let Some(ck) = resolved_cluster_key {
        obj_insert_str(&mut out, "cluster_key", redact_secrets(&ck));
    }
    if clean_action == "graduate" {
        obj_insert_str(&mut out, "guard_ref", clean_guard_ref);
    }
    if !clean_reason.is_empty() || clean_action == "dismiss" || clean_action == "graduate" {
        obj_insert_str(&mut out, "triage_reason", clean_reason);
    }
    obj_insert_str(&mut out, "triaged_ts", ts_iso);
    obj_insert_str(
        &mut out,
        "proposals_path",
        redact_secrets(&real_proposals.to_string_lossy()),
    );
    (true, JsonValue::Object(out))
}

// ---------------------------------------------------------------------------
// compact-proposals
// ---------------------------------------------------------------------------

fn archive_dedup_key(map: &BTreeMap<String, JsonValue>) -> String {
    let mut stripped = map.clone();
    stripped.remove("archived_ts");
    stripped.remove("archive_reason");
    to_json_compact(&JsonValue::Object(stripped))
}

fn load_existing_archive_counts(real_archive: &Path) -> Result<BTreeMap<String, usize>, String> {
    let mut counts = BTreeMap::new();
    if !real_archive.is_file() {
        return Ok(counts);
    }
    let (lines, _) = read_proposal_lines(real_archive)?;
    for line in lines {
        if let ProposalLine::Parsed { map, .. } = line {
            *counts.entry(archive_dedup_key(&map)).or_insert(0) += 1;
        }
    }
    Ok(counts)
}

fn is_older_than_keep_days(now: f64, rec_epoch: f64, keep_days: i64) -> bool {
    if keep_days <= 0 {
        return true;
    }
    rec_epoch > 0.0 && (now - rec_epoch) >= (keep_days as f64) * 86_400.0
}

pub fn compact_proposals(
    proposals_path: &Path,
    archive_path: &Path,
    apply: bool,
    keep_applied_days: i64,
    keep_triaged_days: i64,
    now: Option<f64>,
) -> (bool, JsonValue) {
    let err_ret = |code: &str, msg: &str| {
        let mut m = BTreeMap::new();
        obj_insert_bool(&mut m, "ok", false);
        obj_insert_str(&mut m, "code", code);
        obj_insert_str(&mut m, "error", redact_secrets(msg));
        (false, JsonValue::Object(m))
    };

    if keep_applied_days < 0 {
        return err_ret(
            "invalid_keep_applied_days",
            "--keep-applied-days must be >= 0",
        );
    }
    if keep_triaged_days < 0 {
        return err_ret(
            "invalid_keep_triaged_days",
            "--keep-triaged-days must be >= 0",
        );
    }
    let ts = now.unwrap_or_else(now_ts);
    if !is_valid_now_ts(ts) {
        return err_ret(
            "invalid_now_ts",
            "invalid --now-ts timestamp (must be finite and in 0..=253402300799)",
        );
    }
    let archived_ts_iso = utc_now_iso(ts);

    let real_proposals = match validate_file_target(proposals_path, false) {
        Ok(p) => p,
        Err(e) => return err_ret("invalid_proposals_path", &e),
    };
    let real_archive = match validate_file_target(archive_path, false) {
        Ok(p) => p,
        Err(e) => return err_ret("invalid_archive_path", &e),
    };
    if paths_refer_to_same_file(&real_proposals, &real_archive) {
        return err_ret(
            "proposals_and_archive_same_path",
            "refusing to compact proposals into itself (--proposals and --archive resolve to the same file)",
        );
    }

    let _locks = if apply {
        match acquire_two_locks(&real_proposals, &real_archive) {
            Ok(pair) => Some(pair),
            Err(e) => return err_ret("lock_failed", &e),
        }
    } else {
        None
    };

    let (lines, before_bytes) = if real_proposals.is_file() {
        match read_proposal_lines(&real_proposals) {
            Ok(v) => v,
            Err(e) => return err_ret("read_proposals_failed", &e),
        }
    } else {
        (Vec::new(), 0)
    };

    // Index rolled-back `(fingerprint, after_sha256)` pairs so already-rolled-back `applied`
    // records archive atomically alongside their `rolled_back` marker (never leaving an orphan
    // `applied` record without its `rolled_back` guard).
    let mut rolled_back_pairs: BTreeMap<(String, String), f64> = BTreeMap::new();
    for line in &lines {
        if let ProposalLine::Parsed { map, .. } = line
            && obj_str(map, "status") == "rolled_back"
        {
            let fp = obj_str(map, "fingerprint");
            let after_sha = obj_str(map, "after_sha256");
            if !fp.is_empty() && !after_sha.is_empty() {
                let ep = effective_retention_epoch(map);
                rolled_back_pairs
                    .entry((fp, after_sha))
                    .and_modify(|prev| {
                        if ep > *prev {
                            *prev = ep;
                        }
                    })
                    .or_insert(ep);
            }
        }
    }

    let mut existing_archive_counts = match load_existing_archive_counts(&real_archive) {
        Ok(k) => k,
        Err(e) => return err_ret("read_archive_failed", &e),
    };

    let total_lines = lines.len();
    let mut skipped_malformed = 0usize;
    let mut kept_raw_lines: Vec<String> = Vec::new();
    let mut kept_by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut archived_by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut new_archive_records: Vec<JsonValue> = Vec::new();
    let mut archived_count = 0usize;
    let mut archive_deduped = 0usize;

    for line in lines {
        match line {
            ProposalLine::Malformed { raw } => {
                skipped_malformed += 1;
                kept_raw_lines.push(raw);
            }
            ProposalLine::Parsed { raw, map } => {
                let raw_status = obj_str(&map, "status");
                let status = if raw_status.trim().is_empty() {
                    "unknown".to_string()
                } else {
                    clean_text(&raw_status, 64)
                };

                let archive_reason: Option<String> = if is_pending_status(&status) {
                    None
                } else if status == "applied" {
                    let fp = obj_str(&map, "fingerprint");
                    let after_sha = obj_str(&map, "after_sha256");
                    if let Some(&rb_ep) = rolled_back_pairs.get(&(fp, after_sha)) {
                        if is_older_than_keep_days(ts, rb_ep, keep_triaged_days) {
                            Some("applied_rolled_back".to_string())
                        } else {
                            None
                        }
                    } else if is_older_than_keep_days(
                        ts,
                        effective_retention_epoch(&map),
                        keep_applied_days,
                    ) {
                        Some("applied_aged_out".to_string())
                    } else {
                        None
                    }
                } else if is_terminal_status(&status) {
                    if is_older_than_keep_days(
                        ts,
                        effective_retention_epoch(&map),
                        keep_triaged_days,
                    ) {
                        Some(format!("terminal_{status}"))
                    } else {
                        None
                    }
                } else {
                    // Fail-safe: never silently archive unknown statuses.
                    None
                };

                if let Some(reason) = archive_reason {
                    archived_count += 1;
                    *archived_by_status.entry(status).or_insert(0) += 1;
                    let key = archive_dedup_key(&map);
                    if let Some(remaining) = existing_archive_counts.get_mut(&key)
                        && *remaining > 0
                    {
                        *remaining -= 1;
                        archive_deduped += 1;
                    } else {
                        let mut archived_map = map;
                        obj_insert_str(&mut archived_map, "archived_ts", &archived_ts_iso);
                        obj_insert_str(&mut archived_map, "archive_reason", reason);
                        new_archive_records.push(JsonValue::Object(archived_map));
                    }
                } else {
                    *kept_by_status.entry(status).or_insert(0) += 1;
                    kept_raw_lines.push(raw);
                }
            }
        }
    }

    let kept_payload = if kept_raw_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept_raw_lines.join("\n"))
    };
    let after_bytes = kept_payload.len() as u64;
    let archive_appended = new_archive_records.len();

    let mut applied = false;
    if apply && archived_count > 0 {
        // Crash-safe order: Step 1 append to archive (0600 + fsync), Step 2 atomic rewrite of active proposals.
        if let Err(e) = append_jsonl_records_0600_locked(&real_archive, &new_archive_records) {
            return err_ret("archive_append_failed", &e);
        }
        if let Err(e) = write_atomic_private(&real_proposals, kept_payload.as_bytes()) {
            return err_ret(
                "rewrite_proposals_failed",
                &format!("rewrite proposals failed after archive append: {e}"),
            );
        }
        applied = true;
    }

    let mut archived_st_json = BTreeMap::new();
    for (k, v) in archived_by_status {
        archived_st_json.insert(k, JsonValue::Number(v as f64));
    }
    let mut kept_st_json = BTreeMap::new();
    for (k, v) in kept_by_status {
        kept_st_json.insert(k, JsonValue::Number(v as f64));
    }

    let mut out = BTreeMap::new();
    obj_insert_bool(&mut out, "ok", true);
    obj_insert_str(&mut out, "mode", if apply { "apply" } else { "dry_run" });
    obj_insert_bool(&mut out, "applied", applied);
    obj_insert_str(
        &mut out,
        "proposals_path",
        redact_secrets(&real_proposals.to_string_lossy()),
    );
    obj_insert_str(
        &mut out,
        "archive_path",
        redact_secrets(&real_archive.to_string_lossy()),
    );
    obj_insert_num(&mut out, "keep_applied_days", keep_applied_days as f64);
    obj_insert_num(&mut out, "keep_triaged_days", keep_triaged_days as f64);
    obj_insert_num(&mut out, "total_lines", total_lines as f64);
    obj_insert_num(&mut out, "archived_count", archived_count as f64);
    obj_insert_num(&mut out, "archive_appended", archive_appended as f64);
    obj_insert_num(&mut out, "archive_deduped", archive_deduped as f64);
    obj_insert_num(&mut out, "kept_count", kept_raw_lines.len() as f64);
    obj_insert_num(&mut out, "skipped_malformed", skipped_malformed as f64);
    obj_insert_num(&mut out, "before_bytes", before_bytes as f64);
    obj_insert_num(&mut out, "after_bytes", after_bytes as f64);
    out.insert(
        "archived_by_status".to_string(),
        JsonValue::Object(archived_st_json),
    );
    out.insert("kept_by_status".to_string(), JsonValue::Object(kept_st_json));
    (true, JsonValue::Object(out))
}
