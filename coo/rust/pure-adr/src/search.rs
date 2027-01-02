//! Unified fast `lookup` and hook-ready `context` matching engines.

use crate::schema::{AdrRecord, validate_relative_path_pattern};
use crate::sources::{
    AlertEntry, LegacyDecision, SymptomMapRow, alert_wildcard_matches, load_alert_map_for_repo,
    load_legacy_decisions_for_repo, load_symptom_map_for_repo, normalize_guard_file,
    resolve_alert_entry,
};
use crate::storage::{load_repo_adrs_if_present, open_repo_root};
use pure_common::fs::home_dir;
use pure_common::json::{JsonValue, push_json_str};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_QUERY_PATH_LEN: usize = 512;

fn tokenize_query(query: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in query.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '(' | ')')) {
        let t = raw.trim().to_ascii_lowercase();
        if t.len() >= 2 && seen.insert(t.clone()) {
            toks.push(t);
        }
    }
    if toks.is_empty() {
        let t = query.trim().to_ascii_lowercase();
        if !t.is_empty() {
            toks.push(t);
        }
    }
    toks
}

/// Zero-dependency deterministic glob/prefix matcher for relative forward-slash paths.
/// - Without wildcards: exact match OR directory-boundary prefix match (`a/b` matches `a/b` and `a/b/c`, NOT `a/bc`).
/// - With `*` / `**`: `*` matches non-`/` chars, `**` matches across `/`.
pub fn path_pattern_matches(pattern: &str, target: &str) -> bool {
    let p_norm = pattern.trim().strip_suffix('/').unwrap_or(pattern.trim());
    let t_norm = target.trim().strip_suffix('/').unwrap_or(target.trim());
    if p_norm.is_empty() || t_norm.is_empty() || t_norm.len() > MAX_QUERY_PATH_LEN {
        return false;
    }
    if !p_norm.contains('*') {
        if t_norm == p_norm {
            return true;
        }
        return t_norm.len() > p_norm.len()
            && t_norm.starts_with(p_norm)
            && t_norm.as_bytes()[p_norm.len()] == b'/';
    }
    glob_match_bytes(p_norm.as_bytes(), t_norm.as_bytes())
}

fn glob_match_bytes(pat: &[u8], text: &[u8]) -> bool {
    let (m, n) = (pat.len(), text.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if pat[i - 1] == b'*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        let is_double_star = i >= 2 && pat[i - 1] == b'*' && pat[i - 2] == b'*';
        for j in 1..=n {
            if is_double_star {
                dp[i][j] = dp[i - 2][j] || dp[i - 1][j] || dp[i][j - 1];
            } else if pat[i - 1] == b'*' {
                dp[i][j] = dp[i - 1][j] || (text[j - 1] != b'/' && dp[i][j - 1]);
            } else if pat[i - 1] == text[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
        if i >= 3 && pat[i - 1] == b'/' && pat[i - 2] == b'*' && pat[i - 3] == b'*' {
            let (head, tail) = dp.split_at_mut(i);
            for (dst, &src) in tail[0].iter_mut().zip(head[i - 3].iter()) {
                if src {
                    *dst = true;
                }
            }
        }
    }
    dp[m][n]
}

/// Resolve an absolute path (even for a non-existent new file under a symlinked workspace like macOS `/var/folders/...`)
/// by canonicalizing its deepest existing ancestor and re-appending the remaining suffix.
fn canonicalize_deepest_existing_ancestor(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let mut suffix_parts = Vec::new();
    let mut cur = p;
    loop {
        if let Some(name) = cur.file_name() {
            suffix_parts.push(name.to_os_string());
        }
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                if let Ok(mut canon_parent) = fs::canonicalize(parent) {
                    for part in suffix_parts.into_iter().rev() {
                        canon_parent.push(part);
                    }
                    return canon_parent;
                }
                cur = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

fn collapse_clean_segments(raw: &str, keep_leading_slash: bool) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    let joined = parts.join("/");
    if keep_leading_slash {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Normalize a `--path` input against canonicalized `canon_repo` into a clean repo-relative forward-slash path.
/// - Expands leading `~/`, collapses `//` and `/./`, resolves deepest existing ancestor for new files under symlinked workspaces.
/// - Strictly rejects empty paths, control chars, length > 512, and any `..` traversal segment.
pub fn normalize_query_path(canon_repo: &Path, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--path must not be empty".to_string());
    }
    if trimmed.chars().count() > MAX_QUERY_PATH_LEN {
        return Err(format!("--path exceeds max length ({MAX_QUERY_PATH_LEN})"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("--path must not contain control characters".to_string());
    }
    let slash = trimmed.replace('\\', "/");
    if slash.split('/').any(|seg| seg == "..") {
        return Err(format!("--path must not contain '..' traversal: {raw}"));
    }

    let expanded_str = if let Some(rest) = slash.strip_prefix("~/") {
        home_dir().join(rest).to_string_lossy().replace('\\', "/")
    } else if slash == "~" {
        home_dir().to_string_lossy().replace('\\', "/")
    } else {
        slash
    };

    let is_abs = expanded_str.starts_with('/');
    let collapsed = collapse_clean_segments(&expanded_str, is_abs);

    if is_abs {
        let p = Path::new(&collapsed);
        if let Ok(stripped) = p.strip_prefix(canon_repo) {
            let rel = collapse_clean_segments(&stripped.to_string_lossy().replace('\\', "/"), false);
            if rel.is_empty() {
                return Err("--path resolved to repo root".to_string());
            }
            return validate_relative_path_pattern(&rel);
        }
        let canon_p = canonicalize_deepest_existing_ancestor(p);
        if let Ok(stripped) = canon_p.strip_prefix(canon_repo) {
            let rel = collapse_clean_segments(&stripped.to_string_lossy().replace('\\', "/"), false);
            if rel.is_empty() {
                return Err("--path resolved to repo root".to_string());
            }
            return validate_relative_path_pattern(&rel);
        }
        // Outside repo: return normalized absolute path (will never falsely match repo-relative rules)
        return Ok(collapsed);
    }

    if collapsed.is_empty() {
        return Err("--path resolved to empty relative path".to_string());
    }
    validate_relative_path_pattern(&collapsed)
}

fn extract_enforced_path(entry: &str) -> Option<&str> {
    let trimmed = entry.trim().trim_matches('`');
    if trimmed.to_ascii_uppercase().starts_with("POLICY-ONLY") {
        return None;
    }
    let tok = trimmed.split_whitespace().next()?;
    let path_part = tok.split(':').next()?.split('#').next()?;
    let path_part =
        path_part.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | '`' | '"' | '\''));
    if path_part.contains('/') && !path_part.starts_with("http") && !path_part.starts_with('/') {
        Some(path_part)
    } else {
        None
    }
}

fn status_priority(status: &str) -> u8 {
    match status {
        "accepted" => 4,
        "proposed" => 3,
        "deprecated" => 2,
        "superseded" => 1,
        _ => 0,
    }
}

fn is_path_like_for_prose(norm_path: &str) -> bool {
    norm_path.contains('/') || norm_path.contains('.')
}

fn contains_path_boundary(haystack_low: &str, needle_low: &str) -> bool {
    let hb = haystack_low.as_bytes();
    let nb = needle_low.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return false;
    }
    let is_path_char =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.');
    for i in 0..=hb.len() - nb.len() {
        if &hb[i..i + nb.len()] == nb {
            let left_ok = i == 0 || !is_path_char(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_path_char(hb[i + nb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn contains_token_boundary(haystack_low: &str, needle_low: &str) -> bool {
    if needle_low.is_empty() {
        return false;
    }
    let hb = haystack_low.as_bytes();
    let nb = needle_low.as_bytes();
    if hb.len() < nb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    for i in 0..=hb.len() - nb.len() {
        if &hb[i..i + nb.len()] == nb {
            let left_ok = i == 0 || !is_word(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_word(hb[i + nb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct AdrHit {
    pub record: AdrRecord,
    pub score: u32,
    pub matched_on: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SymptomHit {
    pub row: SymptomMapRow,
    pub score: u32,
}

#[derive(Debug, Clone)]
pub struct AlertHit {
    pub entry: AlertEntry,
    pub score: u32,
}

#[derive(Debug, Clone)]
pub struct LegacyHit {
    pub entry: LegacyDecision,
    pub score: u32,
}

#[derive(Debug, Clone)]
pub struct LookupResult {
    pub query: String,
    pub adrs: Vec<AdrHit>,
    pub symptoms: Vec<SymptomHit>,
    pub alerts: Vec<AlertHit>,
    pub legacy: Vec<LegacyHit>,
    pub warnings: Vec<String>,
}

fn score_text_tokens(haystack: &str, tokens: &[String], weight: u32) -> (u32, usize) {
    let low = haystack.to_ascii_lowercase();
    let mut hits = 0usize;
    for t in tokens {
        if low.contains(t.as_str()) {
            hits += 1;
        }
    }
    ((hits as u32) * weight, hits)
}

pub fn lookup_repo(
    repo: &Path,
    query: &str,
    symptom_map_override: Option<&Path>,
    alert_map_override: Option<&Path>,
    top: usize,
) -> Result<LookupResult, String> {
    let q_trim = query.trim();
    if q_trim.is_empty() {
        return Err("lookup query must not be empty".to_string());
    }
    let root = open_repo_root(repo)?;
    let q_low = q_trim.to_ascii_lowercase();
    let q_no_alert = q_low.strip_prefix("alert:").unwrap_or(&q_low);
    let tokens = tokenize_query(q_trim);
    let limit = top.max(1);

    let loaded_adrs = load_repo_adrs_if_present(&root)?;
    let records = loaded_adrs.records;
    let warnings = loaded_adrs.warnings;

    let symptom_rows = load_symptom_map_for_repo(&root, symptom_map_override)?;
    let (_, alert_entries) = load_alert_map_for_repo(&root, alert_map_override)?;
    let legacy_entries = load_legacy_decisions_for_repo(&root);

    // 1. Score Symptom Map rows
    let mut sym_hits: Vec<SymptomHit> = Vec::new();
    for row in &symptom_rows {
        let mut score = 0u32;
        if row.section_slug == q_low {
            score += 80;
        }
        let (s1, h1) = score_text_tokens(&row.symptom, &tokens, 40);
        let (s2, h2) = score_text_tokens(&row.root_cause, &tokens, 25);
        let (s3, h3) = score_text_tokens(&row.check_cmd, &tokens, 20);
        let (s4, h4) = score_text_tokens(&row.fix, &tokens, 15);
        let (s5, h5) = score_text_tokens(&row.hard_guard, &tokens, 20);
        let (s6, _) = score_text_tokens(&row.section, &tokens, 15);
        score += s1 + s2 + s3 + s4 + s5 + s6;
        let combined = format!(
            "{} {} {} {} {} {}",
            row.section, row.symptom, row.root_cause, row.check_cmd, row.fix, row.hard_guard
        )
        .to_ascii_lowercase();
        if combined.contains(&q_low) {
            score += 50;
        }
        if tokens.len() > 1 && tokens.iter().all(|t| combined.contains(t.as_str())) {
            score += 35;
        }
        if score > 0 && (h1 + h2 + h3 + h4 + h5 > 0 || score >= 50) {
            sym_hits.push(SymptomHit {
                row: row.clone(),
                score,
            });
        }
    }
    sym_hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.row.line.cmp(&b.row.line))
    });
    sym_hits.truncate(limit);

    // 2. Score Alert Map entries (exact + single-segment ':' wildcard resolution + token match)
    let mut alert_hits: Vec<AlertHit> = Vec::new();
    let mut matched_alert_keys: BTreeSet<String> = BTreeSet::new();
    let resolved_best = resolve_alert_entry(&alert_entries, q_no_alert).map(|(e, exact)| {
        (e.key.to_ascii_lowercase(), exact)
    });
    for ent in &alert_entries {
        let mut score = 0u32;
        let k_low = ent.key.to_ascii_lowercase();
        if k_low == q_low || k_low == q_no_alert {
            score += 200;
        } else if let Some((ref best_k, false)) = resolved_best
            && *best_k == k_low
        {
            score += 170;
        } else if ent.key.contains('*') && !q_no_alert.contains('*') && alert_wildcard_matches(&ent.key, q_no_alert) {
            score += 140;
        } else if k_low.contains(q_no_alert) {
            score += 80;
        }
        let combined = format!(
            "{} {} {} {} {} {} {} {}",
            ent.key,
            ent.source,
            ent.mode,
            ent.summary,
            ent.verify_cmd,
            ent.fix,
            ent.guard_file,
            ent.guard_symbol
        );
        let (ts, _) = score_text_tokens(&combined, &tokens, 25);
        score += ts;
        if tokens.len() > 1
            && tokens
                .iter()
                .all(|t| combined.to_ascii_lowercase().contains(t.as_str()))
        {
            score += 30;
        }
        if score > 0 {
            matched_alert_keys.insert(k_low);
            alert_hits.push(AlertHit {
                entry: ent.clone(),
                score,
            });
        }
    }
    alert_hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.entry.key.cmp(&b.entry.key))
    });
    alert_hits.truncate(limit);

    // 3. Score canonical ADRs (bidirectional boost from exact & wildcard matched alerts)
    let mut adr_hits: Vec<AdrHit> = Vec::new();
    for rec in &records {
        let mut score = 0u32;
        let mut exact_id_hit = false;
        let mut matched_on = Vec::new();

        if rec.id.eq_ignore_ascii_case(q_trim) {
            score += 220;
            exact_id_hit = true;
            matched_on.push(format!("id:{}", rec.id));
        }
        if rec.slug.eq_ignore_ascii_case(q_trim) {
            score += 140;
            matched_on.push(format!("slug:{}", rec.slug));
        } else if rec.slug.to_ascii_lowercase().contains(&q_low) {
            score += 50;
            matched_on.push(format!("slug:{}", rec.slug));
        }

        for sym in &rec.symptoms {
            let sid_low = sym.id.to_ascii_lowercase();
            let sid_bare = sid_low.strip_prefix("alert:").unwrap_or(&sid_low);
            let sref_low = sym
                .symptom_ref
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let sref_bare = sref_low
                .strip_prefix("alert:")
                .or_else(|| sref_low.strip_prefix("symptom:"))
                .unwrap_or(&sref_low);

            if sid_low == q_low
                || sid_bare == q_no_alert
                || (!sref_bare.is_empty() && sref_bare == q_no_alert)
            {
                score += 150;
                matched_on.push(format!("symptom:{}", sym.id));
            } else if (!q_no_alert.contains('*')
                && (alert_wildcard_matches(sid_bare, q_no_alert)
                    || (!sref_bare.is_empty() && alert_wildcard_matches(sref_bare, q_no_alert))))
                || matched_alert_keys.contains(sid_bare)
                || (!sref_bare.is_empty() && matched_alert_keys.contains(sref_bare))
            {
                score += 100;
                matched_on.push(format!("alert-link:{}", sym.id));
            } else {
                let (s_id, h_id) = score_text_tokens(&sym.id, &tokens, 35);
                let (s_sum, h_sum) = score_text_tokens(&sym.summary, &tokens, 30);
                if h_id > 0 || h_sum > 0 {
                    score += s_id + s_sum;
                    matched_on.push(format!("symptom:{}", sym.id));
                }
            }
        }

        for p in &rec.paths {
            if path_pattern_matches(p, q_trim) || p.to_ascii_lowercase().contains(&q_low) {
                score += 90;
                matched_on.push(format!("path:{p}"));
            }
        }

        let (s_title, h_title) = score_text_tokens(&rec.title, &tokens, 40);
        if h_title > 0 {
            score += s_title;
            matched_on.push("title".to_string());
        }
        let (s_dec, h_dec) = score_text_tokens(&rec.decision, &tokens, 30);
        if h_dec > 0 {
            score += s_dec;
            matched_on.push("decision".to_string());
        }
        let (s_ctx, h_ctx) = score_text_tokens(&rec.context, &tokens, 20);
        if h_ctx > 0 {
            score += s_ctx;
            matched_on.push("context".to_string());
        }
        let (s_tw, h_tw) = score_text_tokens(&rec.tradeoff_why, &tokens, 15);
        if h_tw > 0 {
            score += s_tw;
            matched_on.push("tradeoff_why".to_string());
        }
        let (s_rb, h_rb) = score_text_tokens(&rec.rollback, &tokens, 15);
        if h_rb > 0 {
            score += s_rb;
            matched_on.push("rollback".to_string());
        }
        let alts_joined: String = rec
            .alternatives_rejected
            .iter()
            .map(|a| format!("{} {}", a.option, a.why_rejected))
            .collect::<Vec<_>>()
            .join(" ");
        let (s_alt, h_alt) = score_text_tokens(&alts_joined, &tokens, 20);
        if h_alt > 0 {
            score += s_alt;
            matched_on.push("alternatives_rejected".to_string());
        }
        let cav_joined = rec.caveats.join(" ");
        let (s_cav, h_cav) = score_text_tokens(&cav_joined, &tokens, 20);
        if h_cav > 0 {
            score += s_cav;
            matched_on.push("caveats".to_string());
        }
        let enf_joined = rec.enforced_by.join(" ");
        let (s_enf, h_enf) = score_text_tokens(&enf_joined, &tokens, 25);
        if h_enf > 0 {
            score += s_enf;
            matched_on.push("enforced_by".to_string());
        }
        let ev_joined = rec.evidence.join(" ");
        let (s_ev, _) = score_text_tokens(&ev_joined, &tokens, 10);
        score += s_ev;

        if tokens.len() > 1 {
            let full = format!(
                "{} {} {} {} {} {} {} {} {}",
                rec.id,
                rec.slug,
                rec.title,
                rec.context,
                rec.decision,
                alts_joined,
                cav_joined,
                enf_joined,
                rec.rollback
            )
            .to_ascii_lowercase();
            if tokens.iter().all(|t| full.contains(t.as_str())) {
                score += 40;
            }
        }

        if score > 0 {
            if !exact_id_hit && rec.status == "superseded" {
                score = score.saturating_sub(15).max(1);
            }
            matched_on.sort();
            matched_on.dedup();
            adr_hits.push(AdrHit {
                record: rec.clone(),
                score,
                matched_on,
            });
        }
    }
    adr_hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| status_priority(&b.record.status).cmp(&status_priority(&a.record.status)))
            .then_with(|| a.record.id.cmp(&b.record.id))
    });
    adr_hits.truncate(limit);

    // 4. Score read-only legacy DECISIONS.md / 20-decisions/ADR-*.md hits against FULL body
    let mut legacy_hits: Vec<LegacyHit> = Vec::new();
    for leg in &legacy_entries {
        let mut score = 0u32;
        if leg.id.eq_ignore_ascii_case(q_trim) {
            score += 120;
        }
        let (s1, _) = score_text_tokens(&leg.title, &tokens, 35);
        let (s2, _) = score_text_tokens(&leg.decision, &tokens, 25);
        let (s3, _) = score_text_tokens(&leg.tradeoff_why, &tokens, 15);
        let (s4, _) = score_text_tokens(&leg.enforced_by, &tokens, 20);
        let (s5, _) = score_text_tokens(&leg.full_body, &tokens, 15);
        score += s1 + s2 + s3 + s4 + s5;
        let combined = format!(
            "{} {} {} {} {}",
            leg.title, leg.decision, leg.tradeoff_why, leg.enforced_by, leg.full_body
        )
        .to_ascii_lowercase();
        if combined.contains(&q_low) {
            score += 35;
        }
        if score > 0 {
            legacy_hits.push(LegacyHit {
                entry: leg.clone(),
                score,
            });
        }
    }
    legacy_hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.entry.id.cmp(&b.entry.id))
            .then_with(|| a.entry.line.cmp(&b.entry.line))
    });
    legacy_hits.truncate(limit);

    Ok(LookupResult {
        query: q_trim.to_string(),
        adrs: adr_hits,
        symptoms: sym_hits,
        alerts: alert_hits,
        legacy: legacy_hits,
        warnings,
    })
}

#[derive(Debug, Clone)]
pub struct ContextResult {
    pub repo: String,
    pub paths: Vec<String>,
    pub alert_keys: Vec<String>,
    pub matches: Vec<AdrHit>,
    pub symptom_matches: Vec<SymptomHit>,
    pub alert_matches: Vec<AlertHit>,
    pub warnings: Vec<String>,
}

/// Ultra-fast, hook-ready context resolver (`pure-adr context --repo R [--path ...] [--alert-key ...]`).
pub fn context_repo(
    repo: &Path,
    raw_paths: &[String],
    raw_alert_keys: &[String],
    symptom_map_override: Option<&Path>,
    alert_map_override: Option<&Path>,
    top: usize,
) -> Result<ContextResult, String> {
    if raw_paths.is_empty() && raw_alert_keys.is_empty() {
        return Err("context requires at least one --path or --alert-key".to_string());
    }
    let root = open_repo_root(repo)?;
    let mut norm_paths = Vec::with_capacity(raw_paths.len());
    for rp in raw_paths {
        norm_paths.push(normalize_query_path(&root.canon_path, rp)?);
    }
    let mut norm_alerts = Vec::with_capacity(raw_alert_keys.len());
    for ak in raw_alert_keys {
        let t = ak.trim();
        if t.is_empty() {
            return Err("--alert-key must not be empty".to_string());
        }
        norm_alerts.push(t.to_string());
    }

    let limit = top.max(1);
    let loaded_adrs = load_repo_adrs_if_present(&root)?;
    let records = loaded_adrs.records;
    let warnings = loaded_adrs.warnings;

    let symptom_rows = load_symptom_map_for_repo(&root, symptom_map_override)?;
    let (_, alert_entries) = load_alert_map_for_repo(&root, alert_map_override)?;

    // Resolve wildcard/exact alert-map entries first so ADR linkage can also match resolved wildcard keys
    let mut alert_matches = Vec::new();
    let mut resolved_alert_keys: BTreeSet<String> = BTreeSet::new();
    for ent in &alert_entries {
        let mut score = 0u32;
        let k_low = ent.key.to_ascii_lowercase();
        for ak in &norm_alerts {
            let ak_low = ak.to_ascii_lowercase();
            let ak_bare = ak_low.strip_prefix("alert:").unwrap_or(&ak_low);
            if k_low == ak_bare {
                score += 180;
            } else if let Some((best, false)) = resolve_alert_entry(&alert_entries, ak_bare)
                && best.key.eq_ignore_ascii_case(&ent.key)
            {
                score += 150;
            } else if ent.key.contains('*')
                && !ak_bare.contains('*')
                && alert_wildcard_matches(&ent.key, ak_bare)
            {
                score += 120;
            }
        }
        if !ent.guard_file.is_empty() {
            let gf_norm = normalize_guard_file(&ent.guard_file, &root.canon_path);
            for np in &norm_paths {
                if !gf_norm.is_empty()
                    && (path_pattern_matches(&gf_norm, np) || path_pattern_matches(np, &gf_norm))
                {
                    score += 90;
                }
            }
        }
        if score > 0 {
            resolved_alert_keys.insert(k_low);
            alert_matches.push(AlertHit {
                entry: ent.clone(),
                score,
            });
        }
    }
    alert_matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.entry.key.cmp(&b.entry.key))
    });
    alert_matches.truncate(limit);

    // Match ADRs deterministically
    let mut matches: Vec<AdrHit> = Vec::new();
    for rec in &records {
        let mut score = 0u32;
        let mut matched_on = Vec::new();

        for np in &norm_paths {
            let np_low = np.to_ascii_lowercase();
            // 1. Exact/prefix/glob match on canonical `paths[]`
            for pat in &rec.paths {
                if path_pattern_matches(pat, np) {
                    score += 120;
                    matched_on.push(format!("paths:{pat}"));
                }
            }
            // 2. Match on `enforced_by[]` path prefixes
            for enf in &rec.enforced_by {
                if let Some(ep) = extract_enforced_path(enf)
                    && (path_pattern_matches(ep, np) || path_pattern_matches(np, ep))
                {
                    score += 70;
                    matched_on.push(format!("enforced_by:{ep}"));
                }
            }
            // 3. Prose fallback strictly for path-like inputs (containing `/` or `.`) with boundary check
            if is_path_like_for_prose(np) {
                if contains_path_boundary(&rec.decision.to_ascii_lowercase(), &np_low) {
                    score += 40;
                    matched_on.push(format!("decision:{np}"));
                }
                if contains_path_boundary(&rec.context.to_ascii_lowercase(), &np_low) {
                    score += 30;
                    matched_on.push(format!("context:{np}"));
                }
                for sym in &rec.symptoms {
                    if sym.id.eq_ignore_ascii_case(np)
                        || contains_path_boundary(&sym.summary.to_ascii_lowercase(), &np_low)
                    {
                        score += 45;
                        matched_on.push(format!("symptom:{}", sym.id));
                    }
                }
            }
        }

        for ak in &norm_alerts {
            let ak_low = ak.to_ascii_lowercase();
            let ak_bare = ak_low.strip_prefix("alert:").unwrap_or(&ak_low);
            for sym in &rec.symptoms {
                let sid_low = sym.id.to_ascii_lowercase();
                let sid_bare = sid_low.strip_prefix("alert:").unwrap_or(&sid_low);
                let sref_low = sym
                    .symptom_ref
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let sref_bare = sref_low
                    .strip_prefix("alert:")
                    .or_else(|| sref_low.strip_prefix("symptom:"))
                    .unwrap_or(&sref_low);
                if sid_bare == ak_bare || (!sref_bare.is_empty() && sref_bare == ak_bare) {
                    score += 140;
                    matched_on.push(format!("alert-key:{}", sym.id));
                } else if (!ak_bare.contains('*')
                    && (alert_wildcard_matches(sid_bare, ak_bare)
                        || (!sref_bare.is_empty() && alert_wildcard_matches(sref_bare, ak_bare))))
                    || resolved_alert_keys.contains(sid_bare)
                    || (!sref_bare.is_empty() && resolved_alert_keys.contains(sref_bare))
                {
                    score += 110;
                    matched_on.push(format!("alert-wildcard:{}", sym.id));
                } else if contains_token_boundary(&sym.summary.to_ascii_lowercase(), ak_bare) {
                    score += 60;
                    matched_on.push(format!("symptom-summary:{}", sym.id));
                }
            }
            if rec.slug.eq_ignore_ascii_case(ak_bare)
                || contains_token_boundary(&rec.slug.to_ascii_lowercase(), ak_bare)
            {
                score += 70;
                matched_on.push(format!("slug:{}", rec.slug));
            }
            if rec
                .enforced_by
                .iter()
                .any(|e| contains_token_boundary(&e.to_ascii_lowercase(), ak_bare))
            {
                score += 55;
                matched_on.push(format!("enforced_by:{ak_bare}"));
            }
            if contains_token_boundary(&rec.decision.to_ascii_lowercase(), ak_bare) {
                score += 40;
                matched_on.push(format!("decision:{ak_bare}"));
            }
            if contains_token_boundary(&rec.context.to_ascii_lowercase(), ak_bare) {
                score += 30;
                matched_on.push(format!("context:{ak_bare}"));
            }
        }

        if score > 0 {
            if rec.status == "superseded" {
                score = score.saturating_sub(15).max(1);
            }
            matched_on.sort();
            matched_on.dedup();
            matches.push(AdrHit {
                record: rec.clone(),
                score,
                matched_on,
            });
        }
    }
    matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| status_priority(&b.record.status).cmp(&status_priority(&a.record.status)))
            .then_with(|| a.record.id.cmp(&b.record.id))
    });
    matches.truncate(limit);

    // Match Symptom Map rows (boundary-checked; prose fallback only for path-like paths!)
    let mut symptom_matches = Vec::new();
    for row in &symptom_rows {
        let mut score = 0u32;
        let combined = format!(
            "{} {} {} {} {} {}",
            row.section, row.symptom, row.root_cause, row.check_cmd, row.fix, row.hard_guard
        )
        .to_ascii_lowercase();
        for ak in &norm_alerts {
            let ak_low = ak.to_ascii_lowercase();
            let ak_bare = ak_low.strip_prefix("alert:").unwrap_or(&ak_low);
            if contains_token_boundary(&combined, ak_bare) {
                score += 100;
            }
        }
        for np in &norm_paths {
            if is_path_like_for_prose(np)
                && contains_path_boundary(&combined, &np.to_ascii_lowercase())
            {
                score += 80;
            }
        }
        if score > 0 {
            symptom_matches.push(SymptomHit {
                row: row.clone(),
                score,
            });
        }
    }
    symptom_matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.row.line.cmp(&b.row.line))
    });
    symptom_matches.truncate(limit);

    Ok(ContextResult {
        repo: root.canon_path.display().to_string(),
        paths: norm_paths,
        alert_keys: norm_alerts,
        matches,
        symptom_matches,
        alert_matches,
        warnings,
    })
}

fn push_str_arr(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, s);
    }
    out.push(']');
}

fn push_adr_hit_json(out: &mut String, hit: &AdrHit) {
    let r = &hit.record;
    out.push('{');
    out.push_str("\"id\":");
    push_json_str(out, &r.id);
    out.push_str(",\"slug\":");
    push_json_str(out, &r.slug);
    out.push_str(",\"title\":");
    push_json_str(out, &r.title);
    out.push_str(",\"status\":");
    push_json_str(out, &r.status);
    out.push_str(",\"superseded_by\":");
    match r.superseded_by.as_deref() {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
    out.push_str(",\"date\":");
    push_json_str(out, &r.date);
    out.push_str(&format!(",\"score\":{},\"legacy\":false", hit.score));
    out.push_str(",\"matched_on\":");
    push_str_arr(out, &hit.matched_on);
    out.push_str(",\"symptoms\":[");
    for (i, s) in r.symptoms.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(out, &s.id);
        out.push_str(",\"summary\":");
        push_json_str(out, &s.summary);
        if let Some(ref sref) = s.symptom_ref {
            out.push_str(",\"symptom_ref\":");
            push_json_str(out, sref);
        }
        out.push('}');
    }
    out.push_str("],\"paths\":");
    push_str_arr(out, &r.paths);
    out.push_str(",\"decision\":");
    push_json_str(out, &r.decision);
    out.push_str(",\"tradeoff_why\":");
    push_json_str(out, &r.tradeoff_why);
    out.push_str(",\"alternatives_rejected\":[");
    for (i, a) in r.alternatives_rejected.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"option\":");
        push_json_str(out, &a.option);
        out.push_str(",\"why_rejected\":");
        push_json_str(out, &a.why_rejected);
        out.push('}');
    }
    out.push_str("],\"caveats\":");
    push_str_arr(out, &r.caveats);
    out.push_str(",\"enforced_by\":");
    push_str_arr(out, &r.enforced_by);
    out.push_str(",\"rollback\":");
    push_json_str(out, &r.rollback);
    out.push('}');
}

fn push_symptom_hit_json(out: &mut String, hit: &SymptomHit) {
    let r = &hit.row;
    out.push('{');
    out.push_str("\"section\":");
    push_json_str(out, &r.section);
    out.push_str(",\"symptom\":");
    push_json_str(out, &r.symptom);
    out.push_str(",\"root_cause\":");
    push_json_str(out, &r.root_cause);
    out.push_str(",\"check_cmd\":");
    push_json_str(out, &r.check_cmd);
    out.push_str(",\"fix\":");
    push_json_str(out, &r.fix);
    out.push_str(",\"hard_guard\":");
    push_json_str(out, &r.hard_guard);
    out.push_str(&format!(",\"line\":{},\"score\":{}", r.line, hit.score));
    out.push_str(",\"source_file\":");
    push_json_str(out, &r.source_file);
    out.push('}');
}

fn push_alert_hit_json(out: &mut String, hit: &AlertHit) {
    let e = &hit.entry;
    out.push('{');
    out.push_str("\"key\":");
    push_json_str(out, &e.key);
    out.push_str(",\"source\":");
    push_json_str(out, &e.source);
    out.push_str(",\"mode\":");
    push_json_str(out, &e.mode);
    out.push_str(",\"summary\":");
    push_json_str(out, &e.summary);
    out.push_str(",\"verify_cmd\":");
    push_json_str(out, &e.verify_cmd);
    out.push_str(",\"fix\":");
    push_json_str(out, &e.fix);
    out.push_str(",\"guard_file\":");
    push_json_str(out, &e.guard_file);
    out.push_str(",\"guard_symbol\":");
    push_json_str(out, &e.guard_symbol);
    out.push_str(&format!(",\"score\":{}", hit.score));
    out.push('}');
}

fn push_legacy_hit_json(out: &mut String, hit: &LegacyHit) {
    let e = &hit.entry;
    out.push('{');
    out.push_str("\"id\":");
    push_json_str(out, &e.id);
    out.push_str(",\"title\":");
    push_json_str(out, &e.title);
    out.push_str(",\"date\":");
    push_json_str(out, &e.date);
    out.push_str(",\"source_file\":");
    push_json_str(out, &e.source_file);
    out.push_str(&format!(
        ",\"line\":{},\"score\":{},\"legacy\":true",
        e.line, hit.score
    ));
    out.push_str(",\"decision\":");
    push_json_str(out, &e.decision);
    out.push_str(",\"tradeoff_why\":");
    push_json_str(out, &e.tradeoff_why);
    out.push_str(",\"enforced_by\":");
    push_json_str(out, &e.enforced_by);
    out.push('}');
}

fn format_status_badge(r: &AdrRecord) -> String {
    if let Some(ref sby) = r.superseded_by {
        format!("{} -> {}", r.status, sby)
    } else {
        r.status.clone()
    }
}

impl LookupResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push('{');
        out.push_str("\"ok\":true,\"query\":");
        push_json_str(&mut out, &self.query);
        out.push_str(",\"symptoms\":[");
        for (i, s) in self.symptoms.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_symptom_hit_json(&mut out, s);
        }
        out.push_str("],\"alerts\":[");
        for (i, a) in self.alerts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_alert_hit_json(&mut out, a);
        }
        out.push_str("],\"adrs\":[");
        for (i, a) in self.adrs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_adr_hit_json(&mut out, a);
        }
        out.push_str("],\"legacy\":[");
        for (i, l) in self.legacy.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_legacy_hit_json(&mut out, l);
        }
        out.push_str("],\"warnings\":");
        push_str_arr(&mut out, &self.warnings);
        out.push('}');
        out
    }

    pub fn format_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "ADR_LOOKUP query={:?} symptoms={} alerts={} adrs={} legacy={}\n",
            self.query,
            self.symptoms.len(),
            self.alerts.len(),
            self.adrs.len(),
            self.legacy.len()
        ));

        if !self.symptoms.is_empty() {
            out.push_str("\n== Matched Symptoms (SYMPTOM-MAP) ==\n");
            for hit in &self.symptoms {
                let r = &hit.row;
                out.push_str(&format!("- [{}] {} (line {})\n", r.section, r.symptom, r.line));
                if !r.root_cause.is_empty() {
                    out.push_str(&format!("  Root cause: {}\n", r.root_cause));
                }
                if !r.check_cmd.is_empty() {
                    out.push_str(&format!("  1-line check: {}\n", r.check_cmd));
                }
                if !r.fix.is_empty() {
                    out.push_str(&format!("  Fix: {}\n", r.fix));
                }
                if !r.hard_guard.is_empty() {
                    out.push_str(&format!("  Hard guard: {}\n", r.hard_guard));
                }
            }
        }

        if !self.alerts.is_empty() {
            out.push_str("\n== Matched Alerts (alert-map) ==\n");
            for hit in &self.alerts {
                let e = &hit.entry;
                out.push_str(&format!("- {} (source={} mode={})\n", e.key, e.source, e.mode));
                if !e.verify_cmd.is_empty() {
                    out.push_str(&format!("  Verify: {}\n", e.verify_cmd));
                }
                if !e.fix.is_empty() {
                    out.push_str(&format!("  Fix: {}\n", e.fix));
                }
                if !e.guard_file.is_empty() {
                    out.push_str(&format!("  Guard: {}:{}\n", e.guard_file, e.guard_symbol));
                }
            }
        }

        if !self.adrs.is_empty() {
            out.push_str("\n== Linked ADRs ==\n");
            for hit in &self.adrs {
                let r = &hit.record;
                out.push_str(&format!(
                    "- {} [{}] {} (score={} via {})\n",
                    r.id,
                    format_status_badge(r),
                    r.title,
                    hit.score,
                    hit.matched_on.join(",")
                ));
                out.push_str(&format!("  Decision: {}\n", r.decision));
                out.push_str(&format!("  Trade-off: {}\n", r.tradeoff_why));
                for alt in &r.alternatives_rejected {
                    out.push_str(&format!(
                        "  Rejected: {} -> {}\n",
                        alt.option, alt.why_rejected
                    ));
                }
                out.push_str(&format!("  Caveats: {}\n", r.caveats.join(" | ")));
                out.push_str(&format!("  Enforced by: {}\n", r.enforced_by.join(", ")));
                out.push_str(&format!("  Rollback: {}\n", r.rollback));
            }
        }

        if !self.legacy.is_empty() {
            out.push_str("\n== Legacy Decisions (read-only) ==\n");
            for hit in &self.legacy {
                let e = &hit.entry;
                out.push_str(&format!(
                    "- [legacy] {} ({}) {} ({}:{})\n",
                    e.id, e.date, e.title, e.source_file, e.line
                ));
                if !e.decision.is_empty() {
                    out.push_str(&format!("  Decision: {}\n", e.decision));
                }
                if !e.enforced_by.is_empty() {
                    out.push_str(&format!("  Enforced by: {}\n", e.enforced_by));
                }
            }
        }

        out
    }
}

impl ContextResult {
    pub fn total_hits(&self) -> usize {
        self.matches.len() + self.symptom_matches.len() + self.alert_matches.len()
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push('{');
        out.push_str("\"ok\":true,\"repo\":");
        push_json_str(&mut out, &self.repo);
        out.push_str(",\"paths\":");
        push_str_arr(&mut out, &self.paths);
        out.push_str(",\"alert_keys\":");
        push_str_arr(&mut out, &self.alert_keys);
        out.push_str(&format!(",\"match_count\":{}", self.matches.len()));
        out.push_str(",\"matches\":[");
        for (i, m) in self.matches.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_adr_hit_json(&mut out, m);
        }
        out.push_str("],\"caveats\":[");
        let mut first_cav = true;
        for m in &self.matches {
            for c in &m.record.caveats {
                if !first_cav {
                    out.push(',');
                }
                first_cav = false;
                push_json_str(&mut out, &format!("{}: {}", m.record.id, c));
            }
        }
        out.push_str("],\"alternatives_rejected\":[");
        let mut first_alt = true;
        for m in &self.matches {
            for a in &m.record.alternatives_rejected {
                if !first_alt {
                    out.push(',');
                }
                first_alt = false;
                out.push_str("{\"adr_id\":");
                push_json_str(&mut out, &m.record.id);
                out.push_str(",\"option\":");
                push_json_str(&mut out, &a.option);
                out.push_str(",\"why_rejected\":");
                push_json_str(&mut out, &a.why_rejected);
                out.push('}');
            }
        }
        out.push_str("],\"rollback\":[");
        for (i, m) in self.matches.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"adr_id\":");
            push_json_str(&mut out, &m.record.id);
            out.push_str(",\"rollback\":");
            push_json_str(&mut out, &m.record.rollback);
            out.push('}');
        }
        out.push_str("],\"symptom_matches\":[");
        for (i, s) in self.symptom_matches.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_symptom_hit_json(&mut out, s);
        }
        out.push_str("],\"alert_matches\":[");
        for (i, a) in self.alert_matches.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_alert_hit_json(&mut out, a);
        }
        out.push_str("],\"warnings\":");
        push_str_arr(&mut out, &self.warnings);
        out.push('}');
        out
    }

    /// Concise 1-screen plain text for automated hooks (empty string when 0 hits -> zero noise).
    pub fn format_text(&self) -> String {
        if self.total_hits() == 0 {
            return String::new();
        }
        let mut out = String::new();
        out.push_str(&format!(
            "[ADR CONTEXT] adrs={} symptoms={} alerts={}\n",
            self.matches.len(),
            self.symptom_matches.len(),
            self.alert_matches.len()
        ));
        for m in &self.matches {
            let r = &m.record;
            out.push_str(&format!(
                "- {} [{}] {} ({})\n",
                r.id,
                format_status_badge(r),
                r.title,
                m.matched_on.join(",")
            ));
            out.push_str(&format!("  Decision: {}\n", r.decision));
            for alt in &r.alternatives_rejected {
                out.push_str(&format!(
                    "  Do NOT re-try: {} ({})\n",
                    alt.option, alt.why_rejected
                ));
            }
            out.push_str(&format!("  Caveats: {}\n", r.caveats.join(" | ")));
            out.push_str(&format!("  Rollback: {}\n", r.rollback));
        }
        for s in &self.symptom_matches {
            let r = &s.row;
            out.push_str(&format!(
                "- Symptom [{}]: {} | Check: {} | Fix: {}\n",
                r.section, r.symptom, r.check_cmd, r.fix
            ));
        }
        for a in &self.alert_matches {
            let e = &a.entry;
            out.push_str(&format!(
                "- Alert {}: verify=`{}` | fix={}\n",
                e.key, e.verify_cmd, e.fix
            ));
        }
        out
    }
}

pub fn parse_output_json(s: &str) -> Result<JsonValue, String> {
    pure_common::json::parse(s).map_err(|e| e.to_string())
}
