//! Read-only parsers for `SYMPTOM-MAP.md`, `config/alert-map.json`, and legacy decision docs.

use crate::storage::{
    RepoRoot, read_explicit_file_nofollow, read_rel_file_nofollow, read_rel_subdir_files_nofollow,
};
use pure_common::fs::home_dir;
use pure_common::json::{JsonValue, parse as parse_json};
use std::path::Path;

const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymptomMapRow {
    pub section: String,
    pub section_slug: String,
    pub symptom: String,
    pub root_cause: String,
    pub check_cmd: String,
    pub fix: String,
    pub hard_guard: String,
    pub line: usize,
    pub source_file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEntry {
    pub key: String,
    pub source: String,
    pub mode: String,
    pub summary: String,
    pub verify_cmd: String,
    pub fix: String,
    pub guard_file: String,
    pub guard_symbol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyDecision {
    pub id: String,
    pub title: String,
    pub date: String,
    pub source_file: String,
    pub line: usize,
    pub decision: String,
    pub tradeoff_why: String,
    pub caveats: String,
    pub enforced_by: String,
    pub body_excerpt: String,
    pub full_body: String,
}

pub fn slugify_heading(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Single-segment `:`-delimited wildcard matcher matching `symptom_lookup.py`:
/// `*` matches one or more non-`:` characters (`[^:]+`).
pub fn alert_wildcard_matches(pattern: &str, query: &str) -> bool {
    let p_low = pattern.trim().to_ascii_lowercase();
    let q_low = query.trim().to_ascii_lowercase();
    if p_low.is_empty() || q_low.is_empty() {
        return false;
    }
    if !p_low.contains('*') {
        return p_low == q_low;
    }
    let pb = p_low.as_bytes();
    let qb = q_low.as_bytes();
    let (m, n) = (pb.len(), qb.len());
    // DP where `*` matches >= 1 non-`:` byte.
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if pb[i - 1] == b'*' {
            for j in 1..=n {
                if qb[j - 1] != b':' && (dp[i - 1][j - 1] || dp[i][j - 1]) {
                    dp[i][j] = true;
                }
            }
        } else {
            for j in 1..=n {
                if pb[i - 1] == qb[j - 1] && dp[i - 1][j - 1] {
                    dp[i][j] = true;
                }
            }
        }
    }
    dp[m][n]
}

fn wildcard_specificity(pattern: &str) -> (usize, isize, usize) {
    let wildcards = pattern.bytes().filter(|&b| b == b'*').count();
    let literal_len = pattern.len().saturating_sub(wildcards);
    (literal_len, -(wildcards as isize), pattern.len())
}

/// Resolve an alert key against `alert-map.json` entries (exact first, then single-segment `:` wildcard
/// ranked by `(literal_len, -wildcards, len)` descending — identical to `symptom_lookup.py`).
/// Literal queries containing `*` match exact entries only.
pub fn resolve_alert_entry<'a>(
    entries: &'a [AlertEntry],
    query_key: &str,
) -> Option<(&'a AlertEntry, bool)> {
    let q = query_key.trim();
    if q.is_empty() {
        return None;
    }
    for e in entries {
        if e.key.eq_ignore_ascii_case(q) {
            return Some((e, true));
        }
    }
    if q.contains('*') {
        return None;
    }
    let mut best: Option<((usize, isize, usize), &'a AlertEntry)> = None;
    for e in entries {
        if !e.key.contains('*') {
            continue;
        }
        if alert_wildcard_matches(&e.key, q) {
            let spec = wildcard_specificity(&e.key);
            let replace = match best {
                None => true,
                Some((best_spec, best_ent)) => {
                    spec > best_spec || (spec == best_spec && e.key < best_ent.key)
                }
            };
            if replace {
                best = Some((spec, e));
            }
        }
    }
    best.map(|(_, e)| (e, false))
}

/// Normalize an alert entry's `guard_file` (expanding leading `~/` and stripping `canon_repo` prefix if inside repo).
pub fn normalize_guard_file(guard_file: &str, canon_repo: &Path) -> String {
    let raw = guard_file.trim();
    if raw.is_empty() {
        return String::new();
    }
    let expanded = if let Some(rest) = raw.strip_prefix("~/") {
        home_dir().join(rest)
    } else if raw == "~" {
        home_dir()
    } else {
        Path::new(raw).to_path_buf()
    };
    if expanded.is_absolute() {
        if let Ok(stripped) = expanded.strip_prefix(canon_repo) {
            return stripped.to_string_lossy().replace('\\', "/");
        }
        if let Ok(canon_exp) = std::fs::canonicalize(&expanded)
            && let Ok(stripped) = canon_exp.strip_prefix(canon_repo)
        {
            return stripped.to_string_lossy().replace('\\', "/");
        }
        return expanded.to_string_lossy().replace('\\', "/");
    }
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s
}

/// Split a Markdown pipe-table row respecting escaped `\|`.
fn split_md_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            cur.push('|');
            chars.next();
        } else if ch == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

fn is_md_separator_row(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells.iter().all(|c| {
            let t = c.trim();
            !t.is_empty() && t.chars().all(|ch| matches!(ch, '-' | ':' | ' ')) && t.contains('-')
        })
}

pub fn parse_symptom_map_str(raw: &str, source_file: &str) -> Vec<SymptomMapRow> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut rows = Vec::new();
    let mut section = String::from("general");
    let mut section_slug = String::from("general");
    let mut in_fence = false;
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            i += 1;
            continue;
        }
        if in_fence {
            i += 1;
            continue;
        }
        if let Some(h) = trimmed
            .strip_prefix("### ")
            .or_else(|| trimmed.strip_prefix("## "))
        {
            section = h.trim().to_string();
            section_slug = slugify_heading(&section);
            i += 1;
            continue;
        }
        if trimmed.starts_with('|') && i + 1 < lines.len() && lines[i + 1].trim().starts_with('|') {
            let header = split_md_row(trimmed);
            let sep = split_md_row(lines[i + 1].trim());
            if header.len() >= 2 && is_md_separator_row(&sep) {
                let low_headers: Vec<String> =
                    header.iter().map(|h| h.to_ascii_lowercase()).collect();
                let is_4col_signal = header.len() == 4
                    && low_headers
                        .first()
                        .is_some_and(|h| h.contains("signal") || h.contains("check"));
                i += 2;
                while i < lines.len() {
                    let row_line = lines[i].trim();
                    if !row_line.starts_with('|') {
                        break;
                    }
                    let cells = split_md_row(row_line);
                    if cells.len() >= 2 && !is_md_separator_row(&cells) {
                        let first = cells[0].trim();
                        let is_template = first.starts_with("`<") && first.ends_with(">`");
                        if !first.is_empty() && !is_template {
                            let (symptom, root_cause, check_cmd, fix, hard_guard) = if is_4col_signal
                            {
                                (
                                    format!("{} — {}", cells[0], cells[1]),
                                    cells[2].clone(),
                                    cells[3].clone(),
                                    String::new(),
                                    String::new(),
                                )
                            } else {
                                (
                                    cells.first().cloned().unwrap_or_default(),
                                    cells.get(1).cloned().unwrap_or_default(),
                                    cells.get(2).cloned().unwrap_or_default(),
                                    cells.get(3).cloned().unwrap_or_default(),
                                    cells.get(4).cloned().unwrap_or_default(),
                                )
                            };
                            rows.push(SymptomMapRow {
                                section: section.clone(),
                                section_slug: section_slug.clone(),
                                symptom,
                                root_cause,
                                check_cmd,
                                fix,
                                hard_guard,
                                line: i + 1,
                                source_file: source_file.to_string(),
                            });
                        }
                    }
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }

    rows
}

pub fn load_symptom_map_for_repo(
    root: &RepoRoot,
    override_path: Option<&Path>,
) -> Result<Vec<SymptomMapRow>, String> {
    if let Some(p) = override_path {
        let raw = read_explicit_file_nofollow(p, MAX_SOURCE_BYTES, "--symptom-map")?;
        return Ok(parse_symptom_map_str(&raw, &p.display().to_string()));
    }
    let candidates: [&[&str]; 2] = [
        &["docs", "SYMPTOM-MAP.md"],
        &[
            "coo",
            "gemini",
            "plugins",
            "syuan-core",
            "docs",
            "SYMPTOM-MAP.md",
        ],
    ];
    for rel in candidates {
        if let Some(raw) = read_rel_file_nofollow(root, rel, MAX_SOURCE_BYTES)? {
            let label = root.canon_path.join(rel.join("/")).display().to_string();
            return Ok(parse_symptom_map_str(&raw, &label));
        }
    }
    Ok(Vec::new())
}

fn parse_alert_object(fallback_key: Option<&str>, val: &JsonValue) -> Option<AlertEntry> {
    let obj = val.as_object()?;
    let key = obj
        .get("key")
        .or_else(|| obj.get("id"))
        .or_else(|| obj.get("alert_key"))
        .and_then(JsonValue::as_str)
        .or(fallback_key)?
        .trim()
        .to_string();
    if key.is_empty() {
        return None;
    }
    let get_s = |names: &[&str]| -> String {
        for &n in names {
            if let Some(s) = obj.get(n).and_then(JsonValue::as_str) {
                return s.trim().to_string();
            }
        }
        String::new()
    };
    Some(AlertEntry {
        key,
        source: get_s(&["source", "component"]),
        mode: get_s(&["mode", "severity"]),
        summary: get_s(&["summary", "symptom", "description"]),
        verify_cmd: get_s(&["verify_cmd", "check_cmd", "check"]),
        fix: get_s(&["fix", "remediation"]),
        guard_file: get_s(&["guard_file", "file"]),
        guard_symbol: get_s(&["guard_symbol", "symbol"]),
    })
}

pub fn parse_alert_map_str(raw: &str, label: &str) -> Result<Vec<AlertEntry>, String> {
    let val = parse_json(raw).map_err(|e| format!("parse {label}: {e}"))?;
    let mut entries = Vec::new();
    match &val {
        JsonValue::Array(arr) => {
            for item in arr {
                if let Some(e) = parse_alert_object(None, item) {
                    entries.push(e);
                }
            }
        }
        JsonValue::Object(map) => {
            if let Some(JsonValue::Array(arr)) = map.get("alerts").or_else(|| map.get("entries")) {
                for item in arr {
                    if let Some(e) = parse_alert_object(None, item) {
                        entries.push(e);
                    }
                }
            } else {
                for (k, v) in map {
                    if let Some(e) = parse_alert_object(Some(k), v) {
                        entries.push(e);
                    }
                }
            }
        }
        _ => return Err(format!("{label}: expected JSON array or object")),
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(entries)
}

pub fn load_alert_map_for_repo(
    root: &RepoRoot,
    override_path: Option<&Path>,
) -> Result<(bool, Vec<AlertEntry>), String> {
    if let Some(p) = override_path {
        let raw = read_explicit_file_nofollow(p, MAX_SOURCE_BYTES, "--alert-map")?;
        let entries = parse_alert_map_str(&raw, &p.display().to_string())?;
        return Ok((true, entries));
    }
    if let Some(raw) = read_rel_file_nofollow(root, &["config", "alert-map.json"], MAX_SOURCE_BYTES)? {
        let label = root.canon_path.join("config/alert-map.json").display().to_string();
        let entries = parse_alert_map_str(&raw, &label)?;
        return Ok((true, entries));
    }
    Ok((false, Vec::new()))
}

fn parse_decisions_md_str(raw: &str, source_file: &str) -> Vec<LegacyDecision> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut out = Vec::new();
    let mut idx = 0usize;
    let mut seq = 0usize;

    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if let Some(heading) = trimmed.strip_prefix("### ") {
            let start_line = idx + 1;
            let (date, title) = if let Some((d, t)) = heading
                .split_once(" — ")
                .or_else(|| heading.split_once(" - "))
            {
                (d.trim().to_string(), t.trim().to_string())
            } else {
                (String::new(), heading.trim().to_string())
            };
            idx += 1;
            let mut decision = String::new();
            let mut tradeoff_why = String::new();
            let mut caveats = String::new();
            let mut enforced_by = String::new();
            let mut body_lines = Vec::new();

            while idx < lines.len()
                && !lines[idx].trim().starts_with("### ")
                && !lines[idx].trim().starts_with("## ")
            {
                let ln = lines[idx].trim();
                if let Some(rest) = ln
                    .strip_prefix("- **Decision / Change**:")
                    .or_else(|| ln.strip_prefix("- **Decision**:"))
                {
                    decision = rest.trim().to_string();
                } else if let Some(rest) = ln
                    .strip_prefix("- **Trade-off & Why**:")
                    .or_else(|| ln.strip_prefix("- **Trade-off**:"))
                {
                    tradeoff_why = rest.trim().to_string();
                } else if let Some(rest) = ln
                    .strip_prefix("- **Negative Optimization / Regression / Caveat**:")
                    .or_else(|| ln.strip_prefix("- **Caveat**:"))
                {
                    caveats = rest.trim().to_string();
                } else if let Some(rest) = ln.strip_prefix("- **Enforced By**:") {
                    enforced_by = rest.trim().to_string();
                }
                if !ln.is_empty() {
                    body_lines.push(ln);
                }
                idx += 1;
            }
            if !title.is_empty() && !title.starts_with("YYYY-MM-DD") {
                seq += 1;
                let full_body = body_lines.join("\n");
                let body_excerpt = body_lines.join(" ").chars().take(400).collect();
                out.push(LegacyDecision {
                    id: format!("LEGACY-DEC-{seq:03}"),
                    title,
                    date,
                    source_file: source_file.to_string(),
                    line: start_line,
                    decision,
                    tradeoff_why,
                    caveats,
                    enforced_by,
                    body_excerpt,
                    full_body,
                });
            }
            continue;
        }
        idx += 1;
    }
    out
}

fn strip_yaml_quotes(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim().to_string()
    } else {
        t.to_string()
    }
}

/// Parse a legacy Markdown ADR file with optional leading YAML frontmatter (`--- ... ---`),
/// extracting `date:`, fallback `title:`, bounded `body_excerpt`, and full body text for search.
fn parse_legacy_adr_md(fname: &str, raw: &str, source_file: &str) -> LegacyDecision {
    let lines: Vec<&str> = raw.lines().collect();
    let mut fm_title = String::new();
    let mut fm_date = String::new();
    let mut body_start = 0usize;

    if lines.first().is_some_and(|l| l.trim() == "---") {
        let mut end_idx = None;
        for (i, ln) in lines.iter().enumerate().skip(1) {
            let t = ln.trim();
            if t == "---" || t == "..." {
                end_idx = Some(i);
                break;
            }
            if let Some(rest) = t.strip_prefix("title:") {
                fm_title = strip_yaml_quotes(rest);
            } else if let Some(rest) = t.strip_prefix("date:") {
                fm_date = strip_yaml_quotes(rest);
            }
        }
        if let Some(e) = end_idx {
            body_start = e + 1;
        }
    }

    let body_lines = &lines[body_start..];
    let heading_title = body_lines
        .iter()
        .find_map(|ln| ln.trim().strip_prefix("# ").map(|s| s.trim().to_string()));
    let stem = fname.strip_suffix(".md").unwrap_or(fname).to_string();
    let title = heading_title
        .filter(|s| !s.is_empty())
        .or_else(|| (!fm_title.is_empty()).then_some(fm_title))
        .unwrap_or_else(|| stem.clone());

    let non_heading: Vec<&str> = body_lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let body_excerpt: String = non_heading
        .iter()
        .take(8)
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(400)
        .collect();
    let full_body = body_lines.join("\n");

    LegacyDecision {
        id: stem,
        title,
        date: fm_date,
        source_file: source_file.to_string(),
        line: body_start + 1,
        decision: String::new(),
        tradeoff_why: String::new(),
        caveats: String::new(),
        enforced_by: String::new(),
        body_excerpt,
        full_body,
    }
}

/// Read-only supplemental legacy decision discovery (`docs/DECISIONS.md`, `docs/20-decisions/ADR-*.md`, `docs/ADR-*.md`).
pub fn load_legacy_decisions_for_repo(root: &RepoRoot) -> Vec<LegacyDecision> {
    let mut out = Vec::new();
    if let Ok(Some(raw)) =
        read_rel_file_nofollow(root, &["docs", "DECISIONS.md"], MAX_SOURCE_BYTES)
    {
        let label = root
            .canon_path
            .join("docs/DECISIONS.md")
            .display()
            .to_string();
        out.extend(parse_decisions_md_str(&raw, &label));
    }

    for dir_comps in [&["docs", "20-decisions"][..], &["docs"][..]] {
        let files = read_rel_subdir_files_nofollow(
            root,
            dir_comps,
            |name| {
                let up = name.to_ascii_uppercase();
                up.starts_with("ADR-") && up.ends_with(".MD")
            },
            MAX_SOURCE_BYTES,
        );
        for (name, raw) in files {
            let label = root
                .canon_path
                .join(dir_comps.join("/"))
                .join(&name)
                .display()
                .to_string();
            out.push(parse_legacy_adr_md(&name, &raw, &label));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_wildcard_resolution_matches_symptom_lookup_rules() {
        assert!(alert_wildcard_matches("unit:*", "unit:netlog"));
        assert!(!alert_wildcard_matches("unit:*", "unit:netlog:oom"));
        assert!(alert_wildcard_matches("unit:*:oom", "unit:netlog:oom"));
        assert!(!alert_wildcard_matches("unit:*", "unit:"));
        assert!(alert_wildcard_matches("proxy:tcp:*", "proxy:tcp:edge-a"));

        let entries = vec![
            AlertEntry {
                key: "unit:*".into(),
                source: "s".into(),
                mode: "auto".into(),
                summary: "".into(),
                verify_cmd: "".into(),
                fix: "".into(),
                guard_file: "".into(),
                guard_symbol: "".into(),
            },
            AlertEntry {
                key: "unit:*:oom".into(),
                source: "s".into(),
                mode: "auto".into(),
                summary: "".into(),
                verify_cmd: "".into(),
                fix: "".into(),
                guard_file: "".into(),
                guard_symbol: "".into(),
            },
            AlertEntry {
                key: "unit:netlog:oom".into(),
                source: "s".into(),
                mode: "manual".into(),
                summary: "".into(),
                verify_cmd: "".into(),
                fix: "".into(),
                guard_file: "".into(),
                guard_symbol: "".into(),
            },
        ];

        let (e1, exact1) = resolve_alert_entry(&entries, "unit:netlog").unwrap();
        assert_eq!(e1.key, "unit:*");
        assert!(!exact1);

        let (e2, exact2) = resolve_alert_entry(&entries, "unit:foo:oom").unwrap();
        assert_eq!(e2.key, "unit:*:oom");
        assert!(!exact2);

        let (e3, exact3) = resolve_alert_entry(&entries, "unit:netlog:oom").unwrap();
        assert_eq!(e3.key, "unit:netlog:oom");
        assert!(exact3);

        // Literal wildcard query matches exact entry only
        let (e4, exact4) = resolve_alert_entry(&entries, "unit:*").unwrap();
        assert_eq!(e4.key, "unit:*");
        assert!(exact4);
        assert!(resolve_alert_entry(&entries, "unit:*:missing").is_none());
    }

    #[test]
    fn legacy_frontmatter_extracts_date_title_and_full_body() {
        let md = "---\ntitle: \"ADR-0039: Central Ops\"\ndate: 2026-12-11\nstatus: accepted\n---\n\n# ADR-0039: Central Ops\n\nLine 1\nLine 2\nLine 3\nLine 4\nLine 5\nLine 6\nLine 7\nLine 8\nLine 9 mentions netlogd deeply.\n";
        let leg = parse_legacy_adr_md("ADR-0039-central-ops.md", md, "/repo/docs/20-decisions/ADR-0039-central-ops.md");
        assert_eq!(leg.date, "2026-12-11");
        assert_eq!(leg.title, "ADR-0039: Central Ops");
        assert!(!leg.body_excerpt.contains("status: accepted"));
        assert!(leg.full_body.contains("netlogd"));
    }
}
