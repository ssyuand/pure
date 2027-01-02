//! Canonical ADR schema v1.0 types, strict fail-closed validation, and deterministic JSON I/O.

use crate::hygiene;
use pure_common::json::{JsonValue, parse_strict, push_json_str};
use pure_common::time::parse_iso_date_days;
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA_VERSION: &str = "1.0";

pub const VALID_STATUSES: [&str; 4] = ["proposed", "accepted", "superseded", "deprecated"];

pub const REQUIRED_FIELDS: [&str; 18] = [
    "schema_version",
    "id",
    "slug",
    "title",
    "status",
    "date",
    "owner",
    "symptoms",
    "proactive",
    "context",
    "decision",
    "alternatives_rejected",
    "tradeoff_why",
    "positive_effect",
    "caveats",
    "enforced_by",
    "rollback",
    "evidence",
];

pub const OPTIONAL_FIELDS: [&str; 3] = ["paths", "supersedes", "superseded_by"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymptomEntry {
    pub id: String,
    pub summary: String,
    pub symptom_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedAlternative {
    pub option: String,
    pub why_rejected: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdrRecord {
    pub schema_version: String,
    pub id: String,
    pub slug: String,
    pub title: String,
    pub status: String,
    pub date: String,
    pub owner: String,
    pub symptoms: Vec<SymptomEntry>,
    pub proactive: bool,
    pub paths: Vec<String>,
    pub context: String,
    pub decision: String,
    pub alternatives_rejected: Vec<RejectedAlternative>,
    pub tradeoff_why: String,
    pub positive_effect: String,
    pub caveats: Vec<String>,
    pub enforced_by: Vec<String>,
    pub rollback: String,
    pub evidence: Vec<String>,
    pub supersedes: Option<String>,
    pub superseded_by: Option<String>,
}

/// Parse `"ADR-0001"`..`"ADR-9999"` and return its positive numeric ID (`1..=9999`).
pub fn parse_adr_id_num(id: &str) -> Option<u32> {
    let rest = id.strip_prefix("ADR-")?;
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = rest.parse().ok()?;
    if (1..=9999).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// Validate kebab-case slug (`3..=64` ASCII chars, `[a-z0-9-]`, no leading/trailing/double `-`).
pub fn is_valid_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    if !(3..=64).contains(&b.len()) {
        return false;
    }
    if !b[0].is_ascii_lowercase() && !b[0].is_ascii_digit() {
        return false;
    }
    if !b[b.len() - 1].is_ascii_lowercase() && !b[b.len() - 1].is_ascii_digit() {
        return false;
    }
    let mut prev_dash = false;
    for &ch in b {
        if ch == b'-' {
            if prev_dash {
                return false;
            }
            prev_dash = true;
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            prev_dash = false;
        } else {
            return false;
        }
    }
    true
}

/// Validate symptom identifier (`2..=120` ASCII chars, `[A-Za-z0-9._:/-*]`).
/// Supports full-segment `:`-delimited wildcards (e.g. `unit:*`, `unit:*:oom`, `proxy:tcp:*`)
/// while rejecting bare `*`, `*:*`, `**`, partial-segment wildcards like `unit*`, or empty segments.
pub fn is_valid_symptom_id(id: &str) -> bool {
    let b = id.as_bytes();
    if !(2..=120).contains(&b.len()) {
        return false;
    }
    if id.contains("**") {
        return false;
    }
    let mut has_literal_alnum_seg = false;
    for seg in id.split(':') {
        if seg.is_empty() {
            return false;
        }
        if seg == "*" {
            continue;
        }
        if seg.contains('*') {
            return false;
        }
        let sb = seg.as_bytes();
        if !sb[0].is_ascii_alphanumeric() {
            return false;
        }
        if !sb
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
        {
            return false;
        }
        has_literal_alnum_seg = true;
    }
    has_literal_alnum_seg
}

/// Validate strict ISO date `YYYY-MM-DD` (calendar-valid and year in `1970..=2100`).
pub fn is_valid_iso_date(date: &str) -> bool {
    if parse_iso_date_days(date).is_none() {
        return false;
    }
    let Ok(year) = date[..4].parse::<u32>() else {
        return false;
    };
    (1970..=2100).contains(&year)
}

/// Validate and normalize a clean relative path prefix or glob for `paths[]`.
/// Rejects absolute paths, `~`, backslashes, control chars, `..` / `.` segments, empty segments, and secrets.
/// Trailing `/` is stripped for deduplication normalization.
pub fn validate_relative_path_pattern(raw: &str) -> Result<String, String> {
    if raw != raw.trim() {
        return Err("path must not have leading or trailing whitespace".to_string());
    }
    let s = raw.trim();
    if s.is_empty() || s.chars().count() > 200 {
        return Err("path length must be in 1..=200".to_string());
    }
    if s.chars().any(char::is_control) {
        return Err("path must not contain control characters".to_string());
    }
    if s.contains('\\') {
        return Err("path must use forward slashes ('/'), not backslashes".to_string());
    }
    if s.starts_with('/') || s.starts_with('~') {
        return Err("path must be repo-relative (no leading '/' or '~')".to_string());
    }
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err("path must not contain a drive prefix".to_string());
    }
    let trimmed_trail = s.strip_suffix('/').unwrap_or(s);
    if trimmed_trail.is_empty() {
        return Err("path must not be bare root '/'".to_string());
    }
    for seg in trimmed_trail.split('/') {
        if seg.is_empty() {
            return Err("path must not contain empty segments ('//')".to_string());
        }
        if seg == "." || seg == ".." {
            return Err(format!("path traversal segment '{seg}' is forbidden"));
        }
    }
    let leaks = hygiene::scan_text(s);
    if !leaks.is_empty() {
        return Err(format!("path violates hygiene ({})", leaks.join(", ")));
    }
    Ok(trimmed_trail.to_string())
}

fn check_hygiene(field: &str, text: &str, errs: &mut Vec<String>) {
    let hits = hygiene::scan_text(text);
    if !hits.is_empty() {
        errs.push(format!("{field}: hygiene violation ({})", hits.join(", ")));
    }
}

fn check_control_chars(field: &str, val: &str, allow_newline: bool, errs: &mut Vec<String>) {
    for ch in val.chars() {
        let disallowed = if allow_newline {
            ch.is_control() && ch != '\n'
        } else {
            ch.is_control()
        };
        if disallowed {
            errs.push(format!(
                "{field}: contains disallowed control character (U+{:04X})",
                ch as u32
            ));
            return;
        }
    }
}

fn check_single_line_field(
    field: &str,
    val: &str,
    min_chars: usize,
    max_chars: Option<usize>,
    forbid_edge_ws: bool,
    errs: &mut Vec<String>,
) {
    check_control_chars(field, val, false, errs);
    if forbid_edge_ws && val != val.trim() {
        errs.push(format!(
            "{field}: must not have leading or trailing whitespace"
        ));
    }
    let raw_len = val.chars().count();
    let trim_len = val.trim().chars().count();
    if trim_len < min_chars {
        errs.push(format!("{field}: length {trim_len} < minimum {min_chars}"));
    }
    if let Some(mx) = max_chars
        && raw_len > mx
    {
        errs.push(format!("{field}: length {raw_len} > maximum {mx}"));
    }
    check_hygiene(field, val, errs);
}

fn check_multiline_field(
    field: &str,
    val: &str,
    min_chars: usize,
    max_chars: Option<usize>,
    errs: &mut Vec<String>,
) {
    check_control_chars(field, val, true, errs);
    let raw_len = val.chars().count();
    let trim_len = val.trim().chars().count();
    if trim_len < min_chars {
        errs.push(format!("{field}: length {trim_len} < minimum {min_chars}"));
    }
    if let Some(mx) = max_chars
        && raw_len > mx
    {
        errs.push(format!("{field}: length {raw_len} > maximum {mx}"));
    }
    check_hygiene(field, val, errs);
}

/// Detect POLICY-ONLY variants (including backticked, underscore, or spaced forms).
fn looks_like_policy_only(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches('`').trim();
    let upper = cleaned.to_ascii_uppercase();
    upper.starts_with("POLICY-ONLY")
        || upper.starts_with("POLICY_ONLY")
        || upper.starts_with("POLICY ONLY")
}

impl AdrRecord {
    pub fn canonical_filename(&self) -> String {
        format!("{}-{}.json", self.id, self.slug)
    }

    pub fn markdown_filename(&self) -> String {
        format!("{}-{}.md", self.id, self.slug)
    }

    pub fn validate(&self, expected_filename: Option<&str>) -> Vec<String> {
        self.validate_internal(expected_filename, true)
    }

    /// Pre-validate user-supplied fields before assigning the monotonic ID (skips ID self-ref check).
    pub fn validate_draft(&self) -> Vec<String> {
        self.validate_internal(None, false)
    }

    fn validate_internal(
        &self,
        expected_filename: Option<&str>,
        check_id_identity: bool,
    ) -> Vec<String> {
        let mut errs = Vec::new();

        if self.schema_version != SCHEMA_VERSION {
            errs.push(format!(
                "schema_version: expected '{SCHEMA_VERSION}', got '{}'",
                self.schema_version
            ));
        }

        if check_id_identity && parse_adr_id_num(&self.id).is_none() {
            errs.push(format!(
                "id: invalid ADR ID '{}' (expected ADR-0001..ADR-9999)",
                self.id
            ));
        }

        if !is_valid_slug(&self.slug) {
            errs.push(format!(
                "slug: invalid kebab-case slug '{}' (3..=64 chars, [a-z0-9-])",
                self.slug
            ));
        }

        if let Some(fname) = expected_filename {
            let expected = self.canonical_filename();
            if fname != expected {
                errs.push(format!(
                    "filename mismatch: file '{fname}' does not match expected '{expected}'"
                ));
            }
        }

        check_single_line_field("title", &self.title, 8, Some(140), true, &mut errs);

        if !VALID_STATUSES.contains(&self.status.as_str()) {
            errs.push(format!(
                "status: invalid status '{}' (expected one of: {})",
                self.status,
                VALID_STATUSES.join(", ")
            ));
        }

        if !is_valid_iso_date(&self.date) {
            errs.push(format!(
                "date: invalid ISO calendar date '{}' (expected YYYY-MM-DD)",
                self.date
            ));
        }

        check_single_line_field("owner", &self.owner, 2, Some(40), true, &mut errs);

        if !self.proactive && self.symptoms.is_empty() {
            errs.push(
                "symptoms: must have >= 1 entry when proactive is false (set proactive=true only for proactive ADRs)"
                    .to_string(),
            );
        }

        let mut seen_sym = BTreeSet::new();
        for (idx, sym) in self.symptoms.iter().enumerate() {
            if !is_valid_symptom_id(&sym.id) {
                errs.push(format!(
                    "symptoms[{idx}].id: invalid id '{}' (2..=120 chars, [A-Za-z0-9._:/-], full-segment '*' only)",
                    sym.id
                ));
            } else if !seen_sym.insert(sym.id.to_ascii_lowercase()) {
                errs.push(format!(
                    "symptoms[{idx}].id: duplicate symptom id '{}'",
                    sym.id
                ));
            }
            check_hygiene(&format!("symptoms[{idx}].id"), &sym.id, &mut errs);
            check_single_line_field(
                &format!("symptoms[{idx}].summary"),
                &sym.summary,
                4,
                Some(240),
                false,
                &mut errs,
            );
            if let Some(ref sref) = sym.symptom_ref {
                let fld = format!("symptoms[{idx}].symptom_ref");
                check_single_line_field(&fld, sref, 2, Some(140), true, &mut errs);
                if let Some(after) = sref.strip_prefix("alert:") {
                    if after.is_empty() || after != after.trim() {
                        errs.push(format!(
                            "{fld}: 'alert:' prefix requires non-empty alert key with no edge whitespace"
                        ));
                    }
                } else if let Some(after) = sref.strip_prefix("symptom:") {
                    if after.is_empty() || after != after.trim() {
                        errs.push(format!(
                            "{fld}: 'symptom:' prefix requires non-empty token with no edge whitespace"
                        ));
                    }
                } else {
                    errs.push(format!(
                        "{fld}: must start with 'alert:' or 'symptom:' (unknown scheme)"
                    ));
                }
            }
        }

        let mut seen_paths = BTreeSet::new();
        for (idx, p) in self.paths.iter().enumerate() {
            match validate_relative_path_pattern(p) {
                Ok(norm) => {
                    if !seen_paths.insert(norm) {
                        errs.push(format!("paths[{idx}]: duplicate path '{p}'"));
                    }
                }
                Err(e) => errs.push(format!("paths[{idx}]: {e}")),
            }
        }

        check_multiline_field("context", &self.context, 20, None, &mut errs);
        check_multiline_field("decision", &self.decision, 20, None, &mut errs);

        if self.alternatives_rejected.is_empty() {
            errs.push("alternatives_rejected: must contain >= 1 rejected alternative".to_string());
        }
        for (idx, alt) in self.alternatives_rejected.iter().enumerate() {
            check_single_line_field(
                &format!("alternatives_rejected[{idx}].option"),
                &alt.option,
                3,
                Some(180),
                false,
                &mut errs,
            );
            check_multiline_field(
                &format!("alternatives_rejected[{idx}].why_rejected"),
                &alt.why_rejected,
                10,
                Some(400),
                &mut errs,
            );
        }

        check_multiline_field("tradeoff_why", &self.tradeoff_why, 20, None, &mut errs);
        check_multiline_field("positive_effect", &self.positive_effect, 15, None, &mut errs);

        if self.caveats.is_empty() {
            errs.push("caveats: must contain >= 1 caveat".to_string());
        }
        let mut seen_cav = BTreeSet::new();
        for (idx, cav) in self.caveats.iter().enumerate() {
            check_single_line_field(&format!("caveats[{idx}]"), cav, 10, None, false, &mut errs);
            if !seen_cav.insert(cav.trim().to_string()) {
                errs.push(format!("caveats[{idx}]: duplicate caveat"));
            }
        }

        if self.enforced_by.is_empty() {
            errs.push("enforced_by: must contain >= 1 guard or 'POLICY-ONLY: <reason>'".to_string());
        }
        let mut seen_enf = BTreeSet::new();
        for (idx, enf) in self.enforced_by.iter().enumerate() {
            check_single_line_field(
                &format!("enforced_by[{idx}]"),
                enf,
                4,
                None,
                false,
                &mut errs,
            );
            let trimmed = enf.trim();
            if !seen_enf.insert(trimmed.to_string()) {
                errs.push(format!("enforced_by[{idx}]: duplicate entry"));
            }
            if looks_like_policy_only(trimmed) {
                match trimmed.strip_prefix("POLICY-ONLY:") {
                    Some(rest) => {
                        let non_ws = rest.chars().filter(|c| !c.is_whitespace()).count();
                        if non_ws < 8 {
                            errs.push(format!(
                                "enforced_by[{idx}]: POLICY-ONLY requires concrete reason (>= 8 non-ws chars)"
                            ));
                        }
                    }
                    None => errs.push(format!(
                        "enforced_by[{idx}]: POLICY-ONLY entry must use exact prefix 'POLICY-ONLY: <reason>'"
                    )),
                }
            }
        }

        check_multiline_field("rollback", &self.rollback, 15, None, &mut errs);

        if self.evidence.is_empty() {
            errs.push("evidence: must contain >= 1 verification/commit reference".to_string());
        }
        let mut seen_ev = BTreeSet::new();
        for (idx, ev) in self.evidence.iter().enumerate() {
            check_single_line_field(&format!("evidence[{idx}]"), ev, 4, None, false, &mut errs);
            if !seen_ev.insert(ev.trim().to_string()) {
                errs.push(format!("evidence[{idx}]: duplicate entry"));
            }
        }

        if let Some(ref sup) = self.supersedes {
            if parse_adr_id_num(sup).is_none() {
                errs.push(format!("supersedes: invalid ADR ID '{sup}'"));
            } else if check_id_identity && sup == &self.id {
                errs.push(format!("supersedes: self-reference '{sup}' is forbidden"));
            }
        }

        if let Some(ref sby) = self.superseded_by {
            if parse_adr_id_num(sby).is_none() {
                errs.push(format!("superseded_by: invalid ADR ID '{sby}'"));
            } else if check_id_identity && sby == &self.id {
                errs.push(format!("superseded_by: self-reference '{sby}' is forbidden"));
            }
        }

        if self.status == "superseded" && self.superseded_by.is_none() {
            errs.push(
                "superseded_by: required non-null ADR ID when status is 'superseded'".to_string(),
            );
        }
        if self.status != "superseded" && self.superseded_by.is_some() {
            errs.push(format!(
                "superseded_by: must be null when status is '{}' (set status='superseded' if superseded)",
                self.status
            ));
        }

        errs
    }

    /// Strict fail-closed parse: rejects duplicate JSON keys at any depth AND checks raw JSON bytes for hygiene leaks.
    pub fn from_json_str(raw: &str, expected_filename: Option<&str>) -> Result<Self, Vec<String>> {
        let mut pre_errs = Vec::new();
        let raw_leaks = hygiene::scan_text(raw);
        if !raw_leaks.is_empty() {
            pre_errs.push(format!(
                "raw json hygiene violation ({})",
                raw_leaks.join(", ")
            ));
        }
        let val = match parse_strict(raw) {
            Ok(v) => v,
            Err(e) => {
                pre_errs.push(format!("invalid JSON: {e}"));
                return Err(pre_errs);
            }
        };
        match Self::from_json_value(&val, expected_filename) {
            Ok(rec) => {
                if pre_errs.is_empty() {
                    Ok(rec)
                } else {
                    Err(pre_errs)
                }
            }
            Err(mut val_errs) => {
                pre_errs.append(&mut val_errs);
                Err(pre_errs)
            }
        }
    }

    pub fn from_json_value(
        val: &JsonValue,
        expected_filename: Option<&str>,
    ) -> Result<Self, Vec<String>> {
        let Some(obj) = val.as_object() else {
            return Err(vec!["root JSON value must be an object".to_string()]);
        };

        let mut errs = Vec::new();

        for k in obj.keys() {
            if !REQUIRED_FIELDS.contains(&k.as_str()) && !OPTIONAL_FIELDS.contains(&k.as_str()) {
                errs.push(format!("unknown field '{k}' (additionalProperties is false)"));
            }
        }

        let req_str =
            |obj: &BTreeMap<String, JsonValue>, key: &str, errs: &mut Vec<String>| -> String {
                match obj.get(key) {
                    Some(JsonValue::String(s)) => s.clone(),
                    Some(_) => {
                        errs.push(format!("{key}: expected string"));
                        String::new()
                    }
                    None => {
                        errs.push(format!("{key}: missing required field"));
                        String::new()
                    }
                }
            };

        let req_str_arr = |obj: &BTreeMap<String, JsonValue>,
                           key: &str,
                           errs: &mut Vec<String>|
         -> Vec<String> {
            match obj.get(key) {
                Some(JsonValue::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for (idx, it) in items.iter().enumerate() {
                        if let Some(s) = it.as_str() {
                            out.push(s.to_string());
                        } else {
                            errs.push(format!("{key}[{idx}]: expected string"));
                        }
                    }
                    out
                }
                Some(_) => {
                    errs.push(format!("{key}: expected array of strings"));
                    Vec::new()
                }
                None => {
                    errs.push(format!("{key}: missing required field"));
                    Vec::new()
                }
            }
        };

        let opt_str = |obj: &BTreeMap<String, JsonValue>,
                       key: &str,
                       errs: &mut Vec<String>|
         -> Option<String> {
            match obj.get(key) {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) => Some(s.clone()),
                Some(_) => {
                    errs.push(format!("{key}: expected string or null"));
                    None
                }
            }
        };

        let schema_version = req_str(obj, "schema_version", &mut errs);
        let id = req_str(obj, "id", &mut errs);
        let slug = req_str(obj, "slug", &mut errs);
        let title = req_str(obj, "title", &mut errs);
        let status = req_str(obj, "status", &mut errs);
        let date = req_str(obj, "date", &mut errs);
        let owner = req_str(obj, "owner", &mut errs);

        let proactive = match obj.get("proactive") {
            Some(JsonValue::Bool(b)) => *b,
            Some(_) => {
                errs.push("proactive: expected boolean".to_string());
                false
            }
            None => {
                errs.push("proactive: missing required field".to_string());
                false
            }
        };

        let mut symptoms = Vec::new();
        match obj.get("symptoms") {
            Some(JsonValue::Array(arr)) => {
                for (idx, item) in arr.iter().enumerate() {
                    let Some(m) = item.as_object() else {
                        errs.push(format!("symptoms[{idx}]: expected object"));
                        continue;
                    };
                    for k in m.keys() {
                        if !matches!(k.as_str(), "id" | "summary" | "symptom_ref") {
                            errs.push(format!("symptoms[{idx}]: unknown field '{k}'"));
                        }
                    }
                    let sid = req_str(m, "id", &mut errs);
                    let summary = req_str(m, "summary", &mut errs);
                    let symptom_ref = opt_str(m, "symptom_ref", &mut errs);
                    symptoms.push(SymptomEntry {
                        id: sid,
                        summary,
                        symptom_ref,
                    });
                }
            }
            Some(_) => errs.push("symptoms: expected array of objects".to_string()),
            None => errs.push("symptoms: missing required field".to_string()),
        }

        let mut paths = Vec::new();
        match obj.get("paths") {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Array(arr)) => {
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(s) = item.as_str() {
                        paths.push(s.to_string());
                    } else {
                        errs.push(format!("paths[{idx}]: expected string"));
                    }
                }
            }
            Some(_) => errs.push("paths: expected array of strings or null".to_string()),
        }

        let context = req_str(obj, "context", &mut errs);
        let decision = req_str(obj, "decision", &mut errs);

        let mut alternatives_rejected = Vec::new();
        match obj.get("alternatives_rejected") {
            Some(JsonValue::Array(arr)) => {
                for (idx, item) in arr.iter().enumerate() {
                    let Some(m) = item.as_object() else {
                        errs.push(format!("alternatives_rejected[{idx}]: expected object"));
                        continue;
                    };
                    for k in m.keys() {
                        if !matches!(k.as_str(), "option" | "why_rejected") {
                            errs.push(format!("alternatives_rejected[{idx}]: unknown field '{k}'"));
                        }
                    }
                    let option = req_str(m, "option", &mut errs);
                    let why_rejected = req_str(m, "why_rejected", &mut errs);
                    alternatives_rejected.push(RejectedAlternative {
                        option,
                        why_rejected,
                    });
                }
            }
            Some(_) => errs.push("alternatives_rejected: expected array of objects".to_string()),
            None => errs.push("alternatives_rejected: missing required field".to_string()),
        }

        let tradeoff_why = req_str(obj, "tradeoff_why", &mut errs);
        let positive_effect = req_str(obj, "positive_effect", &mut errs);
        let caveats = req_str_arr(obj, "caveats", &mut errs);
        let enforced_by = req_str_arr(obj, "enforced_by", &mut errs);
        let rollback = req_str(obj, "rollback", &mut errs);
        let evidence = req_str_arr(obj, "evidence", &mut errs);
        let supersedes = opt_str(obj, "supersedes", &mut errs);
        let superseded_by = opt_str(obj, "superseded_by", &mut errs);

        if !errs.is_empty() {
            return Err(errs);
        }

        let rec = Self {
            schema_version,
            id,
            slug,
            title,
            status,
            date,
            owner,
            symptoms,
            proactive,
            paths,
            context,
            decision,
            alternatives_rejected,
            tradeoff_why,
            positive_effect,
            caveats,
            enforced_by,
            rollback,
            evidence,
            supersedes,
            superseded_by,
        };

        let val_errs = rec.validate(expected_filename);
        if !val_errs.is_empty() {
            return Err(val_errs);
        }
        Ok(rec)
    }

    /// Deterministically serialize `AdrRecord` to pretty-printed RFC 8259 JSON in canonical field order.
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("{\n");

        push_kv_str(&mut out, "schema_version", &self.schema_version, true);
        push_kv_str(&mut out, "id", &self.id, true);
        push_kv_str(&mut out, "slug", &self.slug, true);
        push_kv_str(&mut out, "title", &self.title, true);
        push_kv_str(&mut out, "status", &self.status, true);
        push_kv_str(&mut out, "date", &self.date, true);
        push_kv_str(&mut out, "owner", &self.owner, true);

        out.push_str("  \"proactive\": ");
        out.push_str(if self.proactive { "true" } else { "false" });
        out.push_str(",\n");

        out.push_str("  \"symptoms\": ");
        if self.symptoms.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for (idx, s) in self.symptoms.iter().enumerate() {
                out.push_str("    {\n");
                out.push_str("      \"id\": ");
                push_json_str(&mut out, &s.id);
                out.push_str(",\n");
                out.push_str("      \"summary\": ");
                push_json_str(&mut out, &s.summary);
                if let Some(ref sref) = s.symptom_ref {
                    out.push_str(",\n      \"symptom_ref\": ");
                    push_json_str(&mut out, sref);
                }
                out.push_str("\n    }");
                if idx + 1 < self.symptoms.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("  ],\n");
        }

        if !self.paths.is_empty() {
            push_kv_str_arr(&mut out, "paths", &self.paths, true);
        }

        push_kv_str(&mut out, "context", &self.context, true);
        push_kv_str(&mut out, "decision", &self.decision, true);

        out.push_str("  \"alternatives_rejected\": [\n");
        for (idx, a) in self.alternatives_rejected.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"option\": ");
            push_json_str(&mut out, &a.option);
            out.push_str(",\n      \"why_rejected\": ");
            push_json_str(&mut out, &a.why_rejected);
            out.push_str("\n    }");
            if idx + 1 < self.alternatives_rejected.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");

        push_kv_str(&mut out, "tradeoff_why", &self.tradeoff_why, true);
        push_kv_str(&mut out, "positive_effect", &self.positive_effect, true);
        push_kv_str_arr(&mut out, "caveats", &self.caveats, true);
        push_kv_str_arr(&mut out, "enforced_by", &self.enforced_by, true);
        push_kv_str(&mut out, "rollback", &self.rollback, true);
        push_kv_str_arr(&mut out, "evidence", &self.evidence, true);

        push_kv_opt_str(&mut out, "supersedes", self.supersedes.as_deref(), true);
        push_kv_opt_str(&mut out, "superseded_by", self.superseded_by.as_deref(), false);

        out.push_str("}\n");
        out
    }
}

fn push_kv_str(out: &mut String, key: &str, val: &str, comma: bool) {
    out.push_str("  ");
    push_json_str(out, key);
    out.push_str(": ");
    push_json_str(out, val);
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn push_kv_opt_str(out: &mut String, key: &str, val: Option<&str>, comma: bool) {
    out.push_str("  ");
    push_json_str(out, key);
    out.push_str(": ");
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn push_kv_str_arr(out: &mut String, key: &str, vals: &[String], comma: bool) {
    out.push_str("  ");
    push_json_str(out, key);
    out.push_str(": ");
    if vals.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, s) in vals.iter().enumerate() {
            out.push_str("    ");
            push_json_str(out, s);
            if idx + 1 < vals.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]");
    }
    if comma {
        out.push(',');
    }
    out.push('\n');
}

/// Validate `coo/specs/adr-schema.v1.json` text stays strict valid JSON and in exact sync with compiled schema constants.
pub fn validate_schema_spec_json(raw: &str, label: &str) -> Result<(), Vec<String>> {
    let val = parse_strict(raw).map_err(|e| vec![format!("parse {label}: {e}")])?;
    let Some(obj) = val.as_object() else {
        return Err(vec![format!("{label}: root must be object")]);
    };

    let mut errs = Vec::new();
    match obj.get("schema_version").and_then(JsonValue::as_str) {
        Some(v) if v == SCHEMA_VERSION => {}
        other => errs.push(format!(
            "spec schema_version mismatch: expected '{SCHEMA_VERSION}', got {other:?}"
        )),
    }

    if obj.get("additionalProperties") != Some(&JsonValue::Bool(false)) {
        errs.push("spec root must declare additionalProperties: false".to_string());
    }

    match obj.get("statuses").and_then(JsonValue::as_array) {
        Some(arr) => {
            let got: Vec<&str> = arr.iter().filter_map(JsonValue::as_str).collect();
            if got != VALID_STATUSES {
                errs.push(format!(
                    "spec statuses mismatch: expected {VALID_STATUSES:?}, got {got:?}"
                ));
            }
        }
        None => errs.push("spec missing 'statuses' array".to_string()),
    }

    match obj.get("required").and_then(JsonValue::as_array) {
        Some(arr) => {
            let got: BTreeSet<&str> = arr.iter().filter_map(JsonValue::as_str).collect();
            let want: BTreeSet<&str> = REQUIRED_FIELDS.iter().copied().collect();
            if got != want {
                errs.push(format!(
                    "spec required fields drift: expected {want:?}, got {got:?}"
                ));
            }
        }
        None => errs.push("spec missing 'required' array".to_string()),
    }

    match obj.get("properties").and_then(JsonValue::as_object) {
        Some(props) => {
            let got_keys: BTreeSet<&str> = props.keys().map(String::as_str).collect();
            let want_keys: BTreeSet<&str> = REQUIRED_FIELDS
                .iter()
                .chain(OPTIONAL_FIELDS.iter())
                .copied()
                .collect();
            if got_keys != want_keys {
                errs.push(format!(
                    "spec properties key-set drift: expected {want_keys:?}, got {got_keys:?}"
                ));
            }
            if props
                .get("schema_version")
                .and_then(JsonValue::as_object)
                .and_then(|m| m.get("const"))
                .and_then(JsonValue::as_str)
                != Some(SCHEMA_VERSION)
            {
                errs.push(format!(
                    "spec properties.schema_version.const must equal '{SCHEMA_VERSION}'"
                ));
            }
            let prop_statuses: Vec<&str> = props
                .get("status")
                .and_then(JsonValue::as_object)
                .and_then(|m| m.get("enum"))
                .and_then(JsonValue::as_array)
                .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
                .unwrap_or_default();
            if prop_statuses != VALID_STATUSES {
                errs.push(format!(
                    "spec properties.status.enum mismatch: expected {VALID_STATUSES:?}, got {prop_statuses:?}"
                ));
            }
            for nested in ["symptoms", "alternatives_rejected"] {
                let items_ap = props
                    .get(nested)
                    .and_then(JsonValue::as_object)
                    .and_then(|m| m.get("items"))
                    .and_then(JsonValue::as_object)
                    .and_then(|m| m.get("additionalProperties"));
                if items_ap != Some(&JsonValue::Bool(false)) {
                    errs.push(format!(
                        "spec properties.{nested}.items must declare additionalProperties: false"
                    ));
                }
            }
        }
        None => errs.push("spec missing 'properties' object".to_string()),
    }

    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}
