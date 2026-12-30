//! Shared out-of-git alert waiver loader and matcher (fail-open).
//! Zero hardcoded hostnames, IPs, paths, or credentials.

use crate::json::{self, JsonValue};
use crate::time::{now_ts, parse_iso_date_days};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Optional out-of-git alert waiver entry loaded from `~/.config/pure/alert-waivers.json`
/// (or `PURE_ALERT_WAIVERS_FILE`). Missing `reason` or malformed JSON fails open so real
/// alerts are never silently swallowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertWaiver {
    pub key: String,
    pub source: Option<String>,
    pub levels: Option<Vec<String>>,
    pub reason: String,
    pub expires_at: String,
    expires_days: i64,
}

const DEFAULT_WAIVER_LEVEL: &str = "warn";
/// Cap waiver lifetime so far-future dates (e.g. `2099-12-31`) cannot become de-facto permanent mutes.
pub const MAX_WAIVER_HORIZON_DAYS: i64 = 365;
/// Hard cap on `alert-waivers.json` size to avoid unbounded reads.
pub const MAX_WAIVER_FILE_BYTES: usize = 256 * 1024;

impl AlertWaiver {
    pub fn expires_days(&self) -> i64 {
        self.expires_days
    }

    pub fn is_expired(&self, today_days: i64) -> bool {
        self.expires_days < today_days
    }

    pub fn matches_level(&self, level: &str) -> bool {
        let lvl = level.trim().to_ascii_lowercase();
        match &self.levels {
            Some(list) => list.iter().any(|allowed| allowed == &lvl),
            None => lvl == DEFAULT_WAIVER_LEVEL,
        }
    }

    /// Deterministic match check using explicit `today_days` (UTC epoch days).
    pub fn matches_alert_with_today(
        &self,
        key: &str,
        source: &str,
        level: &str,
        today_days: i64,
    ) -> bool {
        self.expires_days >= today_days
            && self.key == key
            && self.source.as_deref().is_none_or(|src| src == source)
            && self.matches_level(level)
    }

    /// Returns true when this waiver is active today (UTC) and matches `(key, source, level)`.
    pub fn matches_alert(&self, key: &str, source: &str, level: &str) -> bool {
        self.matches_alert_with_today(key, source, level, today_utc_days())
    }
}

pub fn resolve_alert_waivers_path() -> Option<PathBuf> {
    if let Ok(raw) = env::var("PURE_ALERT_WAIVERS_FILE") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(PathBuf::from(trimmed));
    }
    let home = env::var("HOME").ok()?;
    Some(PathBuf::from(home).join(".config/pure/alert-waivers.json"))
}

pub fn today_utc_days() -> i64 {
    (now_ts().floor() as i64).div_euclid(86_400)
}

/// Parses a JSON array of `{"key","source"?,"levels"?,"reason","expires_at"}` waivers using today (UTC).
/// Invalid top-level JSON returns `Err` (fail-open). Individual entries missing `key`,
/// non-empty `reason`, valid ISO `expires_at` (`YYYY-MM-DD`), or exceeding `MAX_WAIVER_HORIZON_DAYS`
/// are skipped with warnings. When `levels` is omitted, only `"warn"` alerts are waived.
pub fn parse_alert_waivers_json(
    raw: &str,
    warnings: &mut Vec<String>,
) -> Result<Vec<AlertWaiver>, String> {
    parse_alert_waivers_json_with_today(raw, warnings, today_utc_days())
}

/// Deterministic variant of `parse_alert_waivers_json` taking explicit `today_days` (UTC epoch days).
pub fn parse_alert_waivers_json_with_today(
    raw: &str,
    warnings: &mut Vec<String>,
    today_days: i64,
) -> Result<Vec<AlertWaiver>, String> {
    let val = json::parse(raw).map_err(|e| format!("invalid JSON: {}", e.message))?;
    let Some(arr) = val.as_array() else {
        return Err("expected top-level JSON array".to_string());
    };
    let mut out = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            warnings.push(format!("waiver[{idx}] skipped: expected JSON object"));
            continue;
        };
        let key = obj
            .get("key")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(key) = key else {
            warnings.push(format!("waiver[{idx}] skipped: missing non-empty 'key'"));
            continue;
        };
        let reason = obj
            .get("reason")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(reason) = reason else {
            warnings.push(format!(
                "waiver[{idx}] for key='{key}' skipped: missing required non-empty 'reason'"
            ));
            continue;
        };
        let source = match obj.get("source") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            Some(_) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: 'source' must be a string"
                ));
                continue;
            }
        };
        let levels = match obj.get("levels") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Array(arr)) => {
                if arr.is_empty() {
                    warnings.push(format!(
                        "waiver[{idx}] for key='{key}' skipped: 'levels' array must not be empty"
                    ));
                    continue;
                }
                let mut parsed = Vec::with_capacity(arr.len());
                let mut bad_level = false;
                for item in arr {
                    let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                        warnings.push(format!(
                            "waiver[{idx}] for key='{key}' skipped: 'levels' entries must be non-empty strings"
                        ));
                        bad_level = true;
                        break;
                    };
                    parsed.push(s.to_ascii_lowercase());
                }
                if bad_level {
                    continue;
                }
                Some(parsed)
            }
            Some(_) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: 'levels' must be an array of strings"
                ));
                continue;
            }
        };
        let (expires_at, expires_days) = match obj.get("expires_at") {
            Some(JsonValue::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    warnings.push(format!(
                        "waiver[{idx}] for key='{key}' skipped: required 'expires_at' is empty (permanent waivers rejected)"
                    ));
                    continue;
                } else if let Some(days) = parse_iso_date_days(t) {
                    if days > today_days.saturating_add(MAX_WAIVER_HORIZON_DAYS) {
                        warnings.push(format!(
                            "waiver[{idx}] for key='{key}' skipped: expires_at '{t}' exceeds max horizon of {MAX_WAIVER_HORIZON_DAYS} days (fail-open)"
                        ));
                        continue;
                    }
                    (t.to_string(), days)
                } else {
                    warnings.push(format!(
                        "waiver[{idx}] for key='{key}' skipped: invalid expires_at '{t}' (expected YYYY-MM-DD)"
                    ));
                    continue;
                }
            }
            None | Some(JsonValue::Null) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: missing required 'expires_at' (permanent waivers rejected)"
                ));
                continue;
            }
            Some(_) => {
                warnings.push(format!(
                    "waiver[{idx}] for key='{key}' skipped: 'expires_at' must be YYYY-MM-DD string"
                ));
                continue;
            }
        };
        out.push(AlertWaiver {
            key: key.to_string(),
            source,
            levels,
            reason: reason.to_string(),
            expires_at,
            expires_days,
        });
    }
    Ok(out)
}

/// Loads waivers from `path` using hardened open (`O_NOFOLLOW | O_NONBLOCK`, `is_file()`,
/// and `MAX_WAIVER_FILE_BYTES` cap). Absent file returns empty with no warnings; read/parse
/// errors emit warnings and return empty (fail-open so real alerts are never swallowed).
pub fn load_alert_waivers_from(path: &Path) -> (Vec<AlertWaiver>, Vec<String>) {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::fs::O_NOFOLLOW | crate::fs::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return (Vec::new(), Vec::new()),
        Err(err) => {
            return (
                Vec::new(),
                vec![format!(
                    "cannot read alert-waivers {}: {err} (fail-open)",
                    path.display()
                )],
            );
        }
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            return (
                Vec::new(),
                vec![format!(
                    "cannot stat alert-waivers {}: {err} (fail-open)",
                    path.display()
                )],
            );
        }
    };
    if !meta.file_type().is_file() {
        return (
            Vec::new(),
            vec![format!(
                "refusing non-regular alert-waivers {} (fail-open)",
                path.display()
            )],
        );
    }
    let mut buf = Vec::new();
    if let Err(err) = file
        .take((MAX_WAIVER_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
    {
        return (
            Vec::new(),
            vec![format!(
                "cannot read alert-waivers {}: {err} (fail-open)",
                path.display()
            )],
        );
    }
    if buf.len() > MAX_WAIVER_FILE_BYTES {
        return (
            Vec::new(),
            vec![format!(
                "alert-waivers {} exceeds max size of {MAX_WAIVER_FILE_BYTES} bytes (fail-open)",
                path.display()
            )],
        );
    }
    let raw = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(err) => {
            return (
                Vec::new(),
                vec![format!(
                    "invalid UTF-8 in alert-waivers {}: {err} (fail-open)",
                    path.display()
                )],
            );
        }
    };
    let mut warnings = Vec::new();
    match parse_alert_waivers_json(&raw, &mut warnings) {
        Ok(waivers) => (waivers, warnings),
        Err(err) => {
            warnings.push(format!(
                "invalid alert-waivers {}: {err} (fail-open)",
                path.display()
            ));
            (Vec::new(), warnings)
        }
    }
}

pub fn load_alert_waivers() -> (Vec<AlertWaiver>, Vec<String>) {
    let Some(path) = resolve_alert_waivers_path() else {
        return (Vec::new(), Vec::new());
    };
    load_alert_waivers_from(&path)
}
