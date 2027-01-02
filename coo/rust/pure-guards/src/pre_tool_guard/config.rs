//! Fail-closed loader and validator for `~/.config/pure/protected-paths.json`
//! (or explicit `PURE_PROTECTED_PATHS_FILE`).

use crate::pre_tool_guard::paths::{
    SafeReadError, expand_tilde_str, posix_normpath, read_regular_file_bounded, realpath_posix,
};
use pure_common::fs::home_dir;
use pure_common::json::{self, JsonValue};
use pure_common::regex::Regex;
use std::env;
use std::path::{Path, PathBuf};

const MAX_PROTECTED_CONFIG_BYTES: usize = 1_048_576;

#[derive(Debug, Clone)]
pub struct ProtectedRule {
    pub paths: Vec<String>,
    pub paths_real: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub path_prefixes_real: Vec<String>,
    pub block_reads: bool,
    pub units: Vec<String>,
    pub nft_tables: Vec<String>,
    pub blocked_bash_regexes: Vec<(String, Regex)>,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct LoadedRules {
    pub rules: Vec<ProtectedRule>,
    pub config_errors: Vec<String>,
    pub regex_errors: Vec<String>,
}

fn json_reason_string(val: Option<&JsonValue>) -> String {
    match val {
        None | Some(JsonValue::Null) => "protected resource".to_string(),
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                "protected resource".to_string()
            } else {
                t.to_string()
            }
        }
        Some(JsonValue::Bool(b)) => {
            if *b {
                "True".to_string()
            } else {
                "protected resource".to_string()
            }
        }
        Some(other) => {
            let s = json::to_json_compact(other);
            let t = s.trim();
            if t.is_empty() || t == "0" || t == "[]" || t == "{}" {
                "protected resource".to_string()
            } else {
                t.to_string()
            }
        }
    }
}

/// Resolves the protected-paths config path and whether absence must fail closed.
///
/// - Explicit `PURE_PROTECTED_PATHS_FILE`: must be non-empty and exist (fail-closed on typo/empty).
/// - Default `~/.config/pure/protected-paths.json`: absent skips cleanly; broken/unreadable/malformed fails closed.
pub fn resolve_protected_paths_config() -> Result<(PathBuf, bool), String> {
    if let Ok(raw) = env::var("PURE_PROTECTED_PATHS_FILE") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("PURE_PROTECTED_PATHS_FILE is set but empty".to_string());
        }
        return Ok((PathBuf::from(trimmed), true));
    }
    Ok((
        home_dir().join(".config/pure/protected-paths.json"),
        false,
    ))
}

/// Loads protected-paths rules from explicit override path (if `Some`) or env/default config.
pub fn load_protected_rules_checked(config_path: Option<&Path>) -> LoadedRules {
    match config_path {
        Some(p) => load_protected_rules_from_path(p, false),
        None => match resolve_protected_paths_config() {
            Ok((p, required)) => load_protected_rules_from_path(&p, required),
            Err(err) => LoadedRules {
                rules: Vec::new(),
                config_errors: vec![err],
                regex_errors: Vec::new(),
            },
        },
    }
}

fn parse_path_pairs(arr: &[JsonValue]) -> (Vec<String>, Vec<String>) {
    let mut norms = Vec::new();
    let mut reals = Vec::new();
    for s in arr.iter().filter_map(JsonValue::as_str) {
        if s.trim().is_empty() {
            continue;
        }
        let expanded = expand_tilde_str(s);
        norms.push(posix_normpath(&expanded));
        reals.push(realpath_posix(&expanded));
    }
    (norms, reals)
}

/// Loads and validates `cfg_path` via `O_NONBLOCK` + `fstat` + 1 MiB cap.
/// When `required == false`, a missing file returns empty rules; every other I/O, symlink,
/// FIFO/device, oversized, JSON, schema, or regex error fails closed.
pub fn load_protected_rules_from_path(cfg_path: &Path, required: bool) -> LoadedRules {
    let mut out = LoadedRules::default();
    let disp = cfg_path.display().to_string();

    let raw_bytes = match read_regular_file_bounded(cfg_path, MAX_PROTECTED_CONFIG_BYTES) {
        Ok(b) => b,
        Err(SafeReadError::NotFound(_)) if !required => return out,
        Err(err) => {
            out.config_errors.push(err.to_string());
            return out;
        }
    };

    let raw = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(err) => {
            out.config_errors.push(format!("{disp}: invalid UTF-8: {err}"));
            return out;
        }
    };

    let data = match json::parse(&raw) {
        Ok(v) => v,
        Err(err) => {
            out.config_errors.push(format!("{disp}: {err}"));
            return out;
        }
    };

    let raw_rules: &[JsonValue] = match &data {
        JsonValue::Object(map) => match map.get("rules") {
            None => &[],
            Some(JsonValue::Array(arr)) => arr.as_slice(),
            Some(_) => {
                out.config_errors
                    .push(format!("{disp}: 'rules' must be a list"));
                return out;
            }
        },
        JsonValue::Array(arr) => arr.as_slice(),
        _ => {
            out.config_errors
                .push(format!("{disp}: root JSON value must be an object or list"));
            return out;
        }
    };

    for (idx, item) in raw_rules.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            out.config_errors
                .push(format!("{disp}: rule[{idx}] must be an object"));
            continue;
        };

        let mut item_schema_err = false;
        for field in ["paths", "path_prefixes", "units", "nft_tables"] {
            if let Some(val) = obj.get(field)
                && !matches!(val, JsonValue::Null)
            {
                let valid = val
                    .as_array()
                    .is_some_and(|arr| arr.iter().all(|x| x.as_str().is_some()));
                if !valid {
                    out.config_errors
                        .push(format!("{disp}: rule[{idx}].{field} must be a list of strings"));
                    item_schema_err = true;
                }
            }
        }
        if let Some(br_val) = obj.get("block_reads")
            && br_val.as_bool().is_none()
        {
            out.config_errors
                .push(format!("{disp}: rule[{idx}].block_reads must be a boolean"));
            item_schema_err = true;
        }

        let reason = json_reason_string(obj.get("reason"));
        let (paths, paths_real) = obj
            .get("paths")
            .and_then(JsonValue::as_array)
            .map(parse_path_pairs)
            .unwrap_or_default();
        let (path_prefixes, path_prefixes_real) = obj
            .get("path_prefixes")
            .and_then(JsonValue::as_array)
            .map(parse_path_pairs)
            .unwrap_or_default();
        let block_reads = obj.get("block_reads").and_then(JsonValue::as_bool) == Some(true);
        let units: Vec<String> = obj
            .get("units")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let nft_tables: Vec<String> = obj
            .get("nft_tables")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let mut blocked_bash_regexes: Vec<(String, Regex)> = Vec::new();
        if let Some(rx_val) = obj.get("blocked_bash_regexes")
            && !matches!(rx_val, JsonValue::Null)
        {
            let Some(rx_arr) = rx_val.as_array() else {
                out.config_errors.push(format!(
                    "{disp}: rule[{idx}].blocked_bash_regexes must be a list"
                ));
                continue;
            };
            for (rx_idx, raw_rx) in rx_arr.iter().enumerate() {
                let Some(s) = raw_rx.as_str() else {
                    out.regex_errors.push(format!(
                        "rule[{idx}].blocked_bash_regexes[{rx_idx}] ({reason}) is not a string"
                    ));
                    continue;
                };
                if s.trim().is_empty() {
                    continue;
                }
                match Regex::new(s) {
                    Ok(compiled) => blocked_bash_regexes.push((s.to_string(), compiled)),
                    Err(err) => {
                        out.regex_errors.push(format!(
                            "invalid regex in rule[{idx}] ({reason}): {err}"
                        ));
                    }
                }
            }
        }

        if !item_schema_err
            && (!paths.is_empty()
                || !path_prefixes.is_empty()
                || !units.is_empty()
                || !nft_tables.is_empty()
                || !blocked_bash_regexes.is_empty())
        {
            out.rules.push(ProtectedRule {
                paths,
                paths_real,
                path_prefixes,
                path_prefixes_real,
                block_reads,
                units,
                nft_tables,
                blocked_bash_regexes,
                reason,
            });
        }
    }

    out
}
