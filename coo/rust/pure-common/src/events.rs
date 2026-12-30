//! Shared `chief-events.jsonl` envelope, symlink-locked append helper, and FNV-1a utilities.

use crate::fs::{append_jsonl_0600, home_dir};
use crate::json::{self, JsonValue};
use crate::time::parse_iso_epoch;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CHIEF_EVENTS_DEFAULT_REL: &str = ".local/state/tmux-ai/chief-events.jsonl";
pub const CHIEF_EVENTS_CURSOR_REL: &str = ".local/state/tmux-ai/chief-events.cursor";

pub fn default_chief_events_path() -> PathBuf {
    home_dir().join(CHIEF_EVENTS_DEFAULT_REL)
}

pub fn default_chief_events_cursor_path() -> PathBuf {
    home_dir().join(CHIEF_EVENTS_CURSOR_REL)
}

/// 64-bit FNV-1a hash (standard offset basis `0xcbf29ce484222325`, prime `0x100000001b3`).
pub fn fnv1a64(input: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// 16-character lowercase hex digest of `fnv1a64`.
pub fn fnv1a_short(input: &str) -> String {
    format!("{:016x}", fnv1a64(input))
}

/// Backward-compatible event timestamp parser supporting legacy float epochs,
/// numeric strings, UTC ISO-8601 (secs/micros), and offset ISO-8601 (e.g. `+08:00`).
pub fn parse_event_ts(val: &JsonValue) -> Option<f64> {
    match val {
        JsonValue::Number(n) if n.is_finite() && *n >= 0.0 => Some(*n),
        JsonValue::String(s) => parse_iso_epoch(s).or_else(|| {
            s.trim()
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChiefEventKind {
    SystemAlert,
    PatrolAlert,
    ProactivePulse,
    LearnProposal,
    TaskReady,
    TaskLeaseExpired,
    Other(String),
}

impl ChiefEventKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::SystemAlert => "SYSTEM_ALERT",
            Self::PatrolAlert => "PATROL_ALERT",
            Self::ProactivePulse => "PROACTIVE_PULSE",
            Self::LearnProposal => "LEARN_PROPOSAL",
            Self::TaskReady => "TASK_READY",
            Self::TaskLeaseExpired => "TASK_LEASE_EXPIRED",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        Some(match s {
            "SYSTEM_ALERT" => Self::SystemAlert,
            "PATROL_ALERT" => Self::PatrolAlert,
            "PROACTIVE_PULSE" => Self::ProactivePulse,
            "LEARN_PROPOSAL" => Self::LearnProposal,
            "TASK_READY" => Self::TaskReady,
            "TASK_LEASE_EXPIRED" => Self::TaskLeaseExpired,
            other => Self::Other(other.to_string()),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChiefEventEnvelope {
    pub event: ChiefEventKind,
    pub event_id: Option<String>,
    pub ts_epoch: Option<f64>,
    pub ts_raw: Option<JsonValue>,
    pub epoch: Option<i64>,
    pub source: Option<String>,
    pub fingerprint: Option<String>,
}

impl ChiefEventEnvelope {
    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let Some(obj) = val.as_object() else {
            return Err("chief event must be a JSON object".to_string());
        };
        let event = obj
            .get("event")
            .and_then(JsonValue::as_str)
            .and_then(ChiefEventKind::parse)
            .ok_or_else(|| "chief event missing non-empty 'event' field".to_string())?;
        let opt_nonempty = |k: &str| {
            obj.get(k)
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let epoch = obj
            .get("epoch")
            .and_then(|v| v.as_i64_exact().or_else(|| v.as_f64().map(|n| n as i64)));
        let ts_raw = obj.get("ts").cloned();
        let ts_epoch = obj
            .get("ts")
            .and_then(parse_event_ts)
            .or_else(|| epoch.map(|e| e as f64));
        Ok(Self {
            event,
            event_id: opt_nonempty("event_id"),
            ts_epoch,
            ts_raw,
            epoch,
            source: opt_nonempty("source"),
            fingerprint: opt_nonempty("fingerprint"),
        })
    }

    pub fn parse_line(line: &str) -> Result<Self, String> {
        let val = json::parse(line).map_err(|e| format!("invalid chief event JSON: {e}"))?;
        Self::from_json(&val)
    }
}

/// Validates that `obj` is a JSON object with a non-empty `"event"` string and
/// appends one compact JSONL line under symlink-resolved `flock(LOCK_EX)` with
/// `0600` permissions and `sync_all()`.
pub fn append_chief_event(path: &Path, obj: &JsonValue) -> Result<(), String> {
    let Some(map) = obj.as_object() else {
        return Err("chief event must be a JSON object".to_string());
    };
    let has_event = map
        .get("event")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_event {
        return Err("chief event missing non-empty 'event' field".to_string());
    }
    append_jsonl_0600(path, obj)
}

fn canonical_json_key(val: &JsonValue) -> String {
    match val {
        JsonValue::Null => "null".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => format!("{n}"),
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json_key).collect();
            format!("[{}]", inner.join(","))
        }
        JsonValue::Object(map) => {
            let mut entries: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{k}={}", canonical_json_key(v)))
                .collect();
            entries.sort();
            format!("{{{}}}", entries.join(","))
        }
    }
}

/// Computes a deterministic 16-char FNV-1a hex fingerprint over a `PATROL_ALERT`
/// `issues` array (used as fallback when the producer did not attach `fingerprint`).
pub fn patrol_issues_fnv1a(issues: Option<&JsonValue>) -> String {
    let Some(arr) = issues.and_then(JsonValue::as_array) else {
        return String::new();
    };
    if arr.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = arr.iter().map(canonical_json_key).collect();
    parts.sort();
    fnv1a_short(&parts.join("|"))
}

/// Resolves the dedup fingerprint for a `PATROL_ALERT` event object:
/// prefers the producer's non-empty `"fingerprint"` field when present (so volatile
/// display fields such as `samples` `age_min` do not break dedup), falling back to
/// `patrol_issues_fnv1a` for legacy rows without `"fingerprint"`.
pub fn resolve_patrol_fingerprint(event_obj: &BTreeMap<String, JsonValue>) -> String {
    if let Some(fp) = event_obj
        .get("fingerprint")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fp.to_string();
    }
    patrol_issues_fnv1a(event_obj.get("issues"))
}
