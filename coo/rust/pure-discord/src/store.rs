//! Atomic persistence, v1->v2 snapshot loading, bounded event logging, and
//! Kubernetes-style `Observe -> Diff -> Act` presence reconciliation.

use crate::config::Config;
use crate::json::{self, JsonValue, push_json_f64, push_json_str, safe_ts};
use crate::lock::FileLock;
use pure_common::fs::FlockGuard;
use pure_common::json::to_json_compact;
use pure_fsm::{
    CHAT_STATE_ACTIVE_TASKS_MAX, CHAT_STATE_HISTORY_MAX, CHAT_STATE_SEEN_EVENT_IDS_MAX,
    CHAT_STATE_VERSION, ChatSnapshot, ChatState, FsmError, HistoryEntry, TaskEntry,
    TransitionEvent, compute_transition, redact_secrets, sanitize_event_id, sanitize_message_id,
    sanitize_reason, sanitize_task_id, write_atomic_private, write_snapshot_atomic,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const PRESENCE_DEFAULT_TEXT: &str = "待命中｜全系統正常";
pub const PRESENCE_TEXT_MAX_LEN: usize = 128;
pub const PRESENCE_ALLOWED_DISCORD_STATUSES: [&str; 4] = ["online", "idle", "dnd", "invisible"];

pub const STATE_EVENTS_KEEP_LINES: usize = 1000;
pub const STATE_EVENTS_ROTATE_LINES: usize = 2000;
pub const STATE_EVENTS_ROTATE_BYTES: u64 = 512 * 1024;
pub const TOPIC_STATE_MAX_LEN: usize = 1024;
pub const STUCK_WORKING_TIMEOUT_S: f64 = 1800.0;

#[derive(Debug, Clone, PartialEq)]
pub struct TopicState {
    pub topic: String,
    pub ts: f64,
}

impl Default for TopicState {
    fn default() -> Self {
        Self {
            topic: String::new(),
            ts: 0.0,
        }
    }
}

impl TopicState {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.topic.len() + 48);
        out.push_str("{\"topic\":");
        push_json_str(&mut out, &self.topic);
        out.push_str(",\"ts\":");
        push_json_f64(&mut out, self.ts);
        out.push('}');
        out
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PresenceState {
    pub state: String,
    pub discord_status: String,
    pub text: String,
    pub ts: f64,
}

impl Default for PresenceState {
    fn default() -> Self {
        Self {
            state: "done".to_string(),
            discord_status: "online".to_string(),
            text: PRESENCE_DEFAULT_TEXT.to_string(),
            ts: 0.0,
        }
    }
}

impl PresenceState {
    pub fn from_chat_state(state: ChatState, ts: f64) -> Self {
        let (key, discord_status, text) = presence_spec_for_state(state);
        Self {
            state: key.to_string(),
            discord_status: discord_status.to_string(),
            text: text.to_string(),
            ts: safe_ts(ts),
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push_str("{\"state\":");
        push_json_str(&mut out, &self.state);
        out.push_str(",\"discord_status\":");
        push_json_str(&mut out, &self.discord_status);
        out.push_str(",\"text\":");
        push_json_str(&mut out, &self.text);
        out.push_str(",\"ts\":");
        push_json_f64(&mut out, self.ts);
        out.push('}');
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileResult {
    pub healed: bool,
    pub state: ChatState,
    pub desired_status: String,
    pub desired_text: String,
    pub actual_status: String,
    pub actual_text: String,
}

impl ReconcileResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(192);
        out.push_str("{\"ok\":true,\"healed\":");
        out.push_str(if self.healed { "true" } else { "false" });
        out.push_str(",\"state\":");
        push_json_str(&mut out, self.state.as_str());
        out.push_str(",\"desired_status\":");
        push_json_str(&mut out, &self.desired_status);
        out.push_str(",\"desired_text\":");
        push_json_str(&mut out, &self.desired_text);
        out.push_str(",\"actual_status\":");
        push_json_str(&mut out, &self.actual_status);
        out.push_str(",\"actual_text\":");
        push_json_str(&mut out, &self.actual_text);
        out.push('}');
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResult {
    pub ok: bool,
    pub status: String,
    pub state: ChatState,
    pub seq: u64,
    pub presence: String,
    pub events_appended: usize,
}

impl StatusResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(160);
        out.push_str("{\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"status\":");
        push_json_str(&mut out, &self.status);
        out.push_str(",\"state\":");
        push_json_str(&mut out, self.state.as_str());
        out.push_str(",\"seq\":");
        out.push_str(&self.seq.to_string());
        out.push_str(",\"presence\":");
        push_json_str(&mut out, &self.presence);
        out.push_str(",\"events_appended\":");
        out.push_str(&self.events_appended.to_string());
        out.push('}');
        out
    }
}

pub fn presence_spec_for_key(status_key: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match status_key {
        "working" => Some(("working", "online", "施工中｜背景任務")),
        "warn" => Some(("warn", "idle", "需注意｜有異常")),
        "done" => Some(("done", "online", PRESENCE_DEFAULT_TEXT)),
        _ => None,
    }
}

pub fn presence_spec_for_state(state: ChatState) -> (&'static str, &'static str, &'static str) {
    match state {
        ChatState::Idle | ChatState::Done => ("done", "online", PRESENCE_DEFAULT_TEXT),
        ChatState::Received | ChatState::Working => ("working", "online", "施工中｜背景任務"),
        ChatState::Warn => ("warn", "idle", "需注意｜有異常"),
        ChatState::NeedInput => ("need_input", "online", "等待回覆｜需你拍板"),
    }
}

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| safe_ts(d.as_secs_f64()))
}

pub fn collapse_whitespace_truncate(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_ws = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    let trimmed = out.trim_end();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

fn parse_chat_state_opt(raw: &str) -> Option<ChatState> {
    ChatState::from_str(raw.trim()).ok()
}

fn normalize_history(raw: Option<&JsonValue>) -> VecDeque<HistoryEntry> {
    let Some(items) = raw.and_then(JsonValue::as_array) else {
        return VecDeque::new();
    };
    let mut out = VecDeque::new();
    for item in items {
        let Some(map) = item.as_object() else {
            continue;
        };
        let Some(from) = map
            .get("from")
            .and_then(JsonValue::as_str)
            .and_then(parse_chat_state_opt)
        else {
            continue;
        };
        let Some(to) = map
            .get("to")
            .and_then(JsonValue::as_str)
            .and_then(parse_chat_state_opt)
        else {
            continue;
        };
        let seq = map
            .get("seq")
            .and_then(JsonValue::as_u64_exact)
            .unwrap_or(0);
        let reason = map
            .get("reason")
            .and_then(JsonValue::as_str)
            .map(sanitize_reason)
            .unwrap_or_default();
        let ts = map
            .get("ts")
            .and_then(JsonValue::as_f64)
            .map(safe_ts)
            .unwrap_or(0.0);
        let message_id = map
            .get("message_id")
            .and_then(JsonValue::as_str)
            .map(sanitize_message_id)
            .unwrap_or_default();
        out.push_back(HistoryEntry {
            seq,
            from,
            to,
            reason,
            ts,
            message_id,
        });
    }
    while out.len() > CHAT_STATE_HISTORY_MAX {
        out.pop_front();
    }
    out
}

fn normalize_active_tasks(raw: Option<&JsonValue>) -> BTreeMap<String, TaskEntry> {
    let Some(map) = raw.and_then(JsonValue::as_object) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (raw_tid, raw_meta) in map {
        let tid = sanitize_task_id(raw_tid);
        if tid.is_empty() {
            continue;
        }
        let Some(meta) = raw_meta.as_object() else {
            continue;
        };
        let state = match meta.get("state").and_then(JsonValue::as_str) {
            Some(s) if !s.trim().is_empty() => match parse_chat_state_opt(s) {
                Some(st) => st,
                None => continue,
            },
            _ => ChatState::Working,
        };
        let reason = meta
            .get("reason")
            .and_then(JsonValue::as_str)
            .map(sanitize_reason)
            .unwrap_or_default();
        let ts = meta
            .get("ts")
            .and_then(JsonValue::as_f64)
            .map(safe_ts)
            .unwrap_or(0.0);
        let message_id = meta
            .get("message_id")
            .and_then(JsonValue::as_str)
            .map(sanitize_message_id)
            .unwrap_or_default();
        out.insert(
            tid,
            TaskEntry {
                state,
                reason,
                ts,
                message_id,
            },
        );
    }
    while out.len() > CHAT_STATE_ACTIVE_TASKS_MAX {
        let oldest = out
            .iter()
            .min_by(|(ka, va), (kb, vb)| va.ts.total_cmp(&vb.ts).then_with(|| ka.cmp(kb)))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            out.remove(&k);
        } else {
            break;
        }
    }
    out
}

fn normalize_seen_event_ids(raw: Option<&JsonValue>) -> VecDeque<String> {
    let Some(items) = raw.and_then(JsonValue::as_array) else {
        return VecDeque::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = VecDeque::new();
    for item in items {
        let Some(s) = item.as_str() else {
            continue;
        };
        let eid = sanitize_event_id(s);
        if eid.is_empty() || !seen.insert(eid.clone()) {
            continue;
        }
        out.push_back(eid);
    }
    while out.len() > CHAT_STATE_SEEN_EVENT_IDS_MAX {
        out.pop_front();
    }
    out
}

/// Reads `state-snapshot.json` (upgrading v1 cleanly to v2), falling back to `Idle`
/// when the file is missing, unreadable, corrupt, or invalid.
pub fn read_snapshot_or_default(path: &Path) -> ChatSnapshot {
    let Ok(raw) = fs::read_to_string(path) else {
        return ChatSnapshot::default();
    };
    let Ok(parsed) = json::parse(&raw) else {
        return ChatSnapshot::default();
    };
    let Some(map) = parsed.as_object() else {
        return ChatSnapshot::default();
    };
    let Some(state) = map
        .get("state")
        .and_then(JsonValue::as_str)
        .and_then(parse_chat_state_opt)
    else {
        return ChatSnapshot::default();
    };
    let prev_state = map
        .get("prev_state")
        .and_then(JsonValue::as_str)
        .and_then(parse_chat_state_opt);
    let reason = map
        .get("reason")
        .and_then(JsonValue::as_str)
        .map(sanitize_reason)
        .unwrap_or_default();
    let ts = map
        .get("ts")
        .and_then(JsonValue::as_f64)
        .map(safe_ts)
        .unwrap_or(0.0);
    let seq = map
        .get("seq")
        .and_then(JsonValue::as_u64_exact)
        .unwrap_or(0);
    let message_id = map
        .get("message_id")
        .and_then(JsonValue::as_str)
        .map(sanitize_message_id)
        .unwrap_or_default();

    ChatSnapshot {
        version: CHAT_STATE_VERSION,
        state,
        prev_state,
        reason,
        ts,
        seq,
        message_id,
        active_tasks: normalize_active_tasks(map.get("active_tasks")),
        seen_event_ids: normalize_seen_event_ids(map.get("seen_event_ids")),
        history: normalize_history(map.get("history")),
    }
}

/// Atomically persists a snapshot using `pure_fsm::write_snapshot_atomic` (`0600`)
/// serialized across processes with `FileLock`.
pub fn save_snapshot_atomic(path: &Path, snap: &ChatSnapshot) -> Result<(), FsmError> {
    let _lock = FileLock::acquire(path)?;
    write_snapshot_atomic(path, snap)
}

/// Reads `topic-state.json` safely, falling back to an empty `TopicState` if missing or corrupt.
pub fn read_topic_state(path: &Path) -> TopicState {
    let Ok(raw) = fs::read_to_string(path) else {
        return TopicState::default();
    };
    let Ok(parsed) = json::parse(&raw) else {
        return TopicState::default();
    };
    let Some(map) = parsed.as_object() else {
        return TopicState::default();
    };
    let topic = map
        .get("topic")
        .and_then(JsonValue::as_str)
        .map(|s| collapse_whitespace_truncate(s, TOPIC_STATE_MAX_LEN))
        .unwrap_or_default();
    let ts = map
        .get("ts")
        .and_then(JsonValue::as_f64)
        .map(safe_ts)
        .unwrap_or(0.0);
    TopicState { topic, ts }
}

/// Persists `topic-state.json` atomically (`0600`); caller must already hold `FileLock::acquire(path)`.
pub fn write_topic_state_unlocked(path: &Path, topic: &str, ts: f64) -> Result<TopicState, FsmError> {
    let state = TopicState {
        topic: collapse_whitespace_truncate(topic, TOPIC_STATE_MAX_LEN),
        ts: safe_ts(ts),
    };
    let mut payload = state.to_json();
    payload.push('\n');
    write_atomic_private(path, payload.as_bytes())?;
    Ok(state)
}

/// Persists `topic-state.json` atomically (`0600`) under an exclusive `FileLock`.
pub fn write_topic_state(path: &Path, topic: &str, ts: f64) -> Result<TopicState, FsmError> {
    let _lock = FileLock::acquire(path)?;
    write_topic_state_unlocked(path, topic, ts)
}

fn ensure_private_parent(path: &Path) -> Result<(), FsmError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        #[cfg(unix)]
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        #[cfg(not(unix))]
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn rotate_events_if_needed(
    path: &Path,
    keep_lines: usize,
    trigger_lines: usize,
    trigger_bytes: u64,
) -> Result<bool, FsmError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    let before_bytes = meta.len();
    let content = fs::read(path)?;
    let text = String::from_utf8_lossy(&content);
    let raw_lines: Vec<&str> = text.lines().filter(|ln| !ln.trim().is_empty()).collect();
    if raw_lines.len() <= trigger_lines && before_bytes <= trigger_bytes {
        return Ok(false);
    }
    let keep = keep_lines.max(1);
    let start = raw_lines.len().saturating_sub(keep);
    let mut payload = raw_lines[start..].join("\n");
    payload.push('\n');
    write_atomic_private(path, payload.as_bytes())?;
    Ok(true)
}

/// Appends one sanitized transition event JSON line (`0600`) with bounded rotation.
pub fn append_event_jsonl(path: &Path, event: &TransitionEvent) -> Result<(), FsmError> {
    append_event_jsonl_bounded(
        path,
        event,
        STATE_EVENTS_KEEP_LINES,
        STATE_EVENTS_ROTATE_LINES,
        STATE_EVENTS_ROTATE_BYTES,
    )
}

pub fn append_event_jsonl_bounded(
    path: &Path,
    event: &TransitionEvent,
    keep_lines: usize,
    trigger_lines: usize,
    trigger_bytes: u64,
) -> Result<(), FsmError> {
    let _lock = FileLock::acquire(path)?;
    append_event_jsonl_bounded_unlocked(path, event, keep_lines, trigger_lines, trigger_bytes)
}

fn append_event_jsonl_bounded_unlocked(
    path: &Path,
    event: &TransitionEvent,
    keep_lines: usize,
    trigger_lines: usize,
    trigger_bytes: u64,
) -> Result<(), FsmError> {
    ensure_private_parent(path)?;
    let sanitized = TransitionEvent {
        version: CHAT_STATE_VERSION,
        seq: event.seq,
        event_id: sanitize_event_id(&event.event_id),
        from: event.from,
        to: event.to,
        reason: sanitize_reason(&event.reason),
        ts: safe_ts(event.ts),
        message_id: sanitize_message_id(&event.message_id),
        task_op: event.task_op,
        task_id: sanitize_task_id(&event.task_id),
        task_state: event.task_state,
    };
    let mut line = sanitized.to_json();
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing non-regular events file",
            )
            .into());
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(line.as_bytes())?;
    file.flush()?;
    drop(file);

    let _ = rotate_events_if_needed(path, keep_lines, trigger_lines, trigger_bytes)?;
    Ok(())
}

pub const HISTORY_DEDUP_TAIL_BYTES: u64 = 64 * 1024;
const HISTORY_EMBED_MAX_CHARS: usize = 800;
const HISTORY_EMBED_MAX_COUNT: usize = 5;
const HISTORY_EMBED_MAX_FIELDS: usize = 10;

/// Append-only Discord `#chief` conversation record matching the legacy
/// `chief-discord.py` `history.jsonl` schema (12 required keys + optional `embeds_text`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRecord {
    pub id: String,
    pub ts: String,
    pub author: String,
    pub author_id: String,
    pub is_bot: bool,
    pub is_webhook: bool,
    pub channel_id: String,
    pub content: String,
    pub images: Vec<String>,
    pub audio: Vec<String>,
    pub files: Vec<String>,
    pub source: String,
    pub embeds_text: String,
}

impl HistoryRecord {
    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("ts".to_string(), JsonValue::String(self.ts.clone()));
        map.insert(
            "author".to_string(),
            JsonValue::String(redact_secrets(&self.author)),
        );
        map.insert(
            "author_id".to_string(),
            JsonValue::String(self.author_id.clone()),
        );
        map.insert("is_bot".to_string(), JsonValue::Bool(self.is_bot));
        map.insert("is_webhook".to_string(), JsonValue::Bool(self.is_webhook));
        map.insert(
            "channel_id".to_string(),
            JsonValue::String(self.channel_id.clone()),
        );
        map.insert(
            "content".to_string(),
            JsonValue::String(redact_secrets(&self.content)),
        );
        map.insert(
            "images".to_string(),
            JsonValue::Array(
                self.images
                    .iter()
                    .map(|s| JsonValue::String(redact_secrets(s)))
                    .collect(),
            ),
        );
        map.insert(
            "audio".to_string(),
            JsonValue::Array(
                self.audio
                    .iter()
                    .map(|s| JsonValue::String(redact_secrets(s)))
                    .collect(),
            ),
        );
        map.insert(
            "files".to_string(),
            JsonValue::Array(
                self.files
                    .iter()
                    .map(|s| JsonValue::String(redact_secrets(s)))
                    .collect(),
            ),
        );
        map.insert("source".to_string(), JsonValue::String(self.source.clone()));
        if !self.embeds_text.is_empty() {
            map.insert(
                "embeds_text".to_string(),
                JsonValue::String(redact_secrets(&self.embeds_text)),
            );
        }
        JsonValue::Object(map)
    }
}

fn collapse_ws_trim(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extracts a compact single-line summary from Discord message `embeds`, matching
/// `chief-discord.py`'s `extract_embeds_summary`.
pub fn extract_embeds_summary(embeds: Option<&JsonValue>) -> String {
    let Some(items) = embeds.and_then(JsonValue::as_array) else {
        return String::new();
    };
    let mut chunks = Vec::new();
    for emb in items.iter().take(HISTORY_EMBED_MAX_COUNT) {
        let Some(obj) = emb.as_object() else {
            continue;
        };
        let mut parts = Vec::new();
        if let Some(t) = obj
            .get("title")
            .and_then(JsonValue::as_str)
            .map(collapse_ws_trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(t);
        }
        if let Some(d) = obj
            .get("description")
            .and_then(JsonValue::as_str)
            .map(collapse_ws_trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(d);
        }
        if let Some(fields) = obj.get("fields").and_then(JsonValue::as_array) {
            for fld in fields.iter().take(HISTORY_EMBED_MAX_FIELDS) {
                let Some(fobj) = fld.as_object() else {
                    continue;
                };
                let name = fobj
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .map(collapse_ws_trim)
                    .unwrap_or_default();
                let value = fobj
                    .get("value")
                    .and_then(JsonValue::as_str)
                    .map(collapse_ws_trim)
                    .unwrap_or_default();
                if !name.is_empty() && !value.is_empty() {
                    parts.push(format!("{name}: {value}"));
                } else if !name.is_empty() {
                    parts.push(name);
                } else if !value.is_empty() {
                    parts.push(value);
                }
            }
        }
        if let Some(ft) = obj
            .get("footer")
            .and_then(JsonValue::as_object)
            .and_then(|f| f.get("text"))
            .and_then(JsonValue::as_str)
            .map(collapse_ws_trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(ft);
        }
        if !parts.is_empty() {
            chunks.push(parts.join(" | "));
        }
    }
    if chunks.is_empty() {
        return String::new();
    }
    let summary = redact_secrets(&chunks.join(" || "));
    let mut chars = summary.chars();
    let prefix: String = chars.by_ref().take(HISTORY_EMBED_MAX_CHARS).collect();
    if chars.next().is_some() {
        let trimmed: String = prefix
            .chars()
            .take(HISTORY_EMBED_MAX_CHARS.saturating_sub(1))
            .collect();
        format!("{}…", trimmed.trim_end())
    } else {
        prefix
    }
}

fn history_tail_contains_id(path: &Path, target_id: &str) -> Result<bool, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("open history for dedup failed: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat history failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("refusing non-regular history path".to_string());
    }
    let len = meta.len();
    let start = len.saturating_sub(HISTORY_DEDUP_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("seek history failed: {e}"))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| format!("read history tail failed: {e}"))?;
    let raw = String::from_utf8_lossy(&buf);
    let mut lines = raw.lines();
    if start > 0 {
        let _ = lines.next();
    }
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = json::parse(trimmed)
            && val
                .as_object()
                .and_then(|o| o.get("id"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                == Some(target_id)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Appends one sanitized `HistoryRecord` to `history.jsonl` with:
/// - strict symlink refusal on both `path` and `<path>.lock` (`O_NOFOLLOW`, no target chmod)
/// - cross-process `flock(LOCK_EX)` via `pure_common::fs::FlockGuard`
/// - tail deduplication by `id` (prevents duplicate Gateway echo / replay entries)
/// - mode `0600` + `sync_data()` (`fsync`).
///
/// Returns `Ok(true)` when appended, `Ok(false)` when deduplicated.
pub fn append_history_record(path: &Path, record: &HistoryRecord) -> Result<bool, String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err("refusing non-regular history path".to_string());
    }
    ensure_private_parent(path).map_err(|e| format!("history mkdir failed: {e}"))?;
    let lock_path = crate::lock::lock_path_for(path);
    let _guard = FlockGuard::acquire(&lock_path, true)?;

    let target_id = record.id.trim();
    if !target_id.is_empty() && history_tail_contains_id(path, target_id)? {
        return Ok(false);
    }

    let mut payload = to_json_compact(&record.to_json_value());
    payload.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open history failed: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat history failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("refusing non-regular history path".to_string());
    }
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod history 0600 failed: {e}"))?;
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("write history failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("flush history failed: {e}"))?;
    file.sync_data()
        .map_err(|e| format!("fsync history failed: {e}"))?;
    Ok(true)
}

/// Writes `record` to `history.jsonl` and logs a redacted warning on failure
/// without interrupting message delivery.
pub fn record_history_best_effort(path: &Path, record: &HistoryRecord) {
    if let Err(err) = append_history_record(path, record) {
        eprintln!(
            "warning: history write failed ({}): {}",
            path.display(),
            redact_secrets(&err)
        );
    }
}

fn try_read_valid_presence(path: &Path) -> Option<PresenceState> {
    let raw = fs::read_to_string(path).ok()?;
    let parsed = json::parse(&raw).ok()?;
    let map = parsed.as_object()?;
    let state = map.get("state")?.as_str()?.trim().to_ascii_lowercase();
    if state.is_empty() {
        return None;
    }
    let discord_status = map
        .get("discord_status")?
        .as_str()?
        .trim()
        .to_ascii_lowercase();
    if !PRESENCE_ALLOWED_DISCORD_STATUSES.contains(&discord_status.as_str()) {
        return None;
    }
    let text_raw = map.get("text")?.as_str()?;
    let text = collapse_whitespace_truncate(text_raw, PRESENCE_TEXT_MAX_LEN);
    if text.is_empty() {
        return None;
    }
    let ts = map.get("ts").and_then(JsonValue::as_f64).map(safe_ts)?;
    Some(PresenceState {
        state,
        discord_status,
        text,
        ts,
    })
}

/// Reads `presence.json` safely, falling back to `PresenceState::default()` if missing or corrupt.
pub fn read_presence_or_default(path: &Path) -> PresenceState {
    try_read_valid_presence(path).unwrap_or_default()
}

/// 30-minute watchdog: transitions a stale `WORKING` snapshot (`now_ts - snap.ts >= timeout_s`)
/// to `WARN` (`reason = "working_timeout"`) and updates `presence.json`.
pub fn check_stale_working_state(
    cfg: &Config,
    now_ts: f64,
    timeout_s: f64,
) -> Result<(bool, ChatSnapshot), FsmError> {
    let clean_now = safe_ts(now_ts);
    let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
    if snap.state != ChatState::Working {
        return Ok((false, snap));
    }
    let threshold = if timeout_s.is_finite() && timeout_s > 0.0 {
        timeout_s
    } else {
        STUCK_WORKING_TIMEOUT_S
    };
    if snap.ts <= 0.0 || (clean_now - snap.ts) < threshold {
        return Ok((false, snap));
    }
    apply_status_at(cfg, "warn", "working_timeout", clean_now)?;
    let updated = read_snapshot_or_default(&cfg.state_snapshot_file);
    Ok((true, updated))
}

fn write_presence_atomic_unlocked(path: &Path, presence: &PresenceState) -> Result<(), FsmError> {
    let mut payload = presence.to_json();
    payload.push('\n');
    write_atomic_private(path, payload.as_bytes())
}

fn write_presence_atomic(path: &Path, presence: &PresenceState) -> Result<(), FsmError> {
    let _lock = FileLock::acquire(path)?;
    write_presence_atomic_unlocked(path, presence)
}

/// Pure Kubernetes-style `Observe -> Diff -> Act` reconciler aligning `presence.json`
/// to `state-snapshot.json` (SSOT), anchored to `snap.ts`, mode `0600`, zero mutation of `snap`.
pub fn reconcile_presence(
    snap: &ChatSnapshot,
    presence_path: &Path,
) -> Result<ReconcileResult, FsmError> {
    let _lock = FileLock::acquire(presence_path)?;
    reconcile_presence_unlocked(snap, presence_path)
}

fn reconcile_presence_unlocked(
    snap: &ChatSnapshot,
    presence_path: &Path,
) -> Result<ReconcileResult, FsmError> {
    let (desired_key, desired_status, desired_text) = presence_spec_for_state(snap.state);
    let actual_opt = try_read_valid_presence(presence_path);

    if let Some(ref actual) = actual_opt
        && actual.state == desired_key
        && actual.discord_status == desired_status
        && actual.text == desired_text
    {
        return Ok(ReconcileResult {
            healed: false,
            state: snap.state,
            desired_status: desired_status.to_string(),
            desired_text: desired_text.to_string(),
            actual_status: actual.discord_status.clone(),
            actual_text: actual.text.clone(),
        });
    }

    let (actual_status, actual_text) = match actual_opt {
        Some(actual) => (actual.discord_status, actual.text),
        None => (String::new(), String::new()),
    };

    let healed_presence = PresenceState {
        state: desired_key.to_string(),
        discord_status: desired_status.to_string(),
        text: desired_text.to_string(),
        ts: safe_ts(snap.ts),
    };
    write_presence_atomic_unlocked(presence_path, &healed_presence)?;

    Ok(ReconcileResult {
        healed: true,
        state: snap.state,
        desired_status: desired_status.to_string(),
        desired_text: desired_text.to_string(),
        actual_status,
        actual_text,
    })
}

/// Records an incoming human message (`IDLE`/`DONE` -> `RECEIVED`) under `FileLock`.
/// Never overwrites `WORKING`, `NEED_INPUT`, `WARN`, or `RECEIVED`.
/// Uses idempotent `event_id = "msg:<id>:recv"`, `message_id = rec.id`, `reason = "inbox"`.
pub fn mark_message_received_at(
    cfg: &Config,
    message_id: &str,
    now_ts: f64,
) -> Result<bool, FsmError> {
    let mid = sanitize_message_id(message_id);
    if mid.is_empty() {
        return Ok(false);
    }
    let clean_ts = safe_ts(now_ts);
    let event_id = format!("msg:{mid}:recv");
    {
        let _snap_lock = FileLock::acquire(&cfg.state_snapshot_file)?;
        let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
        if !matches!(snap.state, ChatState::Idle | ChatState::Done) {
            return Ok(false);
        }
        let (next_snap, evt, changed) = compute_transition(
            &snap,
            ChatState::Received,
            "inbox",
            clean_ts,
            Some(&mid),
            &event_id,
        )?;
        if !changed {
            return Ok(false);
        }
        write_snapshot_atomic(&cfg.state_snapshot_file, &next_snap)?;
        if let Some(e) = evt {
            append_event_jsonl(&cfg.state_events_file, &e)?;
        }
    }

    let presence = PresenceState::from_chat_state(ChatState::Received, clean_ts);
    write_presence_atomic(&cfg.presence_file, &presence)?;
    Ok(true)
}

/// Promotes `RECEIVED -> WORKING` once `inbox` unread count reaches `0`
/// (meaning `pure-watch` has consumed the message).
/// Uses idempotent `event_id = "msg:<snap.message_id>:work"`, `reason = "processing"`.
pub fn promote_received_to_working_at(
    cfg: &Config,
    unread_count: u64,
    now_ts: f64,
) -> Result<bool, FsmError> {
    if unread_count != 0 {
        return Ok(false);
    }
    let clean_ts = safe_ts(now_ts);
    {
        let _snap_lock = FileLock::acquire(&cfg.state_snapshot_file)?;
        let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
        if snap.state != ChatState::Received {
            return Ok(false);
        }
        let mid = sanitize_message_id(&snap.message_id);
        let event_id = if mid.is_empty() {
            String::new()
        } else {
            format!("msg:{mid}:work")
        };
        let (next_snap, evt, changed) = compute_transition(
            &snap,
            ChatState::Working,
            "processing",
            clean_ts,
            None,
            &event_id,
        )?;
        if !changed {
            return Ok(false);
        }
        write_snapshot_atomic(&cfg.state_snapshot_file, &next_snap)?;
        if let Some(e) = evt {
            append_event_jsonl(&cfg.state_events_file, &e)?;
        }
    }

    let presence = PresenceState::from_chat_state(ChatState::Working, clean_ts);
    write_presence_atomic(&cfg.presence_file, &presence)?;
    Ok(true)
}

/// Returns `true` when an own-bot `MESSAGE_CREATE` echo should attempt to settle
/// `snap` back to `IDLE`. Skips settling when:
/// - `ref_id` references a different message than `snap.message_id` (stale reply echo),
///   except when `snap` is a stale watchdog `WARN(working_timeout)` whose `message_id`
///   belongs to the timed-out turn, or
/// - `snap.state == ChatState::Received` and `unread_count > 0` (new unread message queued).
pub fn should_settle_on_bot_echo(
    snap: &ChatSnapshot,
    ref_id: Option<&str>,
    unread_count: u64,
) -> bool {
    let is_working_timeout = snap.state == ChatState::Warn && snap.reason == "working_timeout";
    if !is_working_timeout
        && let Some(r) = ref_id.map(str::trim).filter(|s| !s.is_empty())
        && !snap.message_id.is_empty()
        && r != snap.message_id
    {
        return false;
    }
    if snap.state == ChatState::Received && unread_count > 0 {
        return false;
    }
    true
}

/// Result of attempting to settle FSM state on an outbound send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleOutcome {
    /// Transitioned FSM state (`WORKING`, `RECEIVED`, `DONE`, or stale `WARN(working_timeout)`) to `IDLE`.
    Transitioned,
    /// FSM was already `IDLE` with no active tasks (e.g. daemon Gateway echo
    /// settled the turn before HTTP 200 returned, or quick reply while idle).
    AlreadyIdle,
    /// Preserved a non-idle state (manual/incident `WARN`, `NEED_INPUT`, active tasks, or echo guard).
    Preserved(ChatState),
}

impl SettleOutcome {
    /// Returns `true` when the postcondition of a settling send is satisfied
    /// (FSM is cleanly in `IDLE` with no active tasks).
    #[inline]
    pub const fn is_settled(self) -> bool {
        matches!(self, SettleOutcome::Transitioned | SettleOutcome::AlreadyIdle)
    }
}

/// Auto-settles `WORKING`, `RECEIVED`, `DONE`, or stale watchdog `WARN(working_timeout)`
/// back to `IDLE` after an outbound Discord send, ONLY when `active_tasks` is empty.
/// Returns `Ok(true)` iff an FSM state transition occurred. Preserves manual/incident `WARN`,
/// `NEED_INPUT`, `IDLE`, and active tasks.
pub fn settle_state_on_send(cfg: &Config) -> Result<bool, FsmError> {
    settle_state_on_send_at(cfg, now_unix_secs())
}

pub fn settle_state_on_send_at(cfg: &Config, now_ts: f64) -> Result<bool, FsmError> {
    Ok(matches!(
        settle_state_for_send_at(cfg, now_ts)?,
        SettleOutcome::Transitioned
    ))
}

/// Richer send-settle helper returning [`SettleOutcome`] so `pure-discord send`
/// distinguishes a clean already-`IDLE` settle (including when the daemon's own-bot
/// Gateway echo won the lock race) and stale `WARN(working_timeout)` recovery from
/// preserved non-idle states (manual/incident `WARN`, `NEED_INPUT`, or active background tasks).
pub fn settle_state_for_send_at(cfg: &Config, now_ts: f64) -> Result<SettleOutcome, FsmError> {
    settle_state_inner(cfg, None, 0, false, now_ts)
}

/// Like [`settle_state_on_send_at`], atomically enforcing [`should_settle_on_bot_echo`]
/// under `FileLock` so stale reply echoes or newly queued unread messages never lose state.
pub fn settle_state_on_bot_echo_at(
    cfg: &Config,
    ref_id: Option<&str>,
    unread_count: u64,
    now_ts: f64,
) -> Result<bool, FsmError> {
    Ok(matches!(
        settle_state_for_bot_echo_at(cfg, ref_id, unread_count, now_ts)?,
        SettleOutcome::Transitioned
    ))
}

/// Richer bot-echo settle helper returning [`SettleOutcome`] so the daemon can
/// distinguish `Preserved(ChatState::Received)` (newer unread owner message waiting)
/// before writing `typing-stop.ts` or clearing pending `💭` reactions.
pub fn settle_state_for_bot_echo_at(
    cfg: &Config,
    ref_id: Option<&str>,
    unread_count: u64,
    now_ts: f64,
) -> Result<SettleOutcome, FsmError> {
    settle_state_inner(cfg, ref_id, unread_count, true, now_ts)
}

fn settle_state_inner(
    cfg: &Config,
    ref_id: Option<&str>,
    unread_count: u64,
    check_echo_guards: bool,
    now_ts: f64,
) -> Result<SettleOutcome, FsmError> {
    let clean_ts = safe_ts(now_ts);
    let (outcome, idle_snap_to_reconcile) = {
        let _snap_lock = FileLock::acquire(&cfg.state_snapshot_file)?;
        let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
        if check_echo_guards && !should_settle_on_bot_echo(&snap, ref_id, unread_count) {
            return Ok(SettleOutcome::Preserved(snap.state));
        }
        if !snap.active_tasks.is_empty() {
            return Ok(SettleOutcome::Preserved(snap.state));
        }
        match snap.state {
            ChatState::Working => {
                let (mid_snap, evt1, _) = compute_transition(
                    &snap,
                    ChatState::Done,
                    "presence:done",
                    clean_ts,
                    None,
                    "",
                )?;
                let (idle_snap, evt2, _) = compute_transition(
                    &mid_snap,
                    ChatState::Idle,
                    "settled",
                    clean_ts,
                    Some(""),
                    "",
                )?;
                write_snapshot_atomic(&cfg.state_snapshot_file, &idle_snap)?;
                if let Some(e) = evt1 {
                    append_event_jsonl(&cfg.state_events_file, &e)?;
                }
                if let Some(e) = evt2 {
                    append_event_jsonl(&cfg.state_events_file, &e)?;
                }
                (SettleOutcome::Transitioned, None)
            }
            ChatState::Received => {
                let (idle_snap, evt1, _) = compute_transition(
                    &snap,
                    ChatState::Idle,
                    "presence:done",
                    clean_ts,
                    Some(""),
                    "",
                )?;
                write_snapshot_atomic(&cfg.state_snapshot_file, &idle_snap)?;
                if let Some(e) = evt1 {
                    append_event_jsonl(&cfg.state_events_file, &e)?;
                }
                (SettleOutcome::Transitioned, None)
            }
            ChatState::Done => {
                let (idle_snap, evt1, _) = compute_transition(
                    &snap,
                    ChatState::Idle,
                    "settled",
                    clean_ts,
                    Some(""),
                    "",
                )?;
                write_snapshot_atomic(&cfg.state_snapshot_file, &idle_snap)?;
                if let Some(e) = evt1 {
                    append_event_jsonl(&cfg.state_events_file, &e)?;
                }
                (SettleOutcome::Transitioned, None)
            }
            ChatState::Idle => (SettleOutcome::AlreadyIdle, Some(snap)),
            // Why: 30-min watchdog (`check_stale_working_state`) sets `WARN` with
            // `reason = "working_timeout"` solely because an idle turn timed out; once the
            // bot sends a real reply (with no active tasks and echo guards passing),
            // auto-clear that transient timeout WARN back to IDLE while keeping all manual
            // or incident WARNs (`reason != "working_timeout"`) and `NEED_INPUT` preserved.
            ChatState::Warn if snap.reason == "working_timeout" => {
                let (idle_snap, evt1, _) = compute_transition(
                    &snap,
                    ChatState::Idle,
                    "working_timeout_recovered",
                    clean_ts,
                    Some(""),
                    "",
                )?;
                write_snapshot_atomic(&cfg.state_snapshot_file, &idle_snap)?;
                if let Some(e) = evt1 {
                    append_event_jsonl(&cfg.state_events_file, &e)?;
                }
                (SettleOutcome::Transitioned, None)
            }
            ChatState::Warn | ChatState::NeedInput => {
                return Ok(SettleOutcome::Preserved(snap.state));
            }
        }
    };

    // Release `_snap_lock` before acquiring `presence.json.lock` to preserve strict single-lock ordering.
    // Skip healing if a concurrent newer transition already updated `presence.json` (`actual.ts > snap.ts`)
    // so we never revert a fresher state written between lock drop and presence reconcile.
    if let Some(idle_snap) = idle_snap_to_reconcile {
        if !check_echo_guards && cfg.presence_file.exists() {
            let _pres_lock = FileLock::acquire(&cfg.presence_file)?;
            let has_newer_presence = try_read_valid_presence(&cfg.presence_file)
                .is_some_and(|actual| actual.ts > safe_ts(idle_snap.ts));
            if !has_newer_presence {
                let _ = reconcile_presence_unlocked(&idle_snap, &cfg.presence_file);
            }
        }
        return Ok(SettleOutcome::AlreadyIdle);
    }

    let presence = PresenceState {
        state: "done".to_string(),
        discord_status: "online".to_string(),
        text: PRESENCE_DEFAULT_TEXT.to_string(),
        ts: clean_ts,
    };
    write_presence_atomic(&cfg.presence_file, &presence)?;
    Ok(outcome)
}

/// Applies `status <working|warn|done> [--reason TEXT]` atomically to snapshot (`0600`),
/// event JSONL (`0600`, bounded rotation), and derived `presence.json` (`0600`).
pub fn apply_status(cfg: &Config, status_key: &str, reason: &str) -> Result<StatusResult, FsmError> {
    apply_status_at(cfg, status_key, reason, now_unix_secs())
}

pub fn apply_status_at(
    cfg: &Config,
    status_key: &str,
    reason: &str,
    now_ts: f64,
) -> Result<StatusResult, FsmError> {
    let key = status_key.trim().to_ascii_lowercase();
    let Some((_p_key, discord_status, presence_text)) = presence_spec_for_key(&key) else {
        return Err(FsmError::UnknownStateOrEvent(status_key.to_string()));
    };
    let clean_ts = safe_ts(now_ts);
    let clean_reason = sanitize_reason(reason);
    let reason_val = if clean_reason.is_empty() {
        format!("status:{key}")
    } else {
        clean_reason
    };

    let (final_state, final_seq, events_appended) = {
        let _snap_lock = FileLock::acquire(&cfg.state_snapshot_file)?;
        let mut cur = read_snapshot_or_default(&cfg.state_snapshot_file);
        let mut emitted: Vec<TransitionEvent> = Vec::with_capacity(2);
        let mut write_snap = true;

        if key == "done" {
            match cur.state {
                ChatState::Working | ChatState::NeedInput | ChatState::Warn => {
                    let (mid_snap, evt1, _) =
                        compute_transition(&cur, ChatState::Done, &reason_val, clean_ts, None, "")?;
                    if let Some(e) = evt1 {
                        emitted.push(e);
                    }
                    let (idle_snap, evt2, _) = compute_transition(
                        &mid_snap,
                        ChatState::Idle,
                        "settled",
                        clean_ts,
                        Some(""),
                        "",
                    )?;
                    if let Some(e) = evt2 {
                        emitted.push(e);
                    }
                    cur = idle_snap;
                }
                ChatState::Received | ChatState::Done => {
                    let (idle_snap, evt, _) = compute_transition(
                        &cur,
                        ChatState::Idle,
                        &reason_val,
                        clean_ts,
                        Some(""),
                        "",
                    )?;
                    if let Some(e) = evt {
                        emitted.push(e);
                    }
                    cur = idle_snap;
                }
                ChatState::Idle => {
                    write_snap = !cfg.state_snapshot_file.is_file();
                }
            }
        } else {
            let target = if key == "working" {
                ChatState::Working
            } else {
                ChatState::Warn
            };
            if cur.state == ChatState::Done {
                let (settled, evt_settle, _) =
                    compute_transition(&cur, ChatState::Idle, "settled", clean_ts, Some(""), "")?;
                if let Some(e) = evt_settle {
                    emitted.push(e);
                }
                cur = settled;
            }
            let (nxt, evt, _) = compute_transition(&cur, target, &reason_val, clean_ts, None, "")?;
            if let Some(e) = evt {
                emitted.push(e);
            }
            cur = nxt;
        }

        // Persist SSOT snapshot + event log before updating derived presence.json projection.
        if write_snap {
            write_snapshot_atomic(&cfg.state_snapshot_file, &cur)?;
        }
        for evt in &emitted {
            append_event_jsonl(&cfg.state_events_file, evt)?;
        }
        (cur.state, cur.seq, emitted.len())
    };

    let presence = PresenceState {
        state: key.clone(),
        discord_status: discord_status.to_string(),
        text: presence_text.to_string(),
        ts: clean_ts,
    };
    write_presence_atomic(&cfg.presence_file, &presence)?;

    Ok(StatusResult {
        ok: true,
        status: key,
        state: final_state,
        seq: final_seq,
        presence: presence_text.to_string(),
        events_appended,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_cfg(label: &str) -> Config {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "pure-discord-store-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Config::from_data_dir(dir)
    }

    fn assert_mode_0600(path: &Path) {
        #[cfg(unix)]
        {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}, got {mode:o}", path.display());
        }
    }

    #[test]
    fn status_working_then_done_writes_0600_snapshot_events_and_presence() {
        let cfg = temp_cfg("lifecycle");

        let r1 = apply_status_at(&cfg, "working", "fix bug", 1000.5).unwrap();
        assert!(r1.ok);
        assert_eq!(r1.status, "working");
        assert_eq!(r1.state, ChatState::Working);
        assert_eq!(r1.seq, 1);
        assert_eq!(r1.events_appended, 1);

        assert_mode_0600(&cfg.state_snapshot_file);
        assert_mode_0600(&cfg.state_events_file);
        assert_mode_0600(&cfg.presence_file);

        let snap1 = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(snap1.version, 2);
        assert_eq!(snap1.state, ChatState::Working);
        assert_eq!(snap1.prev_state, Some(ChatState::Idle));
        assert_eq!(snap1.reason, "fix bug");
        assert_eq!(snap1.ts, 1000.5);
        assert_eq!(snap1.seq, 1);

        let ev_text1 = fs::read_to_string(&cfg.state_events_file).unwrap();
        let ev_lines1: Vec<&str> = ev_text1.lines().collect();
        assert_eq!(ev_lines1.len(), 1);
        assert!(ev_lines1[0].contains("\"from\":\"IDLE\",\"to\":\"WORKING\""));
        assert!(ev_lines1[0].contains("\"reason\":\"fix bug\""));

        let pres1 = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(pres1.state, "working");
        assert_eq!(pres1.discord_status, "online");
        assert_eq!(pres1.text, "施工中｜背景任務");
        assert_eq!(pres1.ts, 1000.5);

        let r2 = apply_status_at(&cfg, "done", "bug fixed", 1005.25).unwrap();
        assert!(r2.ok);
        assert_eq!(r2.status, "done");
        assert_eq!(r2.state, ChatState::Idle);
        assert_eq!(r2.seq, 3);
        assert_eq!(r2.events_appended, 2);

        let snap2 = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(snap2.state, ChatState::Idle);
        assert_eq!(snap2.prev_state, Some(ChatState::Done));
        assert_eq!(snap2.reason, "settled");
        assert_eq!(snap2.seq, 3);

        let ev_text2 = fs::read_to_string(&cfg.state_events_file).unwrap();
        assert_eq!(ev_text2.lines().count(), 3);
        assert!(ev_text2.contains("\"from\":\"WORKING\",\"to\":\"DONE\""));
        assert!(ev_text2.contains("\"from\":\"DONE\",\"to\":\"IDLE\""));

        let pres2 = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(pres2.state, "done");
        assert_eq!(pres2.discord_status, "online");
        assert_eq!(pres2.text, PRESENCE_DEFAULT_TEXT);
        assert_eq!(pres2.ts, 1005.25);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn status_warn_and_reconcile_heals_tampered_and_corrupt_presence_idempotently() {
        let cfg = temp_cfg("reconcile");
        apply_status_at(&cfg, "warn", "disk spike", 2000.75).unwrap();
        let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(snap.state, ChatState::Warn);

        // Already matching -> idempotent (healed: false).
        let rec_ok = reconcile_presence(&snap, &cfg.presence_file).unwrap();
        assert!(!rec_ok.healed);
        assert_eq!(rec_ok.desired_status, "idle");
        assert_eq!(rec_ok.actual_status, "idle");

        // Tamper presence.json -> healed: true, ts anchored to snap.ts, mode 0600.
        let tampered = PresenceState {
            state: "done".to_string(),
            discord_status: "dnd".to_string(),
            text: "tampered".to_string(),
            ts: 999999.0,
        };
        write_presence_atomic(&cfg.presence_file, &tampered).unwrap();
        let snap_before = fs::read_to_string(&cfg.state_snapshot_file).unwrap();

        let rec_heal = reconcile_presence(&snap, &cfg.presence_file).unwrap();
        assert!(rec_heal.healed);
        assert_eq!(rec_heal.actual_status, "dnd");
        assert_eq!(rec_heal.desired_status, "idle");
        assert_mode_0600(&cfg.presence_file);

        let healed = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(healed.state, "warn");
        assert_eq!(healed.discord_status, "idle");
        assert_eq!(healed.text, "需注意｜有異常");
        assert_eq!(healed.ts, snap.ts);
        assert_eq!(
            fs::read_to_string(&cfg.state_snapshot_file).unwrap(),
            snap_before,
            "reconcile must never mutate state-snapshot.json"
        );

        // Corrupt presence.json -> healed even for IDLE snapshot.
        let idle = ChatSnapshot {
            ts: 555.0,
            ..ChatSnapshot::default()
        };
        fs::write(&cfg.presence_file, b"{not valid json").unwrap();
        let rec_corrupt = reconcile_presence(&idle, &cfg.presence_file).unwrap();
        assert!(rec_corrupt.healed);
        assert_mode_0600(&cfg.presence_file);
        let healed_idle = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(healed_idle.state, "done");
        assert_eq!(healed_idle.discord_status, "online");
        assert_eq!(healed_idle.text, PRESENCE_DEFAULT_TEXT);
        assert_eq!(healed_idle.ts, 555.0);

        // Second call is strictly idempotent.
        let rec_again = reconcile_presence(&idle, &cfg.presence_file).unwrap();
        assert!(!rec_again.healed);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn missing_corrupt_and_v1_snapshots_normalize_safely() {
        let cfg = temp_cfg("compat");

        // Missing file -> Idle v2 default.
        let s_missing = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(s_missing, ChatSnapshot::default());

        // Corrupt JSON -> Idle v2 default.
        fs::write(&cfg.state_snapshot_file, b"{{broken").unwrap();
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file),
            ChatSnapshot::default()
        );

        // Valid v1 snapshot (no version, no active_tasks, no seen_event_ids) -> upgraded to v2.
        let v1 = r#"{"state":"WORKING","prev_state":"IDLE","reason":"legacy work","ts":123.4567,"seq":7,"message_id":"42","history":[{"seq":7,"from":"IDLE","to":"WORKING","reason":"legacy work","ts":123.4,"message_id":"42"}]}"#;
        fs::write(&cfg.state_snapshot_file, v1).unwrap();
        let s_v1 = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(s_v1.version, 2);
        assert_eq!(s_v1.state, ChatState::Working);
        assert_eq!(s_v1.prev_state, Some(ChatState::Idle));
        assert_eq!(s_v1.seq, 7);
        assert_eq!(s_v1.ts, 123.457);
        assert_eq!(s_v1.message_id, "42");
        assert!(s_v1.active_tasks.is_empty());
        assert!(s_v1.seen_event_ids.is_empty());
        assert_eq!(s_v1.history.len(), 1);

        // Invalid state string -> Idle default.
        fs::write(&cfg.state_snapshot_file, r#"{"state":"BOGUS"}"#).unwrap();
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file),
            ChatSnapshot::default()
        );

        // Invalid seq type (bool/float) safely falls back to 0.
        fs::write(
            &cfg.state_snapshot_file,
            r#"{"state":"WORKING","seq":true,"ts":-5.0}"#,
        )
        .unwrap();
        let s_bad_num = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(s_bad_num.state, ChatState::Working);
        assert_eq!(s_bad_num.seq, 0);
        assert_eq!(s_bad_num.ts, 0.0);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn secret_in_reason_is_redacted_in_snapshot_and_event_jsonl() {
        let cfg = temp_cfg("redact");
        let fake_bearer = format!("{} {}.{}", "Bearer", "eyJhbGciOiJIUzI1NiJ9", "FAKE_PAYLOAD");
        let fake_sk = ["sk", "proj", "FAKE_KEY_0123456789abcdef"].join("-");
        let reason = format!("deploy {fake_bearer} key={fake_sk}");

        apply_status_at(&cfg, "working", &reason, 3000.0).unwrap();

        let snap_raw = fs::read_to_string(&cfg.state_snapshot_file).unwrap();
        let ev_raw = fs::read_to_string(&cfg.state_events_file).unwrap();
        for leak in ["eyJhbGciOiJIUzI1NiJ9", "FAKE_PAYLOAD", "FAKE_KEY_0123456789abcdef"] {
            assert!(!snap_raw.contains(leak), "snapshot leaked secret: {snap_raw}");
            assert!(!ev_raw.contains(leak), "event log leaked secret: {ev_raw}");
        }
        assert!(snap_raw.contains("Bearer [REDACTED]"));
        assert!(snap_raw.contains("[REDACTED_API_KEY]"));
        assert!(ev_raw.contains("Bearer [REDACTED]"));
        assert!(ev_raw.contains("[REDACTED_API_KEY]"));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn invalid_status_is_rejected_without_touching_disk() {
        let cfg = temp_cfg("bad-status");
        let err = apply_status_at(&cfg, "bogus", "nope", 1.0).unwrap_err();
        assert_eq!(err, FsmError::UnknownStateOrEvent("bogus".to_string()));
        assert!(!cfg.state_snapshot_file.exists());
        assert!(!cfg.state_events_file.exists());
        assert!(!cfg.presence_file.exists());
        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn append_event_jsonl_rotates_and_preserves_0600() {
        let cfg = temp_cfg("rotate");
        for seq in 1..=10u64 {
            let evt = TransitionEvent {
                version: CHAT_STATE_VERSION,
                seq,
                event_id: format!("ev-{seq}"),
                from: ChatState::Idle,
                to: ChatState::Working,
                reason: format!("step-{seq}"),
                ts: seq as f64,
                message_id: String::new(),
                task_op: None,
                task_id: String::new(),
                task_state: None,
            };
            append_event_jsonl_bounded(&cfg.state_events_file, &evt, 3, 5, 1024 * 1024).unwrap();
        }
        assert_mode_0600(&cfg.state_events_file);
        let raw = fs::read_to_string(&cfg.state_events_file).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert!(lines.len() <= 5, "expected bounded lines, got {}", lines.len());
        assert!(lines.last().unwrap().contains("\"seq\":10"));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn settle_state_on_send_settles_working_and_received_only_when_active_tasks_empty() {
        let cfg = temp_cfg("settle");

        // Positive 1: WORKING with empty active_tasks -> settles to IDLE + updates presence.json.
        apply_status_at(&cfg, "working", "quick reply", 100.0).unwrap();
        assert!(settle_state_on_send_at(&cfg, 105.0).unwrap());
        let snap1 = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(snap1.state, ChatState::Idle);
        assert_eq!(snap1.prev_state, Some(ChatState::Done));
        let pres1 = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(pres1.state, "done");
        assert_eq!(pres1.text, PRESENCE_DEFAULT_TEXT);

        // Positive 2: RECEIVED with empty active_tasks -> settles directly to IDLE.
        let recv_snap = ChatSnapshot {
            state: ChatState::Received,
            prev_state: Some(ChatState::Idle),
            reason: "incoming".to_string(),
            ts: 200.0,
            seq: 5,
            message_id: "999".to_string(),
            ..ChatSnapshot::default()
        };
        save_snapshot_atomic(&cfg.state_snapshot_file, &recv_snap).unwrap();
        assert!(settle_state_on_send_at(&cfg, 205.0).unwrap());
        let snap2 = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(snap2.state, ChatState::Idle);
        assert_eq!(snap2.prev_state, Some(ChatState::Received));

        // Negative 1: WORKING with non-empty active_tasks MUST NOT settle.
        let mut active_tasks = BTreeMap::new();
        active_tasks.insert(
            "build-job".to_string(),
            TaskEntry {
                state: ChatState::Working,
                reason: "cargo build".to_string(),
                ts: 300.0,
                message_id: String::new(),
            },
        );
        let busy_snap = ChatSnapshot {
            state: ChatState::Working,
            prev_state: Some(ChatState::Idle),
            reason: "cargo build".to_string(),
            ts: 300.0,
            seq: 7,
            active_tasks,
            ..ChatSnapshot::default()
        };
        save_snapshot_atomic(&cfg.state_snapshot_file, &busy_snap).unwrap();
        assert!(!settle_state_on_send_at(&cfg, 305.0).unwrap());
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Working
        );

        // Negative 2: WARN and NEED_INPUT MUST NOT auto-settle.
        for preserved in [ChatState::Warn, ChatState::NeedInput, ChatState::Idle] {
            let st_snap = ChatSnapshot {
                state: preserved,
                ts: 400.0,
                seq: 10,
                ..ChatSnapshot::default()
            };
            save_snapshot_atomic(&cfg.state_snapshot_file, &st_snap).unwrap();
            assert!(
                !settle_state_on_send_at(&cfg, 405.0).unwrap(),
                "state {preserved} must not auto-settle on send"
            );
            assert_eq!(
                read_snapshot_or_default(&cfg.state_snapshot_file).state,
                preserved
            );
        }

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn topic_state_writes_0600_and_handles_missing_or_corrupt_files() {
        let cfg = temp_cfg("topic-state");
        assert_eq!(read_topic_state(&cfg.topic_state_file), TopicState::default());

        let saved = write_topic_state(&cfg.topic_state_file, "施工中｜背景任務\n多行", 1234.5678).unwrap();
        assert_eq!(saved.topic, "施工中｜背景任務 多行");
        assert_eq!(saved.ts, 1234.568);
        assert_mode_0600(&cfg.topic_state_file);
        assert_eq!(read_topic_state(&cfg.topic_state_file), saved);

        fs::write(&cfg.topic_state_file, b"{corrupt").unwrap();
        assert_eq!(read_topic_state(&cfg.topic_state_file), TopicState::default());

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn check_stale_working_state_triggers_at_timeout_and_ignores_fresh_or_non_working() {
        let cfg = temp_cfg("watchdog");

        // Negative: IDLE does not trigger.
        let (fired_idle, snap_idle) =
            check_stale_working_state(&cfg, 5000.0, STUCK_WORKING_TIMEOUT_S).unwrap();
        assert!(!fired_idle);
        assert_eq!(snap_idle.state, ChatState::Idle);

        // Positive setup: enter WORKING at t=1000.0.
        apply_status_at(&cfg, "working", "long task", 1000.0).unwrap();

        // Negative: 1 second before threshold does NOT trigger.
        let (fired_early, snap_early) = check_stale_working_state(
            &cfg,
            1000.0 + STUCK_WORKING_TIMEOUT_S - 1.0,
            STUCK_WORKING_TIMEOUT_S,
        )
        .unwrap();
        assert!(!fired_early);
        assert_eq!(snap_early.state, ChatState::Working);

        // Positive: at exact threshold -> transitions WORKING -> WARN with working_timeout.
        let (fired_due, snap_due) = check_stale_working_state(
            &cfg,
            1000.0 + STUCK_WORKING_TIMEOUT_S,
            STUCK_WORKING_TIMEOUT_S,
        )
        .unwrap();
        assert!(fired_due);
        assert_eq!(snap_due.state, ChatState::Warn);
        assert_eq!(snap_due.reason, "working_timeout");
        assert_mode_0600(&cfg.state_snapshot_file);
        assert_mode_0600(&cfg.presence_file);
        let pres = read_presence_or_default(&cfg.presence_file);
        assert_eq!(pres.state, "warn");
        assert_eq!(pres.discord_status, "idle");

        // Negative: calling again while already WARN is a no-op.
        let (fired_again, snap_again) = check_stale_working_state(
            &cfg,
            1000.0 + STUCK_WORKING_TIMEOUT_S * 3.0,
            STUCK_WORKING_TIMEOUT_S,
        )
        .unwrap();
        assert!(!fired_again);
        assert_eq!(snap_again.state, ChatState::Warn);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn history_tail_contains_id_refuses_fifo_without_blocking() {
        use std::sync::mpsc;
        use std::time::Duration;

        let cfg = temp_cfg("fifo-tail");
        let fifo = cfg.history_file.clone();
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed");

        let (tx, rx) = mpsc::channel();
        let fifo_c = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(history_tail_contains_id(&fifo_c, "msg-1"));
        });
        let res = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("history_tail_contains_id blocked on FIFO");
        let _ = fs::remove_dir_all(&cfg.data_dir);
        assert!(
            res.is_err(),
            "history_tail_contains_id must refuse FIFO, got {res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn append_history_record_refuses_fifo_with_empty_and_nonempty_id() {
        use std::sync::mpsc;
        use std::time::Duration;

        let cfg = temp_cfg("fifo-append");
        let fifo = cfg.history_file.clone();
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed");

        for id in ["", "msg-fifo-1"] {
            let rec = HistoryRecord {
                id: id.to_string(),
                ts: "2026-12-30T00:00:00Z".to_string(),
                author: "assistant".to_string(),
                author_id: "1".to_string(),
                is_bot: true,
                is_webhook: false,
                channel_id: "2".to_string(),
                content: "hello".to_string(),
                images: Vec::new(),
                audio: Vec::new(),
                files: Vec::new(),
                source: "outbound".to_string(),
                embeds_text: String::new(),
            };
            let (tx, rx) = mpsc::channel();
            let fifo_c = fifo.clone();
            std::thread::spawn(move || {
                let _ = tx.send(append_history_record(&fifo_c, &rec));
            });
            let res = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("append_history_record blocked on FIFO");
            assert!(
                res.is_err(),
                "append_history_record(id={id:?}) must refuse FIFO, got {res:?}"
            );
        }
        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn settle_auto_clears_working_timeout_warn_and_preserves_manual_or_busy_warn() {
        let cfg = temp_cfg("settle-working-timeout");

        // Positive 1: watchdog-generated WARN (`reason = "working_timeout"`, no active_tasks)
        // auto-settles to IDLE (`working_timeout_recovered`) and resets presence.json.
        apply_status_at(&cfg, "working", "long task", 1000.0).unwrap();
        let (fired, warned) = check_stale_working_state(
            &cfg,
            1000.0 + STUCK_WORKING_TIMEOUT_S,
            STUCK_WORKING_TIMEOUT_S,
        )
        .unwrap();
        assert!(fired);
        assert_eq!(warned.state, ChatState::Warn);
        assert_eq!(warned.reason, "working_timeout");

        let outcome = settle_state_for_send_at(&cfg, 3000.0).unwrap();
        assert_eq!(outcome, SettleOutcome::Transitioned);
        let recovered = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(recovered.state, ChatState::Idle);
        assert_eq!(recovered.prev_state, Some(ChatState::Warn));
        assert_eq!(recovered.reason, "working_timeout_recovered");
        assert!(recovered.message_id.is_empty());
        let pres = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(pres.state, "done");
        assert_eq!(pres.discord_status, "online");
        assert_eq!(pres.text, PRESENCE_DEFAULT_TEXT);
        let ev_raw = fs::read_to_string(&cfg.state_events_file).unwrap();
        assert!(
            ev_raw.contains("\"from\":\"WARN\",\"to\":\"IDLE\",\"reason\":\"working_timeout_recovered\""),
            "missing recovery event in {ev_raw}"
        );

        // Positive 2: full real lifecycle where a stale timed-out turn holds `message_id = "msg-old"`,
        // a new user message arrives (`mark_message_received_at` returns Ok(false) because state is WARN),
        // and the bot's reply echo referencing `"msg-new"` STILL recovers `WARN(working_timeout) -> IDLE`
        // and heals `presence.json` back to `PRESENCE_DEFAULT_TEXT`.
        assert!(mark_message_received_at(&cfg, "msg-old", 3100.0).unwrap());
        assert!(promote_received_to_working_at(&cfg, 0, 3101.0).unwrap());
        let (fired_old, warned_old) = check_stale_working_state(
            &cfg,
            3101.0 + STUCK_WORKING_TIMEOUT_S,
            STUCK_WORKING_TIMEOUT_S,
        )
        .unwrap();
        assert!(fired_old);
        assert_eq!(warned_old.state, ChatState::Warn);
        assert_eq!(warned_old.reason, "working_timeout");
        assert_eq!(warned_old.message_id, "msg-old");
        assert!(!mark_message_received_at(&cfg, "msg-new", 5000.0).unwrap());
        assert!(should_settle_on_bot_echo(&warned_old, Some("msg-new"), 0));
        assert_eq!(
            settle_state_for_bot_echo_at(&cfg, Some("msg-new"), 0, 5005.0).unwrap(),
            SettleOutcome::Transitioned
        );
        let recovered_echo = read_snapshot_or_default(&cfg.state_snapshot_file);
        assert_eq!(recovered_echo.state, ChatState::Idle);
        assert_eq!(recovered_echo.prev_state, Some(ChatState::Warn));
        assert_eq!(recovered_echo.reason, "working_timeout_recovered");
        assert!(recovered_echo.message_id.is_empty());
        let pres_echo = try_read_valid_presence(&cfg.presence_file).unwrap();
        assert_eq!(pres_echo.state, "done");
        assert_eq!(pres_echo.discord_status, "online");
        assert_eq!(pres_echo.text, PRESENCE_DEFAULT_TEXT);

        // Negative 1: manual / incident WARN (`reason != "working_timeout"`) MUST remain preserved
        // across send settle AND bot-echo settle (both matching and mismatching `ref_id`).
        for reason in ["netlog down", "status:warn", ""] {
            let warn_snap = ChatSnapshot {
                state: ChatState::Warn,
                prev_state: Some(ChatState::Working),
                reason: reason.to_string(),
                message_id: "msg-incident".to_string(),
                ts: 5200.0,
                seq: 20,
                ..ChatSnapshot::default()
            };
            save_snapshot_atomic(&cfg.state_snapshot_file, &warn_snap).unwrap();
            assert_eq!(
                settle_state_for_send_at(&cfg, 5205.0).unwrap(),
                SettleOutcome::Preserved(ChatState::Warn),
                "manual/incident WARN reason={reason:?} must stay preserved on send"
            );
            assert_eq!(
                settle_state_for_bot_echo_at(&cfg, Some("msg-incident"), 0, 5206.0).unwrap(),
                SettleOutcome::Preserved(ChatState::Warn),
                "manual/incident WARN reason={reason:?} must stay preserved on matching echo"
            );
            assert_eq!(
                settle_state_for_bot_echo_at(&cfg, Some("msg-other"), 0, 5207.0).unwrap(),
                SettleOutcome::Preserved(ChatState::Warn),
                "manual/incident WARN reason={reason:?} must stay preserved on mismatching echo"
            );
            assert_eq!(
                read_snapshot_or_default(&cfg.state_snapshot_file).state,
                ChatState::Warn
            );
        }

        // Negative 2: `working_timeout` WARN with non-empty `active_tasks` MUST remain preserved
        // on both send settle and bot-echo settle.
        let mut active_tasks = BTreeMap::new();
        active_tasks.insert(
            "bg-build".to_string(),
            TaskEntry {
                state: ChatState::Working,
                reason: "cargo build".to_string(),
                ts: 5300.0,
                message_id: String::new(),
            },
        );
        let busy_warn = ChatSnapshot {
            state: ChatState::Warn,
            prev_state: Some(ChatState::Working),
            reason: "working_timeout".to_string(),
            message_id: "msg-old".to_string(),
            ts: 5300.0,
            seq: 25,
            active_tasks,
            ..ChatSnapshot::default()
        };
        save_snapshot_atomic(&cfg.state_snapshot_file, &busy_warn).unwrap();
        assert_eq!(
            settle_state_for_send_at(&cfg, 5305.0).unwrap(),
            SettleOutcome::Preserved(ChatState::Warn)
        );
        assert_eq!(
            settle_state_for_bot_echo_at(&cfg, Some("msg-new"), 0, 5306.0).unwrap(),
            SettleOutcome::Preserved(ChatState::Warn)
        );
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Warn
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }
}
