//! Zero-dependency FSM v2 core matching `coo/debian/chief-discord.py`.
//!
//! Provides:
//! - Type-safe [`ChatState`] enum with exhaustive transition rules.
//! - Pure, idempotent [`compute_transition`] with bounded history and dedup ring buffers.
//! - Per-task lifecycle helpers ([`start_task`] / [`finish_task`]) with priority derivation.
//! - Deterministic event log replay ([`replay_events`]).
//! - Zero-dependency secret redaction ([`redact_secrets`]).
//! - Atomic `0600` persistence ([`write_atomic_private`]).
//! - Bounded exhaustive BFS model checker ([`verify_model`]).
//! - Verbatim `stateDiagram-v2` exporter ([`build_mermaid`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

mod spec_gen;
pub mod task_fsm;
mod task_spec_gen;
pub mod typestate;
pub mod verify_specs;

pub use spec_gen::{
    ALL_STATES, CHAT_FSM_SPEC_SHA256, CHAT_STATE_ACTIVE_TASKS_MAX, CHAT_STATE_EVENT_ID_MAX_LEN,
    CHAT_STATE_HISTORY_MAX, CHAT_STATE_MESSAGE_ID_MAX_LEN, CHAT_STATE_REASON_MAX_LEN,
    CHAT_STATE_SEEN_EVENT_IDS_MAX, CHAT_STATE_TASK_ID_MAX_LEN, CHAT_STATE_VERSION, ChatState,
    EVENT_ALIASES, INITIAL_STATE, TASK_PRIORITY,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl ChatState {
    /// Parses either a canonical state name (case-insensitive) or a known event alias.
    pub fn parse_state_or_event(input: &str) -> Result<ChatState, FsmError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(FsmError::UnknownStateOrEvent(input.to_string()));
        }
        let upper = trimmed.to_ascii_uppercase();
        for state in ALL_STATES {
            if state.as_str() == upper {
                return Ok(state);
            }
        }
        let lower = trimmed.to_ascii_lowercase();
        for (alias, target) in EVENT_ALIASES {
            if alias == lower {
                return Ok(target);
            }
        }
        Err(FsmError::UnknownStateOrEvent(input.to_string()))
    }
}

impl fmt::Display for ChatState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ChatState {
    type Err = FsmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let upper = s.trim().to_ascii_uppercase();
        for state in ALL_STATES {
            if state.as_str() == upper {
                return Ok(state);
            }
        }
        Err(FsmError::UnknownStateOrEvent(s.to_string()))
    }
}

#[inline]
pub const fn all_states() -> [ChatState; 6] {
    ChatState::all_states()
}

#[inline]
pub const fn allowed_targets(state: ChatState) -> &'static [ChatState] {
    state.allowed_targets()
}

#[inline]
pub const fn is_allowed_transition(from: ChatState, to: ChatState) -> bool {
    from.is_allowed_transition(to)
}

/// Task lifecycle action recorded in [`TransitionEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskOp {
    Start,
    Finish,
}

impl TaskOp {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            TaskOp::Start => "start",
            TaskOp::Finish => "finish",
        }
    }
}

impl fmt::Display for TaskOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by FSM transitions, replay, model checking, and atomic persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsmError {
    InvalidTransition {
        from: ChatState,
        to: ChatState,
    },
    UnknownStateOrEvent(String),
    EmptyTaskId,
    InvalidTaskState(ChatState),
    ReplayStateMismatch {
        index: usize,
        expected: ChatState,
        found: ChatState,
    },
    ModelCheckFailed(String),
    Io {
        kind: io::ErrorKind,
        message: String,
    },
}

impl fmt::Display for FsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsmError::InvalidTransition { from, to } => {
                write!(f, "invalid chat state transition: {from} -> {to}")
            }
            FsmError::UnknownStateOrEvent(raw) => {
                write!(f, "unknown chat state or event '{raw}'")
            }
            FsmError::EmptyTaskId => f.write_str("task_id must not be empty"),
            FsmError::InvalidTaskState(st) => {
                write!(f, "invalid task state '{st}'")
            }
            FsmError::ReplayStateMismatch {
                index,
                expected,
                found,
            } => write!(
                f,
                "replay state mismatch at index {index}: expected '{expected}', event has '{found}'"
            ),
            FsmError::ModelCheckFailed(msg) => write!(f, "model check failed: {msg}"),
            FsmError::Io { message, .. } => write!(f, "io error: {message}"),
        }
    }
}

impl Error for FsmError {}

impl From<io::Error> for FsmError {
    fn from(err: io::Error) -> Self {
        FsmError::Io {
            kind: err.kind(),
            message: err.to_string(),
        }
    }
}

/// Active background task tracked in [`ChatSnapshot::active_tasks`].
#[derive(Debug, Clone, PartialEq)]
pub struct TaskEntry {
    pub state: ChatState,
    pub reason: String,
    pub ts: f64,
    pub message_id: String,
}

/// Bounded ring-buffer history item in [`ChatSnapshot::history`].
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    pub seq: u64,
    pub from: ChatState,
    pub to: ChatState,
    pub reason: String,
    pub ts: f64,
    pub message_id: String,
}

/// Immutable event record emitted by every state-changing transition.
#[derive(Debug, Clone, PartialEq)]
pub struct TransitionEvent {
    pub version: u32,
    pub seq: u64,
    pub event_id: String,
    pub from: ChatState,
    pub to: ChatState,
    pub reason: String,
    pub ts: f64,
    pub message_id: String,
    pub task_op: Option<TaskOp>,
    pub task_id: String,
    pub task_state: Option<ChatState>,
}

impl TransitionEvent {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(192);
        out.push_str("{\"version\":");
        out.push_str(&self.version.to_string());
        out.push_str(",\"seq\":");
        out.push_str(&self.seq.to_string());
        out.push_str(",\"event_id\":");
        push_json_str(&mut out, &self.event_id);
        out.push_str(",\"from\":");
        push_json_str(&mut out, self.from.as_str());
        out.push_str(",\"to\":");
        push_json_str(&mut out, self.to.as_str());
        out.push_str(",\"reason\":");
        push_json_str(&mut out, &self.reason);
        out.push_str(",\"ts\":");
        push_json_f64(&mut out, self.ts);
        out.push_str(",\"message_id\":");
        push_json_str(&mut out, &self.message_id);
        out.push_str(",\"task_op\":");
        push_json_str(&mut out, self.task_op.map_or("", TaskOp::as_str));
        out.push_str(",\"task_id\":");
        push_json_str(&mut out, &self.task_id);
        out.push_str(",\"task_state\":");
        push_json_str(&mut out, self.task_state.map_or("", ChatState::as_str));
        out.push('}');
        out
    }
}

/// Complete FSM v2 snapshot persisted to `state-snapshot.json`.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatSnapshot {
    pub version: u32,
    pub state: ChatState,
    pub prev_state: Option<ChatState>,
    pub reason: String,
    pub ts: f64,
    pub seq: u64,
    pub message_id: String,
    pub active_tasks: BTreeMap<String, TaskEntry>,
    pub seen_event_ids: VecDeque<String>,
    pub history: VecDeque<HistoryEntry>,
}

impl Default for ChatSnapshot {
    fn default() -> Self {
        Self {
            version: CHAT_STATE_VERSION,
            state: INITIAL_STATE,
            prev_state: None,
            reason: String::new(),
            ts: 0.0,
            seq: 0,
            message_id: String::new(),
            active_tasks: BTreeMap::new(),
            seen_event_ids: VecDeque::new(),
            history: VecDeque::new(),
        }
    }
}

impl ChatSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"version\":");
        out.push_str(&self.version.to_string());
        out.push_str(",\"state\":");
        push_json_str(&mut out, self.state.as_str());
        out.push_str(",\"prev_state\":");
        push_json_str(&mut out, self.prev_state.map_or("", ChatState::as_str));
        out.push_str(",\"reason\":");
        push_json_str(&mut out, &self.reason);
        out.push_str(",\"ts\":");
        push_json_f64(&mut out, self.ts);
        out.push_str(",\"seq\":");
        out.push_str(&self.seq.to_string());
        out.push_str(",\"message_id\":");
        push_json_str(&mut out, &self.message_id);
        out.push_str(",\"history\":[");
        for (i, h) in self.history.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"seq\":");
            out.push_str(&h.seq.to_string());
            out.push_str(",\"from\":");
            push_json_str(&mut out, h.from.as_str());
            out.push_str(",\"to\":");
            push_json_str(&mut out, h.to.as_str());
            out.push_str(",\"reason\":");
            push_json_str(&mut out, &h.reason);
            out.push_str(",\"ts\":");
            push_json_f64(&mut out, h.ts);
            out.push_str(",\"message_id\":");
            push_json_str(&mut out, &h.message_id);
            out.push('}');
        }
        out.push_str("],\"active_tasks\":{");
        for (i, (tid, entry)) in self.active_tasks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, tid);
            out.push_str(":{\"state\":");
            push_json_str(&mut out, entry.state.as_str());
            out.push_str(",\"reason\":");
            push_json_str(&mut out, &entry.reason);
            out.push_str(",\"ts\":");
            push_json_f64(&mut out, entry.ts);
            out.push_str(",\"message_id\":");
            push_json_str(&mut out, &entry.message_id);
            out.push('}');
        }
        out.push_str("},\"seen_event_ids\":[");
        for (i, eid) in self.seen_event_ids.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, eid);
        }
        out.push_str("]}");
        out
    }
}

/// Summary report returned by [`verify_model`] and [`verify_transition_table`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCheckReport {
    pub ok: bool,
    pub states_checked: usize,
    pub edges_checked: usize,
    pub interleavings_checked: usize,
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_f64(out: &mut String, val: f64) {
    let safe = safe_ts(val);
    if safe.fract() == 0.0 {
        use std::fmt::Write as _;
        let _ = write!(out, "{safe:.1}");
    } else {
        out.push_str(&safe.to_string());
    }
}

#[inline]
fn safe_ts(val: f64) -> f64 {
    if !val.is_finite() || val < 0.0 {
        return 0.0;
    }
    let rounded = (val * 1000.0).round() / 1000.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
fn is_token_byte(b: u8) -> bool {
    is_ident_byte(b) || b == b'.'
}

#[inline]
fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !is_ident_byte(bytes[idx - 1])
}

#[inline]
fn is_bearer_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b')' | b']' | b'}' | b';')
}

fn redact_webhooks(input: &str) -> String {
    const PREFIXES: [&str; 6] = [
        "https://discord.com/api/webhooks/",
        "https://discordapp.com/api/webhooks/",
        "https://ptb.discord.com/api/webhooks/",
        "https://canary.discord.com/api/webhooks/",
        "https://ptb.discordapp.com/api/webhooks/",
        "https://canary.discordapp.com/api/webhooks/",
    ];
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched = None;
        for prefix in PREFIXES {
            if bytes[i..].starts_with(prefix.as_bytes()) {
                matched = Some(prefix.len());
                break;
            }
        }
        if let Some(plen) = matched {
            let id_start = i + plen;
            let mut id_end = id_start;
            while id_end < bytes.len() && bytes[id_end].is_ascii_digit() {
                id_end += 1;
            }
            if id_end > id_start && id_end < bytes.len() && bytes[id_end] == b'/' {
                let tok_start = id_end + 1;
                let mut tok_end = tok_start;
                while tok_end < bytes.len() && is_ident_byte(bytes[tok_end]) {
                    tok_end += 1;
                }
                if tok_end > tok_start {
                    out.extend_from_slice(b"[REDACTED_WEBHOOK]");
                    i = tok_end;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn starts_with_redacted_ws(slice: &[u8]) -> bool {
    let mut k = 0;
    while k < slice.len() && slice[k].is_ascii_whitespace() {
        k += 1;
    }
    slice[k..].starts_with(b"[REDACTED")
}

fn match_auth_scheme(slice: &[u8]) -> Option<usize> {
    const SCHEMES: [&[u8]; 5] = [b"digest", b"basic", b"bearer", b"bot", b"token"];
    for scheme in SCHEMES {
        if slice.len() > scheme.len()
            && slice[..scheme.len()].eq_ignore_ascii_case(scheme)
            && slice[scheme.len()].is_ascii_whitespace()
        {
            let mut end = scheme.len();
            while end < slice.len() && slice[end].is_ascii_whitespace() {
                end += 1;
            }
            return Some(end);
        }
    }
    None
}

fn redact_http_headers(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_word_boundary_before(bytes, i) {
            // 1) Authorization: (Digest <rest-of-line> | [Basic|Bearer|Bot|Token] <token>)
            if i + 13 <= bytes.len() && bytes[i..i + 13].eq_ignore_ascii_case(b"authorization") {
                let mut pos = i + 13;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == b':' {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    let after_colon = &bytes[pos..];
                    // Digest consumes up to \r or \n.
                    if after_colon.len() > 6
                        && after_colon[..6].eq_ignore_ascii_case(b"digest")
                        && after_colon[6].is_ascii_whitespace()
                    {
                        let mut val_start = pos + 6;
                        while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                            val_start += 1;
                        }
                        if val_start < bytes.len() && !starts_with_redacted_ws(&bytes[val_start..]) {
                            let mut val_end = val_start;
                            while val_end < bytes.len()
                                && bytes[val_end] != b'\r'
                                && bytes[val_end] != b'\n'
                            {
                                val_end += 1;
                            }
                            if val_end > val_start {
                                out.extend_from_slice(&bytes[i..val_start]);
                                out.extend_from_slice(b"[REDACTED]");
                                i = val_end;
                                continue;
                            }
                        }
                    } else if !starts_with_redacted_ws(after_colon) {
                        let scheme_len = match_auth_scheme(after_colon).unwrap_or(0);
                        let val_start = pos + scheme_len;
                        if val_start < bytes.len()
                            && !starts_with_redacted_ws(&bytes[val_start..])
                            && !is_bearer_delim(bytes[val_start])
                        {
                            let mut val_end = val_start;
                            while val_end < bytes.len() && !is_bearer_delim(bytes[val_end]) {
                                val_end += 1;
                            }
                            if val_end > val_start {
                                out.extend_from_slice(&bytes[i..val_start]);
                                out.extend_from_slice(b"[REDACTED]");
                                i = val_end;
                                continue;
                            }
                        }
                    }
                }
            }

            // 2) Set-Cookie: <name=val or value up to ; / \r / \n>
            if i + 10 <= bytes.len() && bytes[i..i + 10].eq_ignore_ascii_case(b"set-cookie") {
                let mut pos = i + 10;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == b':' {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos < bytes.len() && !starts_with_redacted_ws(&bytes[pos..]) {
                        let mut val_end = pos;
                        while val_end < bytes.len()
                            && !matches!(bytes[val_end], b';' | b'\r' | b'\n')
                        {
                            val_end += 1;
                        }
                        if val_end > pos {
                            out.extend_from_slice(&bytes[i..pos]);
                            out.extend_from_slice(b"[REDACTED]");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }

            // 3) Cookie: <k1=v1; k2=v2; ...> (word boundary prevents matching Set-Cookie)
            if i + 6 <= bytes.len() && bytes[i..i + 6].eq_ignore_ascii_case(b"cookie") {
                let mut pos = i + 6;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == b':' {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos < bytes.len()
                        && !starts_with_redacted_ws(&bytes[pos..])
                        && !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n' | b';')
                    {
                        let mut val_end = pos;
                        while val_end < bytes.len()
                            && !matches!(bytes[val_end], b' ' | b'\t' | b'\r' | b'\n' | b';')
                        {
                            val_end += 1;
                        }
                        loop {
                            if val_end < bytes.len() && bytes[val_end] == b';' {
                                let mut next = val_end + 1;
                                while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
                                    next += 1;
                                }
                                let seg_start = next;
                                while next < bytes.len()
                                    && !matches!(bytes[next], b' ' | b'\t' | b'\r' | b'\n' | b';')
                                {
                                    next += 1;
                                }
                                if next > seg_start {
                                    val_end = next;
                                    continue;
                                }
                            }
                            break;
                        }
                        if val_end > pos {
                            out.extend_from_slice(&bytes[i..pos]);
                            out.extend_from_slice(b"[REDACTED]");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn redact_interaction_callbacks(input: &str) -> String {
    const MARKER: &[u8] = b"/interactions/";
    const SUFFIX: &[u8] = b"/callback";
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(MARKER) {
            let id_start = i + MARKER.len();
            let mut id_end = id_start;
            while id_end < bytes.len() && bytes[id_end].is_ascii_digit() {
                id_end += 1;
            }
            if id_end > id_start && id_end < bytes.len() && bytes[id_end] == b'/' {
                let tok_start = id_end + 1;
                let mut tok_end = tok_start;
                while tok_end < bytes.len()
                    && bytes[tok_end] != b'/'
                    && !bytes[tok_end].is_ascii_whitespace()
                {
                    tok_end += 1;
                }
                if tok_end > tok_start && bytes[tok_end..].starts_with(SUFFIX) {
                    out.extend_from_slice(b"/interactions/[ID]/[REDACTED]/callback");
                    i = tok_end + SUFFIX.len();
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn redact_bot_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_word_boundary_before(bytes, i)
            && i + 3 <= bytes.len()
            && bytes[i..i + 3].eq_ignore_ascii_case(b"bot")
        {
            let mut ws = i + 3;
            while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                ws += 1;
            }
            if ws > i + 3 && ws < bytes.len() && !bytes[ws..].starts_with(b"[REDACTED") {
                let mut tok_end = ws;
                while tok_end < bytes.len() && is_token_byte(bytes[tok_end]) {
                    tok_end += 1;
                }
                if tok_end - ws >= 16 {
                    out.extend_from_slice(&bytes[i..i + 3]);
                    out.extend_from_slice(b" [REDACTED]");
                    i = tok_end;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn redacted_placeholder_len(slice: &[u8]) -> Option<usize> {
    if !slice.starts_with(b"[REDACTED") {
        return None;
    }
    let mut k = b"[REDACTED".len();
    if k < slice.len() && slice[k] == b']' {
        return Some(k + 1);
    }
    if k < slice.len() && (slice[k] == b'_' || slice[k] == b':') {
        k += 1;
        let label_start = k;
        while k < slice.len()
            && (slice[k].is_ascii_uppercase() || slice[k] == b'_' || slice[k] == b':')
        {
            k += 1;
        }
        if k > label_start && k < slice.len() && slice[k] == b']' {
            return Some(k + 1);
        }
    }
    None
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_word_boundary_before(bytes, i)
            && i + 6 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"Bearer")
        {
            let mut ws = i + 6;
            while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                ws += 1;
            }
            if ws > i + 6 && ws < bytes.len() && !is_bearer_delim(bytes[ws]) {
                if let Some(plen) = redacted_placeholder_len(&bytes[ws..]) {
                    let end = ws + plen;
                    if end == bytes.len() || is_bearer_delim(bytes[end]) {
                        out.extend_from_slice(&bytes[i..end]);
                        i = end;
                        continue;
                    }
                }
                let mut tok_end = ws;
                while tok_end < bytes.len() && !is_bearer_delim(bytes[tok_end]) {
                    tok_end += 1;
                }
                out.extend_from_slice(&bytes[i..i + 6]);
                out.extend_from_slice(b" [REDACTED]");
                i = tok_end;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn redact_prefixed_keys(
    input: &str,
    prefix: &[u8],
    min_tail: usize,
    allow_dot: bool,
    require_boundary: bool,
    replacement: &[u8],
) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let boundary_ok = !require_boundary || i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_ok && bytes[i..].starts_with(prefix) {
            let start = i + prefix.len();
            let mut end = start;
            while end < bytes.len() {
                let b = bytes[end];
                if is_ident_byte(b) || (allow_dot && b == b'.') {
                    end += 1;
                } else {
                    break;
                }
            }
            if allow_dot {
                while end > start && bytes[end - 1] == b'.' {
                    end -= 1;
                }
            }
            if end - start >= min_tail {
                out.extend_from_slice(replacement);
                i = end;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn redact_three_segment_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_token_byte(bytes[i]) {
            let mut end = i;
            while end < bytes.len() && is_token_byte(bytes[end]) {
                end += 1;
            }
            // Exclude trailing sentence periods from token classification.
            let mut core_end = end;
            while core_end > i && bytes[core_end - 1] == b'.' {
                core_end -= 1;
            }
            if is_discord_three_segment_token(&bytes[i..core_end]) {
                out.extend_from_slice(b"[REDACTED_DISCORD_TOKEN]");
                out.extend_from_slice(&bytes[core_end..end]);
            } else {
                out.extend_from_slice(&bytes[i..end]);
            }
            i = end;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn is_discord_three_segment_token(slice: &[u8]) -> bool {
    let mut parts = slice.split(|&b| b == b'.');
    let (Some(p0), Some(p1), Some(p2), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p0.len() >= 16
        && p1.len() >= 4
        && p2.len() >= 16
        && p0.iter().all(|&b| is_ident_byte(b))
        && p1.iter().all(|&b| is_ident_byte(b))
        && p2.iter().all(|&b| is_ident_byte(b))
}

fn redact_key_query_param(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == b'?' || bytes[i] == b'&') && bytes[i + 1..].starts_with(b"key=") {
            let val_start = i + 5;
            if !bytes[val_start..].starts_with(b"[REDACTED") {
                let mut val_end = val_start;
                while val_end < bytes.len()
                    && !matches!(bytes[val_end], b'&' | b'"' | b'\'' | b'<' | b'>')
                    && !bytes[val_end].is_ascii_whitespace()
                {
                    val_end += 1;
                }
                if val_end > val_start {
                    out.extend_from_slice(&bytes[i..val_start]);
                    out.extend_from_slice(b"[REDACTED]");
                    i = val_end;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

/// Returns `true` if `input` contains any PEM private key begin marker
/// (`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`), including truncated/dangling headers.
pub fn has_pem_private_key_begin(input: &str) -> bool {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const BEGIN_SUFFIX: &str = "PRIVATE KEY-----";
    let mut rest = input;
    while let Some(b_rel) = rest.find(BEGIN_PREFIX) {
        let after_begin = &rest[b_rel + BEGIN_PREFIX.len()..];
        let Some(bs_rel) = after_begin.find(BEGIN_SUFFIX) else {
            return false;
        };
        let label = &after_begin[..bs_rel];
        let valid_label = label.is_empty()
            || (label.ends_with(' ')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' '));
        if valid_label {
            return true;
        }
        rest = after_begin;
    }
    false
}

fn redact_pem_private_keys(input: &str) -> String {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const BEGIN_SUFFIX: &str = "PRIVATE KEY-----";
    const END_PREFIX: &str = "-----END ";
    const END_SUFFIX: &str = "PRIVATE KEY-----";

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(b_rel) = rest.find(BEGIN_PREFIX) {
        out.push_str(&rest[..b_rel]);
        let after_begin = &rest[b_rel + BEGIN_PREFIX.len()..];
        let Some(bs_rel) = after_begin.find(BEGIN_SUFFIX) else {
            out.push_str(&rest[b_rel..]);
            return out;
        };
        let label = &after_begin[..bs_rel];
        let valid_label = label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ');
        if !valid_label {
            out.push_str(BEGIN_PREFIX);
            rest = after_begin;
            continue;
        }
        let body_start = &after_begin[bs_rel + BEGIN_SUFFIX.len()..];
        let end_marker = format!("{END_PREFIX}{label}{END_SUFFIX}");
        if let Some(e_rel) = body_start.find(&end_marker) {
            out.push_str("[REDACTED:PRIVATE_KEY]");
            rest = &body_start[e_rel + end_marker.len()..];
        } else {
            // Also check any generic END ... PRIVATE KEY----- marker before EOF.
            let mut scan = body_start;
            let mut found_end = None;
            while let Some(ep) = scan.find(END_PREFIX) {
                let after_ep = &scan[ep + END_PREFIX.len()..];
                if let Some(es) = after_ep.find(END_SUFFIX)
                    && after_ep[..es]
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
                {
                    let offset = (body_start.len() - scan.len()) + ep + END_PREFIX.len() + es + END_SUFFIX.len();
                    found_end = Some(offset);
                    break;
                }
                scan = after_ep;
            }
            if let Some(end_off) = found_end {
                out.push_str("[REDACTED:PRIVATE_KEY]");
                rest = &body_start[end_off..];
            } else {
                out.push_str(&rest[b_rel..]);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

fn is_sensitive_kv_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    const SUFFIXES: [&str; 6] = [
        "API_KEY",
        "API-KEY",
        "APIKEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
    ];
    for suf in SUFFIXES {
        if upper == suf {
            return true;
        }
        if let Some(prefix) = upper.strip_suffix(suf)
            && (prefix.ends_with('_') || prefix.ends_with('-'))
        {
            return true;
        }
    }
    false
}

fn redact_sensitive_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_byte(bytes[i]) {
            let key_start = i;
            let prev_is_ident = key_start > 0 && is_ident_byte(bytes[key_start - 1]);
            let mut key_end = key_start;
            while key_end < bytes.len() && is_ident_byte(bytes[key_end]) {
                key_end += 1;
            }
            let key_str = &input[key_start..key_end];
            if !prev_is_ident && is_sensitive_kv_key(key_str) {
                let val_start_opt = if bytes.get(key_end) == Some(&b'=') {
                    Some(key_end + 1)
                } else if bytes.get(key_end) == Some(&b':') {
                    let mut vs = key_end + 1;
                    while vs < bytes.len() && bytes[vs].is_ascii_whitespace() {
                        vs += 1;
                    }
                    Some(vs)
                } else {
                    None
                };
                if let Some(val_start) = val_start_opt {
                    let mut val_end = val_start;
                    while val_end < bytes.len()
                        && !bytes[val_end].is_ascii_whitespace()
                        && !matches!(bytes[val_end], b',' | b';' | b'"' | b'\'' | b')' | b']' | b'}')
                    {
                        val_end += 1;
                    }
                    let val_slice = &bytes[val_start..val_end];
                    if val_slice.len() >= 6 && !val_slice.starts_with(b"[REDACTED") {
                        out.extend_from_slice(&bytes[key_start..key_end]);
                        out.extend_from_slice(&bytes[key_end..val_start]);
                        out.extend_from_slice(b"[REDACTED]");
                        i = val_end;
                        continue;
                    }
                }
            }
            out.extend_from_slice(&bytes[key_start..key_end]);
            i = key_end;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

fn is_private_or_cgnat_ipv4(slice: &[u8]) -> bool {
    let mut parts = slice.split(|&b| b == b'.');
    let (Some(p0), Some(p1), Some(p2), Some(p3), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let parse_octet = |p: &[u8]| -> Option<u8> {
        if p.is_empty() || p.len() > 3 || !p.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut v: u16 = 0;
        for &b in p {
            v = v * 10 + (b - b'0') as u16;
        }
        if v <= 255 { Some(v as u8) } else { None }
    };
    let (Some(a), Some(b), Some(_c), Some(_d)) = (
        parse_octet(p0),
        parse_octet(p1),
        parse_octet(p2),
        parse_octet(p3),
    ) else {
        return false;
    };
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

fn redact_private_ips(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.');
        if prev_ok && bytes[i].is_ascii_digit() {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let next_ok = end == bytes.len()
                || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'.');
            // Allow a single trailing sentence period while preserving it and still rejecting
            // malformed extra octets, trailing dot+label, or repeated trailing periods.
            let cand_end = if end > i && bytes[end - 1] == b'.' {
                end - 1
            } else {
                end
            };
            if next_ok && is_private_or_cgnat_ipv4(&bytes[i..cand_end]) {
                out.extend_from_slice(b"[REDACTED_IP]");
                i = cand_end;
                continue;
            }
            out.extend_from_slice(&bytes[i..end]);
            i = end;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("ASCII-boundary redaction preserves valid UTF-8")
}

/// Redacts common secret formats (PEM private keys, `Bearer`, `sk-`, `AIza`, `AQ.`,
/// GitHub tokens `ghp_`/`github_pat_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, Slack tokens
/// `xox[baprs]-`, 3-segment tokens, `Bot <token>`, Discord webhooks, interaction
/// callbacks, `?key=`/`&key=`, sensitive `KEY=VALUE`, and RFC1918/RFC6598 private/CGNAT
/// IPv4 addresses).
pub fn redact_secrets(input: &str) -> String {
    let s = redact_pem_private_keys(input);
    let s = redact_http_headers(&s);
    let s = redact_webhooks(&s);
    let s = redact_interaction_callbacks(&s);
    let s = redact_bot_tokens(&s);
    let s = redact_bearer_tokens(&s);
    let s = redact_prefixed_keys(&s, b"AIza", 20, false, false, b"[REDACTED_GEMINI_KEY]");
    let s = redact_prefixed_keys(&s, b"sk-", 16, false, true, b"[REDACTED_API_KEY]");
    let s = redact_prefixed_keys(&s, b"AQ.", 16, true, true, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"ghp_", 16, false, false, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"github_pat_", 16, false, false, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"gho_", 16, false, false, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"ghu_", 16, false, false, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"ghs_", 16, false, false, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"ghr_", 16, false, false, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"xoxb-", 16, false, true, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"xoxa-", 16, false, true, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"xoxp-", 16, false, true, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"xoxr-", 16, false, true, b"[REDACTED_TOKEN]");
    let s = redact_prefixed_keys(&s, b"xoxs-", 16, false, true, b"[REDACTED_TOKEN]");
    let s = redact_three_segment_tokens(&s);
    let s = redact_key_query_param(&s);
    let s = redact_sensitive_kv(&s);
    redact_private_ips(&s)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

pub fn sanitize_reason(reason: &str) -> String {
    let redacted = redact_secrets(reason);
    let mut collapsed = String::with_capacity(redacted.len());
    let mut in_ws = false;
    for ch in redacted.chars() {
        if ch.is_whitespace() {
            if !in_ws && !collapsed.is_empty() {
                collapsed.push(' ');
                in_ws = true;
            }
        } else {
            collapsed.push(ch);
            in_ws = false;
        }
    }
    truncate_chars(collapsed.trim_end(), CHAT_STATE_REASON_MAX_LEN)
}

pub fn sanitize_message_id(message_id: &str) -> String {
    let redacted = redact_secrets(message_id);
    let stripped: String = redacted.chars().filter(|c| !c.is_whitespace()).collect();
    truncate_chars(&stripped, CHAT_STATE_MESSAGE_ID_MAX_LEN)
}

pub fn sanitize_task_id(task_id: &str) -> String {
    let redacted = redact_secrets(task_id);
    let mut out = String::with_capacity(redacted.len());
    let mut in_ws = false;
    for ch in redacted.chars() {
        if ch.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push('_');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    truncate_chars(out.trim_end_matches('_'), CHAT_STATE_TASK_ID_MAX_LEN)
}

pub fn sanitize_event_id(event_id: &str) -> String {
    let redacted = redact_secrets(event_id);
    let stripped: String = redacted.chars().filter(|c| !c.is_whitespace()).collect();
    truncate_chars(&stripped, CHAT_STATE_EVENT_ID_MAX_LEN)
}

fn derived_settle_event_id(event_id: &str) -> String {
    let eid = sanitize_event_id(event_id);
    if eid.is_empty() {
        return String::new();
    }
    const SUFFIX: &str = ":settle";
    let prefix = truncate_chars(&eid, CHAT_STATE_EVENT_ID_MAX_LEN - SUFFIX.len());
    format!("{prefix}{SUFFIX}")
}

fn cap_active_tasks(tasks: &mut BTreeMap<String, TaskEntry>, max_tasks: usize) {
    let cap = max_tasks.max(1);
    while tasks.len() > cap {
        let oldest_key = tasks
            .iter()
            .min_by(|(ka, va), (kb, vb)| {
                va.ts
                    .total_cmp(&vb.ts)
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_key {
            tasks.remove(&k);
        } else {
            break;
        }
    }
}

/// Derives global chat state from active tasks using generated `TASK_PRIORITY`
/// (`Warn > NeedInput > Working > Received`).
pub fn derive_global_state_from_tasks(
    active_tasks: &BTreeMap<String, TaskEntry>,
) -> Option<ChatState> {
    if active_tasks.is_empty() {
        return None;
    }
    TASK_PRIORITY
        .into_iter()
        .find(|&candidate| active_tasks.values().any(|entry| entry.state == candidate))
}

fn is_valid_active_task_state(state: ChatState) -> bool {
    TASK_PRIORITY.contains(&state)
}

#[derive(Default)]
struct TaskMutation<'a> {
    op: Option<TaskOp>,
    id: &'a str,
    state: Option<ChatState>,
    active_tasks_override: Option<BTreeMap<String, TaskEntry>>,
}

fn compute_transition_internal(
    snap: &ChatSnapshot,
    next_state: ChatState,
    reason: &str,
    ts: f64,
    message_id: Option<&str>,
    event_id: &str,
    task: TaskMutation<'_>,
) -> Result<(ChatSnapshot, Option<TransitionEvent>, bool), FsmError> {
    let eid = sanitize_event_id(event_id);
    if !eid.is_empty() && snap.seen_event_ids.iter().any(|seen| seen == &eid) {
        return Ok((snap.clone(), None, false));
    }

    if !snap.state.is_allowed_transition(next_state) {
        return Err(FsmError::InvalidTransition {
            from: snap.state,
            to: next_state,
        });
    }

    let next_seq = snap.seq.saturating_add(1);
    let next_ts = safe_ts(ts);
    let next_reason = sanitize_reason(reason);
    let next_mid = match message_id {
        None => {
            if next_state == ChatState::Idle {
                String::new()
            } else {
                snap.message_id.clone()
            }
        }
        Some(mid) => sanitize_message_id(mid),
    };

    let clean_task_id = if task.op.is_some() {
        sanitize_task_id(task.id)
    } else {
        String::new()
    };
    let clean_task_state = if task.op.is_some() { task.state } else { None };

    let mut next_tasks = task
        .active_tasks_override
        .unwrap_or_else(|| snap.active_tasks.clone());
    cap_active_tasks(&mut next_tasks, CHAT_STATE_ACTIVE_TASKS_MAX);

    let mut next_seen = snap.seen_event_ids.clone();
    if !eid.is_empty() {
        next_seen.push_back(eid.clone());
        while next_seen.len() > CHAT_STATE_SEEN_EVENT_IDS_MAX {
            next_seen.pop_front();
        }
    }

    let mut next_history = snap.history.clone();
    next_history.push_back(HistoryEntry {
        seq: next_seq,
        from: snap.state,
        to: next_state,
        reason: next_reason.clone(),
        ts: next_ts,
        message_id: next_mid.clone(),
    });
    while next_history.len() > CHAT_STATE_HISTORY_MAX {
        next_history.pop_front();
    }

    let next_snap = ChatSnapshot {
        version: CHAT_STATE_VERSION,
        state: next_state,
        prev_state: Some(snap.state),
        reason: next_reason.clone(),
        ts: next_ts,
        seq: next_seq,
        message_id: next_mid.clone(),
        active_tasks: next_tasks,
        seen_event_ids: next_seen,
        history: next_history,
    };
    let event = TransitionEvent {
        version: CHAT_STATE_VERSION,
        seq: next_seq,
        event_id: eid,
        from: snap.state,
        to: next_state,
        reason: next_reason,
        ts: next_ts,
        message_id: next_mid,
        task_op: task.op,
        task_id: clean_task_id,
        task_state: clean_task_state,
    };
    Ok((next_snap, Some(event), true))
}

/// Pure, strict FSM transition enforcing edge legality, `event_id` idempotency,
/// secret redaction, and bounded ring-buffer caps.
pub fn compute_transition(
    snap: &ChatSnapshot,
    next_state: ChatState,
    reason: &str,
    ts: f64,
    message_id: Option<&str>,
    event_id: &str,
) -> Result<(ChatSnapshot, Option<TransitionEvent>, bool), FsmError> {
    compute_transition_internal(
        snap,
        next_state,
        reason,
        ts,
        message_id,
        event_id,
        TaskMutation::default(),
    )
}

/// Starts or updates an active task and derives the global state via
/// `Warn > NeedInput > Working > Received`. Settles `Done -> Idle` first if needed.
pub fn start_task(
    snap: &ChatSnapshot,
    task_id: &str,
    task_state: ChatState,
    reason: &str,
    ts: f64,
    message_id: Option<&str>,
    event_id: &str,
) -> Result<(ChatSnapshot, Vec<TransitionEvent>), FsmError> {
    let tid = sanitize_task_id(task_id);
    if tid.is_empty() {
        return Err(FsmError::EmptyTaskId);
    }
    if !is_valid_active_task_state(task_state) {
        return Err(FsmError::InvalidTaskState(task_state));
    }
    let eid = sanitize_event_id(event_id);
    if !eid.is_empty() && snap.seen_event_ids.iter().any(|seen| seen == &eid) {
        return Ok((snap.clone(), Vec::new()));
    }

    let mut cur = snap.clone();
    let mut emitted = Vec::with_capacity(2);
    if cur.state == ChatState::Done {
        let settle_eid = derived_settle_event_id(&eid);
        let (settled, maybe_evt, _) = compute_transition_internal(
            &cur,
            ChatState::Idle,
            "settled",
            ts,
            message_id,
            &settle_eid,
            TaskMutation {
                active_tasks_override: Some(cur.active_tasks.clone()),
                ..TaskMutation::default()
            },
        )?;
        if let Some(evt) = maybe_evt {
            emitted.push(evt);
        }
        cur = settled;
    }

    let entry_mid = match message_id {
        None => cur.message_id.clone(),
        Some(m) => sanitize_message_id(m),
    };
    let mut next_tasks = cur.active_tasks.clone();
    next_tasks.insert(
        tid.clone(),
        TaskEntry {
            state: task_state,
            reason: sanitize_reason(reason),
            ts: safe_ts(ts),
            message_id: entry_mid,
        },
    );
    cap_active_tasks(&mut next_tasks, CHAT_STATE_ACTIVE_TASKS_MAX);

    let target = derive_global_state_from_tasks(&next_tasks).unwrap_or(task_state);
    let (final_snap, maybe_evt, _) = compute_transition_internal(
        &cur,
        target,
        reason,
        ts,
        message_id,
        &eid,
        TaskMutation {
            op: Some(TaskOp::Start),
            id: &tid,
            state: Some(task_state),
            active_tasks_override: Some(next_tasks),
        },
    )?;
    if let Some(evt) = maybe_evt {
        emitted.push(evt);
    }
    Ok((final_snap, emitted))
}

/// Finishes an active task. Global state settles to `Idle` only when `active_tasks`
/// becomes empty and `outcome` is `ChatState::Done`.
pub fn finish_task(
    snap: &ChatSnapshot,
    task_id: &str,
    outcome: ChatState,
    reason: &str,
    ts: f64,
    message_id: Option<&str>,
    event_id: &str,
) -> Result<(ChatSnapshot, Vec<TransitionEvent>), FsmError> {
    let tid = sanitize_task_id(task_id);
    if tid.is_empty() {
        return Err(FsmError::EmptyTaskId);
    }
    if !matches!(outcome, ChatState::Done | ChatState::Warn) {
        return Err(FsmError::InvalidTaskState(outcome));
    }
    let eid = sanitize_event_id(event_id);
    if !eid.is_empty() && snap.seen_event_ids.iter().any(|seen| seen == &eid) {
        return Ok((snap.clone(), Vec::new()));
    }

    let mut cur = snap.clone();
    let mut emitted = Vec::with_capacity(2);
    let mut next_tasks = cur.active_tasks.clone();
    next_tasks.remove(&tid);

    if !next_tasks.is_empty() {
        if cur.state == ChatState::Done {
            let settle_eid = derived_settle_event_id(&eid);
            let (settled, maybe_evt, _) = compute_transition_internal(
                &cur,
                ChatState::Idle,
                "settled",
                ts,
                message_id,
                &settle_eid,
                TaskMutation {
                    active_tasks_override: Some(cur.active_tasks.clone()),
                    ..TaskMutation::default()
                },
            )?;
            if let Some(evt) = maybe_evt {
                emitted.push(evt);
            }
            cur = settled;
        }
        let target = derive_global_state_from_tasks(&next_tasks).unwrap_or(ChatState::Working);
        let (final_snap, maybe_evt, _) = compute_transition_internal(
            &cur,
            target,
            reason,
            ts,
            message_id,
            &eid,
            TaskMutation {
                op: Some(TaskOp::Finish),
                id: &tid,
                state: Some(outcome),
                active_tasks_override: Some(next_tasks),
            },
        )?;
        if let Some(evt) = maybe_evt {
            emitted.push(evt);
        }
        return Ok((final_snap, emitted));
    }

    if outcome == ChatState::Warn {
        if cur.state == ChatState::Done {
            let settle_eid = derived_settle_event_id(&eid);
            let (settled, maybe_evt, _) = compute_transition_internal(
                &cur,
                ChatState::Idle,
                "settled",
                ts,
                message_id,
                &settle_eid,
                TaskMutation {
                    active_tasks_override: Some(BTreeMap::new()),
                    ..TaskMutation::default()
                },
            )?;
            if let Some(evt) = maybe_evt {
                emitted.push(evt);
            }
            cur = settled;
        }
        let (final_snap, maybe_evt, _) = compute_transition_internal(
            &cur,
            ChatState::Warn,
            reason,
            ts,
            message_id,
            &eid,
            TaskMutation {
                op: Some(TaskOp::Finish),
                id: &tid,
                state: Some(ChatState::Warn),
                active_tasks_override: Some(BTreeMap::new()),
            },
        )?;
        if let Some(evt) = maybe_evt {
            emitted.push(evt);
        }
        return Ok((final_snap, emitted));
    }

    // `outcome == ChatState::Done` and `active_tasks` is now empty.
    match cur.state {
        ChatState::Working | ChatState::NeedInput | ChatState::Warn => {
            let (done_snap, maybe_done_evt, _) = compute_transition_internal(
                &cur,
                ChatState::Done,
                reason,
                ts,
                message_id,
                &eid,
                TaskMutation {
                    op: Some(TaskOp::Finish),
                    id: &tid,
                    state: Some(ChatState::Done),
                    active_tasks_override: Some(BTreeMap::new()),
                },
            )?;
            if let Some(evt) = maybe_done_evt {
                emitted.push(evt);
            }
            let settle_eid = derived_settle_event_id(&eid);
            let (idle_snap, maybe_idle_evt, _) = compute_transition_internal(
                &done_snap,
                ChatState::Idle,
                "settled",
                ts,
                Some(""),
                &settle_eid,
                TaskMutation {
                    active_tasks_override: Some(BTreeMap::new()),
                    ..TaskMutation::default()
                },
            )?;
            if let Some(evt) = maybe_idle_evt {
                emitted.push(evt);
            }
            Ok((idle_snap, emitted))
        }
        ChatState::Received | ChatState::Done => {
            let (idle_snap, maybe_evt, _) = compute_transition_internal(
                &cur,
                ChatState::Idle,
                reason,
                ts,
                message_id,
                &eid,
                TaskMutation {
                    op: Some(TaskOp::Finish),
                    id: &tid,
                    state: Some(ChatState::Done),
                    active_tasks_override: Some(BTreeMap::new()),
                },
            )?;
            if let Some(evt) = maybe_evt {
                emitted.push(evt);
            }
            Ok((idle_snap, emitted))
        }
        ChatState::Idle => Err(FsmError::InvalidTransition {
            from: ChatState::Idle,
            to: ChatState::Idle,
        }),
    }
}

/// Pure deterministic replay from the default `Idle` v2 snapshot.
pub fn replay_events(events: &[TransitionEvent]) -> Result<ChatSnapshot, FsmError> {
    replay_events_from(&ChatSnapshot::default(), events)
}

/// Pure deterministic replay starting from `initial`.
pub fn replay_events_from(
    initial: &ChatSnapshot,
    events: &[TransitionEvent],
) -> Result<ChatSnapshot, FsmError> {
    let mut snap = initial.clone();
    for (index, evt) in events.iter().enumerate() {
        let eid = sanitize_event_id(&evt.event_id);
        if !eid.is_empty() && snap.seen_event_ids.iter().any(|seen| seen == &eid) {
            continue;
        }
        if evt.from != snap.state {
            return Err(FsmError::ReplayStateMismatch {
                index,
                expected: snap.state,
                found: evt.from,
            });
        }

        let mut tasks_override = None;
        if let Some(op) = evt.task_op {
            let tid = sanitize_task_id(&evt.task_id);
            if !tid.is_empty() {
                let mut next_tasks = snap.active_tasks.clone();
                match op {
                    TaskOp::Start => {
                        let tstate = evt.task_state.unwrap_or(ChatState::Working);
                        next_tasks.insert(
                            tid,
                            TaskEntry {
                                state: tstate,
                                reason: sanitize_reason(&evt.reason),
                                ts: safe_ts(evt.ts),
                                message_id: sanitize_message_id(&evt.message_id),
                            },
                        );
                    }
                    TaskOp::Finish => {
                        next_tasks.remove(&tid);
                    }
                }
                tasks_override = Some(next_tasks);
            }
        }

        let (next_snap, _, _) = compute_transition_internal(
            &snap,
            evt.to,
            &evt.reason,
            evt.ts,
            Some(&evt.message_id),
            &eid,
            TaskMutation {
                op: evt.task_op,
                id: &evt.task_id,
                state: evt.task_state,
                active_tasks_override: tasks_override,
            },
        )?;
        snap = next_snap;
    }
    Ok(snap)
}

fn temp_sibling_path(target: &Path) -> PathBuf {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot");
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    parent.join(format!(".{name}.{pid}.{seq}.{nanos}.tmp"))
}

fn resolve_real_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path.to_path_buf();
    for _ in 0..16 {
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&cur)
        {
            cur = if target.is_absolute() {
                target
            } else {
                cur.parent().unwrap_or_else(|| Path::new(".")).join(target)
            };
            if let Ok(canon) = fs::canonicalize(&cur) {
                return canon;
            }
            continue;
        }
        break;
    }
    if let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
        let p = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(cp) = fs::canonicalize(p) {
            return cp.join(name);
        }
    }
    cur
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Atomically writes `content` to `path` using a sibling temp file, `fs::rename`,
/// symlink resolution, parent-dir fsync, and `0600` file permissions on Unix.
pub fn write_atomic_private(path: &Path, content: &[u8]) -> Result<(), FsmError> {
    let real_path = resolve_real_path(path);
    let parent = match real_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        #[cfg(unix)]
        {
            DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = temp_sibling_path(&real_path);
    let write_res: Result<(), FsmError> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &real_path)?;
        sync_parent_dir(&real_path);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Serializes `snap` as JSON (trailing newline) and persists it atomically with mode `0600`.
pub fn write_snapshot_atomic(path: &Path, snap: &ChatSnapshot) -> Result<(), FsmError> {
    let mut payload = snap.to_json();
    payload.push('\n');
    write_atomic_private(path, payload.as_bytes())
}

/// Builds a `BTreeMap` copy of the live transition table (useful for model checking & tests).
pub fn live_transition_table() -> BTreeMap<ChatState, BTreeSet<ChatState>> {
    let mut table = BTreeMap::new();
    for src in ALL_STATES {
        let targets: BTreeSet<ChatState> = src.allowed_targets().iter().copied().collect();
        table.insert(src, targets);
    }
    table
}

/// Generates a Mermaid `stateDiagram-v2` directly from a state list and transition table.
pub fn build_mermaid_from_table(
    states: &[ChatState],
    transitions: &BTreeMap<ChatState, BTreeSet<ChatState>>,
) -> Result<String, FsmError> {
    if states.is_empty() {
        return Err(FsmError::ModelCheckFailed(
            "states must not be empty".to_string(),
        ));
    }
    let mut out = String::from("stateDiagram-v2\n");
    out.push_str(&format!("    [*] --> {}\n", states[0].as_str()));
    for src in states {
        if let Some(targets) = transitions.get(src) {
            let mut sorted_targets: Vec<ChatState> = targets.iter().copied().collect();
            sorted_targets.sort_by_key(|s| s.as_str());
            for dst in sorted_targets {
                out.push_str(&format!("    {} --> {}\n", src.as_str(), dst.as_str()));
            }
        }
    }
    Ok(out)
}

/// Generates verbatim Mermaid `stateDiagram-v2` from the live transition table.
pub fn build_mermaid() -> String {
    build_mermaid_from_table(&ALL_STATES, &live_transition_table())
        .expect("live transition table is non-empty")
}

/// Verifies reachability from `initial`, deadlock-freedom back to `initial`, and table closure
/// for an arbitrary state list and transition map.
pub fn verify_transition_table(
    states: &[ChatState],
    transitions: &BTreeMap<ChatState, BTreeSet<ChatState>>,
    initial: ChatState,
) -> Result<ModelCheckReport, FsmError> {
    if states.is_empty() {
        return Err(FsmError::ModelCheckFailed(
            "states must not be empty".to_string(),
        ));
    }
    let states_set: BTreeSet<ChatState> = states.iter().copied().collect();
    if !states_set.contains(&initial) {
        return Err(FsmError::ModelCheckFailed(format!(
            "initial state '{initial}' not in states"
        )));
    }
    for (&src, targets) in transitions {
        if !states_set.contains(&src) {
            return Err(FsmError::ModelCheckFailed(format!(
                "transition source '{src}' not in states"
            )));
        }
        for &dst in targets {
            if !states_set.contains(&dst) {
                return Err(FsmError::ModelCheckFailed(format!(
                    "transition target '{dst}' from '{src}' not in states"
                )));
            }
        }
    }

    // 1. Forward BFS reachability from `initial`.
    let mut reachable: BTreeSet<ChatState> = BTreeSet::new();
    let mut queue = VecDeque::new();
    reachable.insert(initial);
    queue.push_back(initial);
    let mut edges_checked = 0usize;
    while let Some(cur) = queue.pop_front() {
        if let Some(targets) = transitions.get(&cur) {
            let mut sorted: Vec<ChatState> = targets.iter().copied().collect();
            sorted.sort_by_key(|s| s.as_str());
            for nxt in sorted {
                edges_checked += 1;
                if reachable.insert(nxt) {
                    queue.push_back(nxt);
                }
            }
        }
    }
    let unreachable: Vec<&str> = states_set
        .difference(&reachable)
        .map(|s| s.as_str())
        .collect();
    if !unreachable.is_empty() {
        return Err(FsmError::ModelCheckFailed(format!(
            "unreachable state(s) from {initial}: {unreachable:?}"
        )));
    }

    // 2. Reverse BFS deadlock-freedom / liveness: every state must reach `initial`.
    let mut rev_map: BTreeMap<ChatState, BTreeSet<ChatState>> =
        states_set.iter().map(|&s| (s, BTreeSet::new())).collect();
    for &src in states {
        if let Some(targets) = transitions.get(&src) {
            for &dst in targets {
                rev_map.entry(dst).or_default().insert(src);
            }
        }
    }
    let mut can_return: BTreeSet<ChatState> = BTreeSet::new();
    let mut rqueue = VecDeque::new();
    can_return.insert(initial);
    rqueue.push_back(initial);
    while let Some(cur) = rqueue.pop_front() {
        if let Some(preds) = rev_map.get(&cur) {
            for &prev in preds {
                if can_return.insert(prev) {
                    rqueue.push_back(prev);
                }
            }
        }
    }
    let deadlocks: Vec<&str> = states_set
        .difference(&can_return)
        .map(|s| s.as_str())
        .collect();
    if !deadlocks.is_empty() {
        return Err(FsmError::ModelCheckFailed(format!(
            "deadlock state(s) with no path to {initial}: {deadlocks:?}"
        )));
    }

    Ok(ModelCheckReport {
        ok: true,
        states_checked: states.len(),
        edges_checked,
        interleavings_checked: 0,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ModelTaskAction {
    Start(&'static str),
    Warn(&'static str),
    FinishDone(&'static str),
    FinishWarn(&'static str),
    SettleWarn,
}

type InterleavingKey = (ChatState, Option<ChatState>, Option<ChatState>);

fn snapshot_for_key(key: InterleavingKey) -> ChatSnapshot {
    let (g_state, t1, t2) = key;
    let mut active_tasks = BTreeMap::new();
    if let Some(st) = t1 {
        active_tasks.insert(
            "t1".to_string(),
            TaskEntry {
                state: st,
                reason: "m".to_string(),
                ts: 100.0,
                message_id: String::new(),
            },
        );
    }
    if let Some(st) = t2 {
        active_tasks.insert(
            "t2".to_string(),
            TaskEntry {
                state: st,
                reason: "m".to_string(),
                ts: 100.0,
                message_id: String::new(),
            },
        );
    }
    ChatSnapshot {
        version: CHAT_STATE_VERSION,
        state: g_state,
        prev_state: None,
        reason: "m".to_string(),
        ts: 100.0,
        seq: 1,
        message_id: String::new(),
        active_tasks,
        seen_event_ids: VecDeque::new(),
        history: VecDeque::new(),
    }
}

/// Exhaustive BFS model checker for the live FSM v2 table, transition semantics,
/// event aliases, and bounded 2-task concurrent interleavings.
pub fn verify_model() -> Result<ModelCheckReport, FsmError> {
    let table = live_transition_table();
    let mut report = verify_transition_table(&ALL_STATES, &table, ChatState::Idle)?;

    // 3. Determinism, idempotency, negative edge rejection, and alias checks.
    for src in ALL_STATES {
        let allowed = &table[&src];
        let base = ChatSnapshot {
            version: CHAT_STATE_VERSION,
            state: src,
            prev_state: None,
            reason: "model".to_string(),
            ts: 100.0,
            seq: 1,
            message_id: String::new(),
            active_tasks: BTreeMap::new(),
            seen_event_ids: VecDeque::new(),
            history: VecDeque::new(),
        };
        for &dst in allowed {
            let eid = format!("mc-{src}-{dst}");
            let (s1, e1, c1) = compute_transition(&base, dst, "det", 101.0, None, &eid)?;
            let (s2, e2, c2) = compute_transition(&base, dst, "det", 101.0, None, &eid)?;
            if !(c1 && c2 && s1 == s2 && e1 == e2 && s1.state == dst) {
                return Err(FsmError::ModelCheckFailed(format!(
                    "non-deterministic transition: {src} -> {dst}"
                )));
            }
            let (sd, ed, cd) = compute_transition(&s1, dst, "dup", 102.0, None, &eid)?;
            if !(!cd && ed.is_none() && sd.seq == s1.seq && sd.state == s1.state) {
                return Err(FsmError::ModelCheckFailed(format!(
                    "idempotency violation on {src} -> {dst} (event_id={eid})"
                )));
            }
        }
        for dst in ALL_STATES {
            if !allowed.contains(&dst) {
                match compute_transition(&base, dst, "neg", 101.0, None, "") {
                    Err(FsmError::InvalidTransition { from, to }) if from == src && to == dst => {}
                    other => {
                        return Err(FsmError::ModelCheckFailed(format!(
                            "disallowed transition {src} -> {dst} not rejected: {other:?}"
                        )));
                    }
                }
            }
        }
        for (alias, expected) in EVENT_ALIASES {
            let resolved = ChatState::parse_state_or_event(alias)?;
            if resolved != expected {
                return Err(FsmError::ModelCheckFailed(format!(
                    "event alias mismatch for '{alias}': got {resolved}, expected {expected}"
                )));
            }
            if allowed.contains(&expected) {
                let (se, _, ce) = compute_transition(&base, resolved, "ev", 101.0, None, "")?;
                if !(ce && se.state == expected) {
                    return Err(FsmError::ModelCheckFailed(format!(
                        "event transition failed: ({src}, {alias}) -> {expected}"
                    )));
                }
            } else if compute_transition(&base, resolved, "ev-neg", 101.0, None, "").is_ok() {
                return Err(FsmError::ModelCheckFailed(format!(
                    "disallowed event transition accepted: ({src}, {alias})"
                )));
            }
        }
    }

    for bad in ["", "   ", "UNKNOWN_EVENT"] {
        if ChatState::parse_state_or_event(bad).is_ok() {
            return Err(FsmError::ModelCheckFailed(format!(
                "invalid event '{bad}' was accepted"
            )));
        }
    }

    // 4. Bounded exhaustive 2-task concurrent interleavings check.
    let init_key: InterleavingKey = (ChatState::Idle, None, None);
    let mut visited: BTreeSet<InterleavingKey> = BTreeSet::new();
    let mut rev_adj: BTreeMap<InterleavingKey, BTreeSet<InterleavingKey>> = BTreeMap::new();
    let mut queue = VecDeque::new();
    visited.insert(init_key);
    queue.push_back(init_key);
    let mut interleavings_checked = 0usize;

    while let Some(key) = queue.pop_front() {
        let (g_st, t1_st, t2_st) = key;
        let cur_snap = snapshot_for_key(key);
        let mut actions = Vec::new();
        for (tid, tst) in [("t1", t1_st), ("t2", t2_st)] {
            match tst {
                None => actions.push(ModelTaskAction::Start(tid)),
                Some(st) => {
                    if st == ChatState::Working {
                        actions.push(ModelTaskAction::Warn(tid));
                    }
                    actions.push(ModelTaskAction::FinishDone(tid));
                    actions.push(ModelTaskAction::FinishWarn(tid));
                }
            }
        }
        if t1_st.is_none() && t2_st.is_none() && g_st == ChatState::Warn {
            actions.push(ModelTaskAction::SettleWarn);
        }

        for act in actions {
            interleavings_checked += 1;
            let nxt_snap = match act {
                ModelTaskAction::Start(tid) => {
                    start_task(&cur_snap, tid, ChatState::Working, "start", 101.0, Some(""), "")?.0
                }
                ModelTaskAction::Warn(tid) => {
                    start_task(&cur_snap, tid, ChatState::Warn, "warn", 101.0, Some(""), "")?.0
                }
                ModelTaskAction::FinishDone(tid) => {
                    finish_task(&cur_snap, tid, ChatState::Done, "finish_done", 101.0, Some(""), "")?
                        .0
                }
                ModelTaskAction::FinishWarn(tid) => {
                    finish_task(&cur_snap, tid, ChatState::Warn, "finish_warn", 101.0, Some(""), "")?
                        .0
                }
                ModelTaskAction::SettleWarn => {
                    let (d, _, _) =
                        compute_transition(&cur_snap, ChatState::Done, "ack", 101.0, Some(""), "")?;
                    compute_transition(&d, ChatState::Idle, "settled", 101.0, Some(""), "")?.0
                }
            };

            let nt1 = nxt_snap.active_tasks.get("t1").map(|e| e.state);
            let nt2 = nxt_snap.active_tasks.get("t2").map(|e| e.state);
            let nxt_key = (nxt_snap.state, nt1, nt2);
            let any_active = nt1.is_some() || nt2.is_some();

            if any_active && nxt_snap.state == ChatState::Idle {
                return Err(FsmError::ModelCheckFailed(format!(
                    "invariant violated: IDLE with active tasks {nxt_key:?} via {act:?}"
                )));
            }
            if !any_active
                && matches!(act, ModelTaskAction::FinishDone(_))
                && nxt_snap.state != ChatState::Idle
            {
                return Err(FsmError::ModelCheckFailed(format!(
                    "invariant violated: expected IDLE after final finish_done, got {nxt_key:?}"
                )));
            }

            rev_adj.entry(nxt_key).or_default().insert(key);
            if visited.insert(nxt_key) {
                queue.push_back(nxt_key);
            }
        }
    }

    let mut can_settle: BTreeSet<InterleavingKey> = BTreeSet::new();
    let mut squeue = VecDeque::new();
    can_settle.insert(init_key);
    squeue.push_back(init_key);
    while let Some(key) = squeue.pop_front() {
        if let Some(preds) = rev_adj.get(&key) {
            for &prev in preds {
                if can_settle.insert(prev) {
                    squeue.push_back(prev);
                }
            }
        }
    }
    let stuck: Vec<InterleavingKey> = visited.difference(&can_settle).copied().collect();
    if !stuck.is_empty() {
        return Err(FsmError::ModelCheckFailed(format!(
            "2-task interleaving deadlock state(s) with no path to IDLE: {stuck:?}"
        )));
    }

    report.interleavings_checked = interleavings_checked;
    Ok(report)
}

fn push_event_canonical_json(out: &mut String, evt: &TransitionEvent) {
    out.push_str("{\"event_id\":");
    push_json_str(out, &evt.event_id);
    out.push_str(",\"from\":");
    push_json_str(out, evt.from.as_str());
    out.push_str(",\"message_id\":");
    push_json_str(out, &evt.message_id);
    out.push_str(",\"reason\":");
    push_json_str(out, &evt.reason);
    out.push_str(",\"seq\":");
    out.push_str(&evt.seq.to_string());
    out.push_str(",\"task_id\":");
    push_json_str(out, &evt.task_id);
    out.push_str(",\"task_op\":");
    push_json_str(out, evt.task_op.map_or("", TaskOp::as_str));
    out.push_str(",\"task_state\":");
    push_json_str(out, evt.task_state.map_or("", ChatState::as_str));
    out.push_str(",\"to\":");
    push_json_str(out, evt.to.as_str());
    out.push_str(",\"ts\":");
    push_json_f64(out, evt.ts);
    out.push_str(",\"version\":");
    out.push_str(&evt.version.to_string());
    out.push('}');
}

fn push_snapshot_canonical_json(out: &mut String, snap: &ChatSnapshot) {
    out.push_str("{\"active_tasks\":{");
    for (i, (tid, entry)) in snap.active_tasks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, tid);
        out.push_str(":{\"message_id\":");
        push_json_str(out, &entry.message_id);
        out.push_str(",\"reason\":");
        push_json_str(out, &entry.reason);
        out.push_str(",\"state\":");
        push_json_str(out, entry.state.as_str());
        out.push_str(",\"ts\":");
        push_json_f64(out, entry.ts);
        out.push('}');
    }
    out.push_str("},\"history\":[");
    for (i, h) in snap.history.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"from\":");
        push_json_str(out, h.from.as_str());
        out.push_str(",\"message_id\":");
        push_json_str(out, &h.message_id);
        out.push_str(",\"reason\":");
        push_json_str(out, &h.reason);
        out.push_str(",\"seq\":");
        out.push_str(&h.seq.to_string());
        out.push_str(",\"to\":");
        push_json_str(out, h.to.as_str());
        out.push_str(",\"ts\":");
        push_json_f64(out, h.ts);
        out.push('}');
    }
    out.push_str("],\"message_id\":");
    push_json_str(out, &snap.message_id);
    out.push_str(",\"prev_state\":");
    push_json_str(out, snap.prev_state.map_or("", ChatState::as_str));
    out.push_str(",\"reason\":");
    push_json_str(out, &snap.reason);
    out.push_str(",\"seen_event_ids\":[");
    for (i, eid) in snap.seen_event_ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, eid);
    }
    out.push_str("],\"seq\":");
    out.push_str(&snap.seq.to_string());
    out.push_str(",\"state\":");
    push_json_str(out, snap.state.as_str());
    out.push_str(",\"ts\":");
    push_json_f64(out, snap.ts);
    out.push_str(",\"version\":");
    out.push_str(&snap.version.to_string());
    out.push('}');
}

/// Executes all generated conformance vectors and emits canonical sorted-key JSON
/// for byte-for-byte cross-language comparison against `coo/debian/chief-discord.py`.
pub fn conformance_report_json() -> Result<String, FsmError> {
    let mut alias_resolution: BTreeMap<String, &'static str> = BTreeMap::new();
    for (alias, _) in EVENT_ALIASES {
        let verdict = ChatState::parse_state_or_event(alias).map_or("ERR", ChatState::as_str);
        alias_resolution.insert((*alias).to_string(), verdict);
    }
    for st in ALL_STATES {
        let upper = st.as_str();
        let lower = upper.to_ascii_lowercase();
        let v_up = ChatState::parse_state_or_event(upper).map_or("ERR", ChatState::as_str);
        let v_lo = ChatState::parse_state_or_event(&lower).map_or("ERR", ChatState::as_str);
        alias_resolution.insert(upper.to_string(), v_up);
        alias_resolution.insert(lower, v_lo);
    }
    for bad in spec_gen::CONFORMANCE_INVALID_INPUTS {
        let verdict = ChatState::parse_state_or_event(bad).map_or("ERR", ChatState::as_str);
        alias_resolution.insert((*bad).to_string(), verdict);
    }

    let mut transition_matrix: BTreeMap<String, &'static str> = BTreeMap::new();
    for src in ALL_STATES {
        let base = ChatSnapshot {
            version: CHAT_STATE_VERSION,
            state: src,
            prev_state: None,
            reason: "matrix".to_string(),
            ts: 100.0,
            seq: 1,
            message_id: String::new(),
            active_tasks: BTreeMap::new(),
            seen_event_ids: VecDeque::new(),
            history: VecDeque::new(),
        };
        for dst in ALL_STATES {
            let verdict = match compute_transition(&base, dst, "m", 101.0, None, "") {
                Ok((nxt, _, changed)) if changed && nxt.state == dst => "ALLOW",
                _ => "DENY",
            };
            transition_matrix.insert(format!("{}->{}", src.as_str(), dst.as_str()), verdict);
        }
    }

    let mc = verify_model()?;
    let mermaid = build_mermaid();

    let mut snap = ChatSnapshot::default();
    let mut step_outcomes: Vec<(bool, Option<TransitionEvent>, bool, u64, ChatState)> =
        Vec::with_capacity(spec_gen::CONFORMANCE_TRANSITION_STEPS.len());
    for step in spec_gen::CONFORMANCE_TRANSITION_STEPS {
        let (ok, evt, changed) = match ChatState::parse_state_or_event(step.target) {
            Ok(target_st) => match compute_transition(
                &snap,
                target_st,
                step.reason,
                step.ts,
                step.message_id,
                step.event_id,
            ) {
                Ok((nxt, e, ch)) => {
                    snap = nxt;
                    (true, e, ch)
                }
                Err(_) => (false, None, false),
            },
            Err(_) => (false, None, false),
        };
        if ok != step.expected_ok
            || changed != step.expected_changed
            || snap.state != step.expected_state
        {
            return Err(FsmError::ModelCheckFailed(format!(
                "conformance step mismatch for target '{}': got ok={} changed={} state={}, expected ok={} changed={} state={}",
                step.target, ok, changed, snap.state, step.expected_ok, step.expected_changed, step.expected_state
            )));
        }
        step_outcomes.push((changed, evt, ok, snap.seq, snap.state));
    }

    let mut replay_in: Vec<TransitionEvent> =
        Vec::with_capacity(spec_gen::CONFORMANCE_REPLAY_SEQUENCE.len());
    for (idx, ev) in spec_gen::CONFORMANCE_REPLAY_SEQUENCE.iter().enumerate() {
        let task_op = match ev.task_op {
            "" => None,
            "start" => Some(TaskOp::Start),
            "finish" => Some(TaskOp::Finish),
            other => {
                return Err(FsmError::ModelCheckFailed(format!(
                    "unknown replay task_op '{other}'"
                )));
            }
        };
        replay_in.push(TransitionEvent {
            version: CHAT_STATE_VERSION,
            seq: (idx + 1) as u64,
            event_id: ev.event_id.to_string(),
            from: ev.from,
            to: ev.to,
            reason: ev.reason.to_string(),
            ts: ev.ts,
            message_id: ev.message_id.to_string(),
            task_op,
            task_id: ev.task_id.to_string(),
            task_state: ev.task_state,
        });
    }
    let replay_snap = replay_events(&replay_in)?;

    type PriorityOutcome = (Option<ChatState>, &'static [(&'static str, ChatState)]);
    let mut priority_outcomes: Vec<PriorityOutcome> =
        Vec::with_capacity(spec_gen::CONFORMANCE_TASK_PRIORITY_CASES.len());
    for case in spec_gen::CONFORMANCE_TASK_PRIORITY_CASES {
        let mut active = BTreeMap::new();
        for &(tid, tst) in case.tasks {
            active.insert(
                tid.to_string(),
                TaskEntry {
                    state: tst,
                    reason: "p".to_string(),
                    ts: 1.0,
                    message_id: String::new(),
                },
            );
        }
        let derived = derive_global_state_from_tasks(&active);
        if derived != case.expected {
            return Err(FsmError::ModelCheckFailed(format!(
                "task priority mismatch: got {derived:?}, expected {:?}",
                case.expected
            )));
        }
        priority_outcomes.push((derived, case.tasks));
    }

    let mut out = String::with_capacity(4096);
    out.push_str("{\"alias_resolution\":{");
    for (i, (k, v)) in alias_resolution.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        push_json_str(&mut out, v);
    }
    out.push_str("},\"limits\":{\"active_tasks_max\":");
    out.push_str(&CHAT_STATE_ACTIVE_TASKS_MAX.to_string());
    out.push_str(",\"event_id_max_len\":");
    out.push_str(&CHAT_STATE_EVENT_ID_MAX_LEN.to_string());
    out.push_str(",\"history_max\":");
    out.push_str(&CHAT_STATE_HISTORY_MAX.to_string());
    out.push_str(",\"message_id_max_len\":");
    out.push_str(&CHAT_STATE_MESSAGE_ID_MAX_LEN.to_string());
    out.push_str(",\"reason_max_len\":");
    out.push_str(&CHAT_STATE_REASON_MAX_LEN.to_string());
    out.push_str(",\"seen_event_ids_max\":");
    out.push_str(&CHAT_STATE_SEEN_EVENT_IDS_MAX.to_string());
    out.push_str(",\"task_id_max_len\":");
    out.push_str(&CHAT_STATE_TASK_ID_MAX_LEN.to_string());
    out.push_str("},\"mermaid\":");
    push_json_str(&mut out, &mermaid);
    out.push_str(",\"model_check\":{\"edges\":");
    out.push_str(&mc.edges_checked.to_string());
    out.push_str(",\"interleavings\":");
    out.push_str(&mc.interleavings_checked.to_string());
    out.push_str(",\"ok\":");
    out.push_str(if mc.ok { "true" } else { "false" });
    out.push_str(",\"states\":");
    out.push_str(&mc.states_checked.to_string());
    out.push_str("},\"replay_snapshot\":");
    push_snapshot_canonical_json(&mut out, &replay_snap);
    out.push_str(",\"spec_sha256\":");
    push_json_str(&mut out, CHAT_FSM_SPEC_SHA256);
    out.push_str(",\"states\":[");
    for (i, st) in ALL_STATES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, st.as_str());
    }
    out.push_str("],\"task_priority\":[");
    for (i, st) in TASK_PRIORITY.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, st.as_str());
    }
    out.push_str("],\"task_priority_cases\":[");
    for (i, (derived, tasks)) in priority_outcomes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"derived\":");
        match derived {
            Some(st) => push_json_str(&mut out, st.as_str()),
            None => out.push_str("null"),
        }
        out.push_str(",\"tasks\":[");
        for (j, &(tid, tst)) in tasks.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push('[');
            push_json_str(&mut out, tid);
            out.push(',');
            push_json_str(&mut out, tst.as_str());
            out.push(']');
        }
        out.push_str("]}");
    }
    out.push_str("],\"transition_matrix\":{");
    for (i, (k, v)) in transition_matrix.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        push_json_str(&mut out, v);
    }
    out.push_str("},\"transition_steps\":[");
    for (i, (changed, evt, ok, seq, state)) in step_outcomes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"changed\":");
        out.push_str(if *changed { "true" } else { "false" });
        out.push_str(",\"event\":");
        match evt {
            Some(e) => push_event_canonical_json(&mut out, e),
            None => out.push_str("null"),
        }
        out.push_str(",\"ok\":");
        out.push_str(if *ok { "true" } else { "false" });
        out.push_str(",\"seq\":");
        out.push_str(&seq.to_string());
        out.push_str(",\"state\":");
        push_json_str(&mut out, state.as_str());
        out.push('}');
    }
    out.push_str("],\"version\":");
    out.push_str(&CHAT_STATE_VERSION.to_string());
    out.push_str("}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(label: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("pure-fsm-test-{label}-{pid}-{seq}-{nanos}"))
    }

    #[test]
    fn model_checker_passes_live_table() {
        let report = verify_model().expect("live FSM v2 model should verify cleanly");
        assert!(report.ok);
        assert_eq!(report.states_checked, 6);
        assert_eq!(report.edges_checked, 24);
        assert_eq!(report.interleavings_checked, 39);
    }

    #[test]
    fn mermaid_matches_live_transition_table_verbatim() {
        let expected = "\
stateDiagram-v2
    [*] --> IDLE
    IDLE --> RECEIVED
    IDLE --> WARN
    IDLE --> WORKING
    RECEIVED --> IDLE
    RECEIVED --> NEED_INPUT
    RECEIVED --> WARN
    RECEIVED --> WORKING
    WORKING --> DONE
    WORKING --> IDLE
    WORKING --> NEED_INPUT
    WORKING --> WARN
    WORKING --> WORKING
    NEED_INPUT --> DONE
    NEED_INPUT --> IDLE
    NEED_INPUT --> NEED_INPUT
    NEED_INPUT --> WARN
    NEED_INPUT --> WORKING
    WARN --> DONE
    WARN --> IDLE
    WARN --> NEED_INPUT
    WARN --> WARN
    WARN --> WORKING
    DONE --> IDLE
    DONE --> RECEIVED
";
        assert_eq!(build_mermaid(), expected);
    }

    #[test]
    fn transitions_are_deterministic_and_idempotent() {
        let base = ChatSnapshot::default();
        let (s1, e1, c1) =
            compute_transition(&base, ChatState::Working, "boot", 10.1234, Some("m1"), "evt-1")
                .unwrap();
        let (s2, e2, c2) =
            compute_transition(&base, ChatState::Working, "boot", 10.1234, Some("m1"), "evt-1")
                .unwrap();
        assert!(c1 && c2);
        assert_eq!(s1, s2);
        assert_eq!(e1, e2);
        assert_eq!(s1.version, 2);
        assert_eq!(s1.seq, 1);
        assert_eq!(s1.ts, 10.123);
        assert_eq!(s1.prev_state, Some(ChatState::Idle));

        // Duplicate event_id is a strict no-op (even though Working -> Received is disallowed).
        let (sd, ed, cd) =
            compute_transition(&s1, ChatState::Received, "dup", 11.0, Some("m2"), "evt-1").unwrap();
        assert!(!cd);
        assert!(ed.is_none());
        assert_eq!(sd, s1);
    }

    #[test]
    fn disallowed_transitions_are_rejected() {
        let idle = ChatSnapshot::default();
        let err = compute_transition(&idle, ChatState::Done, "skip", 1.0, None, "").unwrap_err();
        assert_eq!(
            err,
            FsmError::InvalidTransition {
                from: ChatState::Idle,
                to: ChatState::Done
            }
        );

        let (done, _, _) = {
            let (w, _, _) =
                compute_transition(&idle, ChatState::Working, "w", 1.0, None, "").unwrap();
            compute_transition(&w, ChatState::Done, "d", 2.0, None, "").unwrap()
        };
        let err2 =
            compute_transition(&done, ChatState::Working, "nope", 3.0, None, "").unwrap_err();
        assert_eq!(
            err2,
            FsmError::InvalidTransition {
                from: ChatState::Done,
                to: ChatState::Working
            }
        );
    }

    #[test]
    fn bounded_ring_buffers_and_active_task_cap() {
        let mut snap = ChatSnapshot::default();
        let total = CHAT_STATE_SEEN_EVENT_IDS_MAX + 15;
        for i in 0..total {
            let target = if i % 2 == 0 {
                ChatState::Working
            } else {
                ChatState::Warn
            };
            let (nxt, _, changed) =
                compute_transition(&snap, target, &format!("r-{i}"), 100.0 + i as f64, None, &format!("cap-{i}"))
                    .unwrap();
            assert!(changed);
            snap = nxt;
        }
        assert_eq!(snap.history.len(), CHAT_STATE_HISTORY_MAX);
        assert_eq!(
            snap.history.front().unwrap().seq,
            (total - CHAT_STATE_HISTORY_MAX + 1) as u64
        );
        assert_eq!(snap.seen_event_ids.len(), CHAT_STATE_SEEN_EVENT_IDS_MAX);
        assert_eq!(
            snap.seen_event_ids.back().unwrap(),
            &format!("cap-{}", total - 1)
        );

        // Active tasks cap evicts oldest (ts, task_id).
        let mut tsnap = ChatSnapshot::default();
        let t_total = CHAT_STATE_ACTIVE_TASKS_MAX + 8;
        for i in 0..t_total {
            let (nxt, _) = start_task(
                &tsnap,
                &format!("tk-{i:02}"),
                ChatState::Working,
                "work",
                i as f64,
                None,
                &format!("te-{i}"),
            )
            .unwrap();
            tsnap = nxt;
        }
        assert_eq!(tsnap.active_tasks.len(), CHAT_STATE_ACTIVE_TASKS_MAX);
        assert!(!tsnap.active_tasks.contains_key("tk-00"));
        assert!(tsnap.active_tasks.contains_key(&format!("tk-{:02}", t_total - 1)));
    }

    #[test]
    fn concurrent_two_task_lifecycle_and_replay() {
        let mut events = Vec::new();
        let s0 = ChatSnapshot::default();

        let (s1, e1) =
            start_task(&s0, "t1", ChatState::Working, "build", 1.0, Some("m1"), "e1").unwrap();
        assert_eq!(s1.state, ChatState::Working);
        assert_eq!(s1.active_tasks.len(), 1);
        events.extend(e1);

        let (s2, e2) =
            start_task(&s1, "t2", ChatState::NeedInput, "confirm", 2.0, Some("m2"), "e2").unwrap();
        assert_eq!(s2.state, ChatState::NeedInput);
        events.extend(e2);

        // Upgrading t1 to Warn raises global priority above NeedInput.
        let (s3, e3) =
            start_task(&s2, "t1", ChatState::Warn, "alert", 3.0, Some("m3"), "e3").unwrap();
        assert_eq!(s3.state, ChatState::Warn);
        events.extend(e3);

        // Finishing t1 leaves t2 (NeedInput) active; must NOT settle to Idle.
        let (s4, e4) =
            finish_task(&s3, "t1", ChatState::Done, "t1 fixed", 4.0, Some("m4"), "e4").unwrap();
        assert_eq!(s4.state, ChatState::NeedInput);
        assert_eq!(s4.active_tasks.len(), 1);
        assert!(!s4.active_tasks.contains_key("t1"));
        events.extend(e4);

        // Finishing final task t2 with Done settles to Idle.
        let (s5, e5) =
            finish_task(&s4, "t2", ChatState::Done, "t2 done", 5.0, Some("m5"), "e5").unwrap();
        assert_eq!(s5.state, ChatState::Idle);
        assert!(s5.active_tasks.is_empty());
        assert_eq!(s5.prev_state, Some(ChatState::Done));
        events.extend(e5);

        // Replay must reconstruct the exact snapshot; duplicate event_ids are skipped.
        let replayed = replay_events(&events).unwrap();
        assert_eq!(replayed, s5);

        let mut with_dups = events.clone();
        with_dups.push(events[0].clone());
        let replayed_dup = replay_events(&with_dups).unwrap();
        assert_eq!(replayed_dup, s5);
    }

    #[test]
    fn replay_rejects_state_mismatch() {
        let bad = vec![TransitionEvent {
            version: 2,
            seq: 1,
            event_id: "bad-1".to_string(),
            from: ChatState::Working,
            to: ChatState::Done,
            reason: "bad".to_string(),
            ts: 1.0,
            message_id: String::new(),
            task_op: None,
            task_id: String::new(),
            task_state: None,
        }];
        let err = replay_events(&bad).unwrap_err();
        assert_eq!(
            err,
            FsmError::ReplayStateMismatch {
                index: 0,
                expected: ChatState::Idle,
                found: ChatState::Working,
            }
        );
    }

    #[test]
    fn secret_redaction_covers_all_patterns_and_preserves_utf8() {
        let fake_bearer = format!("{} {}.{}", "Bearer", "eyJhbGciOiJIUzI1NiJ9", "FAKE_PAYLOAD");
        let fake_sk = ["sk", "proj", "FAKE_KEY_0123456789abcdef"].join("-");
        let fake_aiza = ["AIza", "SyFAKE_GEMINI_KEY_0123456789abc"].concat();
        let fake_aq = ["AQ", "Ab8RN6FAKE_OAUTH_TOKEN_123456"].join(".");
        let fake_discord = [
            "MTIzNDU2Nzg5MDEyMzQ1Njc4",
            "GhIjKl",
            "MnOpQrStUvWxYz0123456789abcdef",
        ]
        .join(".");
        let fake_webhook = ["https://discord.com", "api", "webhooks", "123456", "secret_tok"].join("/");
        let raw = format!(
            "施工中 {fake_bearer} | {fake_sk} | {fake_aiza} | {fake_aq} | {fake_discord} | {fake_webhook} | ?key=mysecret123"
        );
        let red = redact_secrets(&raw);
        assert!(red.starts_with("施工中 "));
        for leak in [
            "eyJhbGciOiJIUzI1NiJ9",
            "FAKE_KEY_0123456789abcdef",
            "FAKE_GEMINI_KEY_0123456789abc",
            "Ab8RN6FAKE_OAUTH_TOKEN_123456",
            "MTIzNDU2Nzg5MDEyMzQ1Njc4",
            "secret_tok",
            "mysecret123",
        ] {
            assert!(!red.contains(leak), "secret leaked in: {red}");
        }
        assert!(red.contains("Bearer [REDACTED]"));
        assert!(red.contains("[REDACTED_API_KEY]"));
        assert!(red.contains("[REDACTED_GEMINI_KEY]"));
        assert!(red.contains("[REDACTED_TOKEN]"));
        assert!(red.contains("[REDACTED_DISCORD_TOKEN]"));
        assert!(red.contains("[REDACTED_WEBHOOK]"));
        assert!(red.contains("?key=[REDACTED]"));

        // Redaction must be strictly idempotent (critical for deterministic event replay).
        assert_eq!(redact_secrets(&red), red, "redact_secrets must be idempotent");
        assert_eq!(
            redact_secrets("Bearer [REDACTED]"),
            "Bearer [REDACTED]",
            "Bearer placeholder must not gain extra brackets"
        );
        assert_eq!(
            redact_secrets("Bearer [REDACTED_TOKEN], ok"),
            "Bearer [REDACTED_TOKEN], ok"
        );

        // Non-secrets (including hyphens/dots) must stay intact.
        let benign = "task-1234567890abcdef pure-fsm.0.1.0 正常訊息";
        assert_eq!(redact_secrets(benign), benign);

        // Hyphen/underscore-prefixed tokens must redact without false-positiving benign slugs.
        let pref_sk = ["sk-", "ant-", "api03-", "ABCDEF1234567890abcdef"].concat();
        let pref_aq = ["AQ.", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"].concat();
        for sample in [
            format!("note-{pref_sk}.txt"),
            format!("note_{pref_sk}.txt"),
            format!("tok-{pref_aq}.txt"),
        ] {
            let out = redact_secrets(&sample);
            assert!(!out.contains(&pref_sk), "leaked sk- in {sample} -> {out}");
            assert!(!out.contains(&pref_aq), "leaked AQ. in {sample} -> {out}");
        }
        for slug in [
            "disk-compact-20261230-check",
            "task-1234567890abcdef",
            "risk-1234567890abcdef",
        ] {
            assert_eq!(redact_secrets(slug), slug, "benign slug clobbered: {slug}");
        }

        // Transition reason redacts secrets and caps at 160 Unicode chars without panicking.
        let long_cjk = format!("{} {}", "測試".repeat(100), fake_sk);
        let (snap, evt, _) =
            compute_transition(&ChatSnapshot::default(), ChatState::Working, &long_cjk, 1.0, None, "")
                .unwrap();
        assert!(!snap.reason.contains("FAKE_KEY_0123456789abcdef"));
        assert!(snap.reason.chars().count() <= CHAT_STATE_REASON_MAX_LEN);
        assert_eq!(evt.unwrap().reason, snap.reason);

        // Replay of events containing redacted Bearer/sk- reasons must match verbatim.
        let (r1, re1) = start_task(
            &ChatSnapshot::default(),
            "deploy",
            ChatState::Working,
            &format!("token={fake_bearer}"),
            1.0,
            Some("m1"),
            "re-1",
        )
        .unwrap();
        let (r2, re2) = start_task(
            &r1,
            "audit",
            ChatState::Warn,
            &format!("key={fake_sk}"),
            2.0,
            Some("m2"),
            "re-2",
        )
        .unwrap();
        let mut all_evts = re1;
        all_evts.extend(re2);
        assert_eq!(replay_events(&all_evts).unwrap(), r2);
    }

    #[test]
    fn write_atomic_private_writes_0600_and_cleans_temp_files() {
        let dir = unique_test_dir("atomic");
        let path = dir.join("state-snapshot.json");
        let (snap, _, _) =
            compute_transition(&ChatSnapshot::default(), ChatState::Working, "atomic", 42.5, Some("99"), "ae-1")
                .unwrap();
        write_snapshot_atomic(&path, &snap).unwrap();

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.ends_with('\n'));
        assert!(content.contains("\"state\":\"WORKING\""));
        assert!(content.contains("\"version\":2"));

        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 mode, got {mode:o}");
        }

        // Overwrite atomically and ensure no leftover temp files exist.
        let (snap2, _, _) =
            compute_transition(&snap, ChatState::Idle, "done", 43.0, Some(""), "ae-2").unwrap();
        write_snapshot_atomic(&path, &snap2).unwrap();
        let content2 = fs::read_to_string(&path).unwrap();
        assert!(content2.contains("\"state\":\"IDLE\""));

        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state-snapshot.json"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_transition_tables_are_rejected_by_model_checker() {
        // 1. Deadlock sink: DONE has no outgoing edges.
        let mut sink = live_transition_table();
        sink.insert(ChatState::Done, BTreeSet::new());
        let err_sink = verify_transition_table(&ALL_STATES, &sink, ChatState::Idle).unwrap_err();
        assert!(err_sink.to_string().contains("deadlock"));

        // 2. Trapped self-loop cycle: DONE -> {DONE}.
        let mut cycle = live_transition_table();
        cycle.insert(ChatState::Done, [ChatState::Done].into_iter().collect());
        let err_cycle = verify_transition_table(&ALL_STATES, &cycle, ChatState::Idle).unwrap_err();
        assert!(err_cycle.to_string().contains("deadlock"));

        // 3. Unreachable state: strip all incoming edges to NEED_INPUT.
        let mut unreachable = live_transition_table();
        for targets in unreachable.values_mut() {
            targets.remove(&ChatState::NeedInput);
        }
        let err_unreach =
            verify_transition_table(&ALL_STATES, &unreachable, ChatState::Idle).unwrap_err();
        assert!(err_unreach.to_string().contains("unreachable"));

        // 4. Unknown target outside provided states slice.
        let subset = [ChatState::Idle, ChatState::Working];
        let mut bad_target = BTreeMap::new();
        bad_target.insert(ChatState::Idle, [ChatState::Working].into_iter().collect());
        bad_target.insert(ChatState::Working, [ChatState::Done].into_iter().collect());
        let err_unknown = verify_transition_table(&subset, &bad_target, ChatState::Idle).unwrap_err();
        assert!(err_unknown.to_string().contains("not in states"));
    }

    #[test]
    fn task_helpers_reject_empty_id_and_invalid_states() {
        let idle = ChatSnapshot::default();
        assert_eq!(
            start_task(&idle, "   ", ChatState::Working, "x", 1.0, None, "").unwrap_err(),
            FsmError::EmptyTaskId
        );
        assert_eq!(
            start_task(&idle, "t1", ChatState::Idle, "x", 1.0, None, "").unwrap_err(),
            FsmError::InvalidTaskState(ChatState::Idle)
        );
        assert_eq!(
            start_task(&idle, "t1", ChatState::Done, "x", 1.0, None, "").unwrap_err(),
            FsmError::InvalidTaskState(ChatState::Done)
        );
        assert_eq!(
            finish_task(&idle, "t1", ChatState::Working, "x", 1.0, None, "").unwrap_err(),
            FsmError::InvalidTaskState(ChatState::Working)
        );
    }

    #[test]
    fn start_task_from_done_settles_to_idle_then_enters_working() {
        let s0 = ChatSnapshot::default();
        let (w, _, _) = compute_transition(&s0, ChatState::Working, "w", 1.0, None, "e1").unwrap();
        let (done, _, _) = compute_transition(&w, ChatState::Done, "d", 2.0, None, "e2").unwrap();
        let (after, emitted) =
            start_task(&done, "t-next", ChatState::Working, "next", 3.0, Some("m"), "e3").unwrap();
        assert_eq!(after.state, ChatState::Working);
        assert_eq!(emitted.len(), 2);
        assert_eq!((emitted[0].from, emitted[0].to), (ChatState::Done, ChatState::Idle));
        assert_eq!(emitted[0].event_id, "e3:settle");
        assert_eq!(
            (emitted[1].from, emitted[1].to),
            (ChatState::Idle, ChatState::Working)
        );
        assert_eq!(emitted[1].event_id, "e3");

        // Re-invoking with the same event_id is a strict no-op.
        let (dup, dup_evts) =
            start_task(&after, "t-next", ChatState::Working, "dup", 4.0, Some("m"), "e3").unwrap();
        assert_eq!(dup, after);
        assert!(dup_evts.is_empty());
    }

    #[test]
    fn redact_secrets_handles_github_pem_and_sensitive_kv() {
        let ghp = ["ghp_", "0123456789abcdef0123456789abcdef0123"].concat();
        let pat = ["github_pat_", "11ABCDEFG_0123456789abcdef0123456789"].concat();
        let pem = ["-----BEGIN ", "RSA PRIVATE KEY-----\nMIIE_SYNTHETIC\n-----END ", "RSA PRIVATE KEY-----"].concat();
        let gen_pem = ["-----BEGIN ", "PRIVATE KEY-----\nSYNTHETIC_DER\n-----END ", "PRIVATE KEY-----"].concat();

        let sample = format!(
            "gh={ghp} pat={pat}\n{pem}\n{gen_pem}\napi_key=SYNTHETIC_SECRET_VALUE_123456\nDISCORD_BOT_TOKEN=SYNTHETIC_BOT_TOKEN_987654\nDB_PASSWORD=SyntheticPassword999\nstatus=active timeout=30 state=HEALTHY rc=0 port=8445 path=/tmp/foo"
        );
        let out = redact_secrets(&sample);

        for leaked in [
            ghp.as_str(),
            pat.as_str(),
            "MIIE_SYNTHETIC",
            "SYNTHETIC_DER",
            "SYNTHETIC_SECRET_VALUE_123456",
            "SYNTHETIC_BOT_TOKEN_987654",
            "SyntheticPassword999",
        ] {
            assert!(!out.contains(leaked), "secret leaked: {leaked}\nout={out}");
        }
        assert!(out.contains("[REDACTED_TOKEN]"));
        assert!(out.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(out.contains("api_key=[REDACTED]"));
        assert!(out.contains("DISCORD_BOT_TOKEN=[REDACTED]"));
        assert!(out.contains("DB_PASSWORD=[REDACTED]"));

        // Non-sensitive kv pairs must remain untouched.
        for ok_kv in [
            "status=active",
            "timeout=30",
            "state=HEALTHY",
            "rc=0",
            "port=8445",
            "path=/tmp/foo",
        ] {
            assert!(out.contains(ok_kv), "non-sensitive kv clobbered: {ok_kv}\nout={out}");
        }
    }

    #[test]
    fn generated_spec_conformance_report_is_deterministic() {
        assert_eq!(CHAT_FSM_SPEC_SHA256.len(), 64);
        assert_eq!(INITIAL_STATE, ChatState::Idle);
        assert_eq!(ChatSnapshot::default().state, INITIAL_STATE);
        assert_eq!(ALL_STATES[0], INITIAL_STATE);
        assert_eq!(TASK_PRIORITY.len(), 4);
        let r1 = conformance_report_json().expect("conformance report should succeed");
        let r2 = conformance_report_json().expect("repeated conformance report should succeed");
        assert_eq!(r1, r2, "conformance report must be byte-for-byte deterministic");
        assert!(r1.ends_with('\n'));
        assert!(r1.contains(&format!("\"spec_sha256\":\"{CHAT_FSM_SPEC_SHA256}\"")));
        assert!(r1.contains("\"transition_matrix\":{"));
        assert!(r1.contains("\"IDLE->DONE\":\"DENY\""));
        assert!(r1.contains("\"IDLE->WORKING\":\"ALLOW\""));
    }
}
