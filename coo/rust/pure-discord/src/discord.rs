//! Secret-safe Discord REST v10 client, message chunker, channel topic sync,
//! reaction resolver, and zero-crate HTTPS transport (via `curl -H @-`).
//!
//! Transport design choice (zero external crates):
//! Rather than hand-rolling TLS 1.3 or linking C OpenSSL headers directly, live
//! HTTPS calls shell out to system `curl` (`--proto =https`) and stream the
//! `Authorization: Bot <token>` header strictly over stdin (`-H @-`) from a
//! zeroizing buffer. The bot token NEVER appears in `/proc/<pid>/cmdline`, argv,
//! temp files, `Debug`/`Display` output, or error messages.

use crate::config::{Config, non_empty_env, read_kv_key};
use crate::json::{self, JsonValue, push_json_f64, push_json_str, safe_ts};
use crate::lock::FileLock;
use crate::store::{
    TopicState, collapse_whitespace_truncate, read_topic_state, settle_state_on_send_at,
    write_topic_state_unlocked,
};
use pure_fsm::{ChatSnapshot, ChatState, redact_secrets, write_atomic_private};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DISCORD_API_BASE: &str = "https://discord.com/api/v10";
pub const DISCORD_USER_AGENT: &str = "DiscordBot (https://github.com/ssyuand/pure, 1.0)";
pub const MAX_CHUNK_CHARS: usize = 1900;
pub const DISCORD_HARD_MESSAGE_LIMIT: usize = 2000;
pub const CHANNEL_TOPIC_MAX_LEN: usize = 1024;
pub const CHANNEL_TOPIC_MIN_INTERVAL_S: f64 = 300.0;
const CHANNEL_TOPIC_CST_OFFSET_SECS: i64 = 8 * 3600;
const MAX_TOPIC_UNIX_SECS: f64 = 253_402_300_799.0; // 9999-12-31T23:59:59Z
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 15;

pub const REACTION_MOODS: [(&str, &[&str]); 12] = [
    ("ack", &["🫡", "👀", "🤝", "👌", "👍"]),
    ("ok", &["👌", "👍", "🤝", "🙌", "🫡"]),
    ("win", &["🏆", "💯", "👑", "🚀", "🥳"]),
    ("fire", &["🔥", "⚡", "💥", "🚀", "💣"]),
    ("smirk", &["😈", "😏", "😼", "🤭", "😎"]),
    ("laugh", &["😂", "🤣", "💀", "😆", "😹"]),
    ("love", &["🫶", "💖", "🥰", "😍", "❤️"]),
    ("cool", &["😎", "🥶", "🧊", "🥂", "⚡"]),
    ("think", &["🤔", "🧠", "🧐", "💭", "🤨"]),
    ("facepalm", &["🤦", "🤷", "🙄", "😮‍💨", "🫠"]),
    ("shock", &["🤯", "😱", "😳", "👀", "🫨"]),
    ("angry", &["🤬", "😡", "💢", "😤", "🔪"]),
];

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Secret bot token wrapper that NEVER prints in `Debug` or `Display` and
/// zeroizes its heap buffer on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretToken(String);

impl SecretToken {
    /// Validates and wraps a bot token. Rejects empty values and any whitespace
    /// or control characters (preventing HTTP header / CRLF injection).
    pub fn new(raw: impl Into<String>) -> Result<Self, DiscordError> {
        let s = raw.into();
        if s.chars().any(|c| c.is_control()) {
            return Err(DiscordError::InvalidToken(
                "bot token must not contain control characters".to_string(),
            ));
        }
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(DiscordError::InvalidToken("empty bot token".to_string()));
        }
        if trimmed.chars().any(|c| c.is_whitespace()) {
            return Err(DiscordError::InvalidToken(
                "bot token must not contain whitespace".to_string(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Exposes the raw token strictly at the transport or Gateway boundary.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        // SAFETY: overwriting all bytes with 0x00 keeps the String valid UTF-8.
        let bytes = unsafe { self.0.as_bytes_mut() };
        zeroize_bytes(bytes);
    }
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Loads `DISCORD_BOT_TOKEN` from the process environment (highest priority) or
/// configured env files (`~/.config/hermes/chief-discord.env`, fallback
/// `~/.config/debian/chief-discord.env`). Never logs or prints the token.
pub fn load_bot_token(cfg: &Config) -> Option<SecretToken> {
    let env_val = non_empty_env("DISCORD_BOT_TOKEN");
    let mut paths: Vec<&Path> = vec![cfg.env_file.as_path()];
    if let Some(ref fb) = cfg.fallback_env_file {
        paths.push(fb.as_path());
    }
    load_bot_token_from_sources(env_val.as_deref(), &paths)
}

/// Pure testable token loader accepting an explicit env override and ordered file paths.
pub fn load_bot_token_from_sources(
    env_override: Option<&str>,
    paths: &[&Path],
) -> Option<SecretToken> {
    if let Some(raw) = env_override
        && let Ok(tok) = SecretToken::new(raw)
    {
        return Some(tok);
    }
    for path in paths {
        if let Some(raw) = read_kv_key(path, "DISCORD_BOT_TOKEN")
            && let Ok(tok) = SecretToken::new(raw)
        {
            return Some(tok);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq)]
pub enum DiscordError {
    InvalidToken(String),
    MissingConfig(String),
    InvalidChannelId(String),
    InvalidReplyTo(String),
    InvalidMessageId(String),
    InvalidReaction(String),
    EmptyMessage,
    MessageTooLong { len: usize, max: usize },
    InvalidUrl(String),
    Transport(String),
    Http {
        status: u16,
        message: String,
        retry_after: Option<f64>,
    },
    Storage(String),
}

impl fmt::Display for DiscordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiscordError::InvalidToken(m) => write!(f, "invalid token: {m}"),
            DiscordError::MissingConfig(m) => write!(f, "missing config: {m}"),
            DiscordError::InvalidChannelId(m) => write!(f, "invalid channel_id: {m}"),
            DiscordError::InvalidReplyTo(m) => write!(f, "invalid --reply-to: {m}"),
            DiscordError::InvalidMessageId(m) => write!(f, "invalid message_id: {m}"),
            DiscordError::InvalidReaction(m) => write!(f, "invalid reaction: {m}"),
            DiscordError::EmptyMessage => write!(f, "message content is empty"),
            DiscordError::MessageTooLong { len, max } => {
                write!(f, "message length {len} exceeds maximum {max} chars")
            }
            DiscordError::InvalidUrl(m) => write!(f, "invalid url: {m}"),
            DiscordError::Transport(m) => write!(f, "transport error: {m}"),
            DiscordError::Http {
                status,
                message,
                retry_after,
            } => {
                if let Some(ra) = retry_after {
                    write!(f, "HTTP {status} (retry_after={ra}s): {message}")
                } else {
                    write!(f, "HTTP {status}: {message}")
                }
            }
            DiscordError::Storage(m) => write!(f, "storage error: {m}"),
        }
    }
}

impl std::error::Error for DiscordError {}

fn scrub_secret(text: &str, token: Option<&SecretToken>) -> String {
    let mut out = text.to_string();
    if let Some(tok) = token {
        let raw = tok.expose();
        if !raw.is_empty() && out.contains(raw) {
            out = out.replace(raw, "[REDACTED]");
        }
    }
    redact_secrets(&out)
}

/// Validates a Discord numeric snowflake ID (1..=32 ASCII digits).
pub fn validate_snowflake_id(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty numeric ID");
    }
    if trimmed.len() > 32 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected numeric Discord snowflake ID");
    }
    Ok(trimmed.to_string())
}

/// Pure UTF-8-safe Discord message chunker (`max_chars` measured in Unicode scalar values).
///
/// Prefers breaking on paragraph boundaries (`\n\n`), then newlines (`\n`), then spaces (` `),
/// falling back to the exact `max_chars` char boundary when no separator sits past `max_chars / 3`.
pub fn chunk_message(text: &str, max_chars: usize) -> Vec<String> {
    let normalized = text.replace("\r\n", "\n");
    let mut rest = normalized.trim();
    if rest.is_empty() {
        return Vec::new();
    }

    let limit = max_chars.max(1);
    let mut chunks = Vec::new();

    while !rest.is_empty() {
        let end_byte = match rest.char_indices().nth(limit) {
            Some((idx, _)) => idx,
            None => {
                chunks.push(rest.to_string());
                break;
            }
        };

        let window = &rest[..end_byte];
        let min_cut_byte = rest
            .char_indices()
            .nth(limit / 3)
            .map_or(0, |(idx, _)| idx);

        let (mut cut_byte, cut_on_space) = if let Some(pos) = window.rfind("\n\n")
            && pos >= min_cut_byte
        {
            (pos, false)
        } else if let Some(pos) = window.rfind('\n')
            && pos >= min_cut_byte
        {
            (pos, false)
        } else if let Some(pos) = window.rfind(' ')
            && pos >= min_cut_byte
        {
            (pos, true)
        } else {
            (end_byte, false)
        };

        let mut chunk = rest[..cut_byte].trim_end();
        if chunk.is_empty() {
            chunk = &rest[..end_byte];
            cut_byte = end_byte;
        }
        chunks.push(chunk.to_string());

        let mut next = &rest[cut_byte..];
        if cut_on_space && next.starts_with(' ') {
            next = &next[1..];
        }
        rest = next.trim_start_matches('\n');
    }

    chunks
}

/// Builds a Discord `POST /channels/{id}/messages` JSON payload, validating numeric `reply_to`
/// if present and redacting accidental secrets.
pub fn build_send_payload(text: &str, reply_to: Option<&str>) -> Result<String, DiscordError> {
    let valid_reply = match reply_to {
        Some(raw) => Some(
            validate_snowflake_id(raw)
                .map_err(|_| DiscordError::InvalidReplyTo(raw.to_string()))?,
        ),
        None => None,
    };

    let redacted = redact_secrets(text);
    let content = redacted.trim();
    if content.is_empty() {
        return Err(DiscordError::EmptyMessage);
    }
    let char_len = content.chars().count();
    if char_len > DISCORD_HARD_MESSAGE_LIMIT {
        return Err(DiscordError::MessageTooLong {
            len: char_len,
            max: DISCORD_HARD_MESSAGE_LIMIT,
        });
    }

    let mut out = String::with_capacity(content.len() + 128);
    out.push_str("{\"content\":");
    push_json_str(&mut out, content);
    if let Some(ref mid) = valid_reply {
        out.push_str(",\"message_reference\":{\"message_id\":");
        push_json_str(&mut out, mid);
        out.push_str(",\"fail_if_not_exists\":false},\"allowed_mentions\":{\"replied_user\":false}");
    }
    out.push('}');
    Ok(out)
}

fn topic_base_for_state(state: ChatState) -> &'static str {
    match state {
        ChatState::Idle | ChatState::Done => "待命中｜全系統正常",
        ChatState::Received => "已收到｜處理中",
        ChatState::Working => "施工中｜背景任務",
        ChatState::NeedInput => "等待回覆｜需你拍板",
        ChatState::Warn => "需注意｜有異常",
    }
}

fn is_noisy_topic_reason(reason: &str) -> bool {
    let low = reason.trim().to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    low.starts_with("presence:")
        || matches!(
            low.as_str(),
            "settled" | "status:working" | "status:done" | "status:warn"
        )
}

fn format_topic_cst_hhmm(ts: f64) -> Option<String> {
    let clean = safe_ts(ts);
    if clean <= 0.0 || clean > MAX_TOPIC_UNIX_SECS {
        return None;
    }
    let unix_secs = clean.floor() as i64;
    let sec_of_day = (unix_secs + CHANNEL_TOPIC_CST_OFFSET_SECS).rem_euclid(86_400);
    let hh = sec_of_day / 3600;
    let mm = (sec_of_day % 3600) / 60;
    Some(format!("{hh:02}:{mm:02}"))
}

/// Pure single-line Traditional Chinese channel topic formatter matching `chief-discord.py`.
pub fn build_channel_topic(snap: &ChatSnapshot) -> String {
    let base = topic_base_for_state(snap.state);
    let mut meta_parts: Vec<String> = Vec::new();
    if snap.seq > 0 {
        meta_parts.push(format!("seq#{}", snap.seq));
    }
    if let Some(hhmm) = format_topic_cst_hhmm(snap.ts) {
        meta_parts.push(hhmm);
    }
    if let Some(prev) = snap.prev_state
        && prev != snap.state
    {
        meta_parts.push(format!("{}->{}", prev.as_str(), snap.state.as_str()));
    }

    let mut clean_reason = if !is_noisy_topic_reason(&snap.reason) {
        let redacted = redact_secrets(&snap.reason);
        collapse_whitespace_truncate(&redacted, CHANNEL_TOPIC_MAX_LEN)
    } else {
        String::new()
    };

    if !clean_reason.is_empty() {
        let suffix_chars = if meta_parts.is_empty() {
            0
        } else {
            1 + meta_parts
                .iter()
                .map(|p| p.chars().count())
                .sum::<usize>()
                + (meta_parts.len() - 1)
        };
        let used = base.chars().count() + 1 + suffix_chars;
        if let Some(budget) = CHANNEL_TOPIC_MAX_LEN.checked_sub(used)
            && budget > 0
        {
            clean_reason = clean_reason
                .chars()
                .take(budget)
                .collect::<String>()
                .trim()
                .to_string();
        } else {
            clean_reason.clear();
        }
    }

    let mut parts: Vec<String> = Vec::with_capacity(2 + meta_parts.len());
    parts.push(base.to_string());
    if !clean_reason.is_empty() {
        parts.push(clean_reason);
    }
    parts.extend(meta_parts);

    let joined = redact_secrets(&parts.join("｜"));
    collapse_whitespace_truncate(&joined, CHANNEL_TOPIC_MAX_LEN)
}

#[derive(Debug, Clone, PartialEq)]
pub enum TopicDecision {
    Send { topic: String, payload_json: String },
    SkippedUnchanged { topic: String },
    SkippedCooldown { topic: String, wait_s: f64 },
}

/// Evaluates whether a channel topic update is due against `last_state` and `min_interval_s`,
/// returning the exact `{"topic":"..."}` PATCH payload when due.
pub fn build_topic_payload(
    state_snap: &ChatSnapshot,
    last_state: &TopicState,
    now_ts: f64,
    min_interval_s: f64,
) -> TopicDecision {
    let topic = build_channel_topic(state_snap);
    if topic == last_state.topic {
        return TopicDecision::SkippedUnchanged { topic };
    }
    let cooldown = if min_interval_s.is_finite() && min_interval_s > 0.0 {
        min_interval_s
    } else {
        0.0
    };
    let clean_now = safe_ts(now_ts);
    if last_state.ts > 0.0 && (clean_now - last_state.ts) < cooldown {
        let wait_s = safe_ts(cooldown - (clean_now - last_state.ts));
        return TopicDecision::SkippedCooldown { topic, wait_s };
    }

    let mut payload_json = String::with_capacity(topic.len() + 16);
    payload_json.push_str("{\"topic\":");
    push_json_str(&mut payload_json, &topic);
    payload_json.push('}');
    TopicDecision::Send {
        topic,
        payload_json,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TopicSyncOutcome {
    pub synced: bool,
    pub dry_run: bool,
    pub skipped: Option<String>,
    pub topic: String,
    pub ts: Option<f64>,
    pub wait_s: Option<f64>,
    pub error: Option<String>,
    pub http_status: Option<u16>,
    pub retry_after: Option<f64>,
}

impl TopicSyncOutcome {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.topic.len() + 128);
        out.push_str("{\"ok\":");
        out.push_str(if self.error.is_none() { "true" } else { "false" });
        out.push_str(",\"synced\":");
        out.push_str(if self.synced { "true" } else { "false" });
        if self.dry_run {
            out.push_str(",\"dry_run\":true");
        }
        if let Some(ref sk) = self.skipped {
            out.push_str(",\"skipped\":");
            push_json_str(&mut out, sk);
        }
        out.push_str(",\"topic\":");
        push_json_str(&mut out, &self.topic);
        if let Some(ts) = self.ts {
            out.push_str(",\"ts\":");
            push_json_f64(&mut out, ts);
        }
        if let Some(wait_s) = self.wait_s {
            out.push_str(",\"wait_s\":");
            push_json_f64(&mut out, wait_s);
        }
        if let Some(code) = self.http_status {
            out.push_str(",\"code\":");
            out.push_str(&code.to_string());
        }
        if let Some(ra) = self.retry_after {
            out.push_str(",\"retry_after\":");
            push_json_f64(&mut out, ra);
        }
        if let Some(ref err) = self.error {
            out.push_str(",\"error\":");
            push_json_str(&mut out, err);
        }
        out.push('}');
        out
    }
}

/// Cooldown-throttled `#chief` channel topic sync matching Python's `sync_channel_topic_if_due`.
///
/// Serializes `topic-state.json` access with `FileLock`, skips unchanged/cooldown states,
/// and leaves `topic-state.json` untouched on dry-run or HTTP/transport failure.
pub fn sync_channel_topic_if_due<T: HttpTransport>(
    cfg: &Config,
    state_snap: &ChatSnapshot,
    token: Option<&SecretToken>,
    transport: &T,
    now_ts: f64,
    min_interval_s: f64,
    dry_run: bool,
) -> TopicSyncOutcome {
    let topic = build_channel_topic(state_snap);

    if dry_run {
        let last = read_topic_state(&cfg.topic_state_file);
        return match build_topic_payload(state_snap, &last, now_ts, min_interval_s) {
            TopicDecision::SkippedUnchanged { topic } => TopicSyncOutcome {
                synced: false,
                dry_run: true,
                skipped: Some("unchanged".to_string()),
                topic,
                ts: None,
                wait_s: None,
                error: None,
                http_status: None,
                retry_after: None,
            },
            TopicDecision::SkippedCooldown { topic, wait_s } => TopicSyncOutcome {
                synced: false,
                dry_run: true,
                skipped: Some("cooldown".to_string()),
                topic,
                ts: None,
                wait_s: Some(wait_s),
                error: None,
                http_status: None,
                retry_after: None,
            },
            TopicDecision::Send { topic, .. } => TopicSyncOutcome {
                synced: false,
                dry_run: true,
                skipped: Some("dry_run".to_string()),
                topic,
                ts: None,
                wait_s: None,
                error: None,
                http_status: None,
                retry_after: None,
            },
        };
    }

    let channel_id = match validate_snowflake_id(&cfg.channel_id) {
        Ok(cid) => cid,
        Err(_) => {
            return TopicSyncOutcome {
                synced: false,
                dry_run: false,
                skipped: Some("no_channel_id".to_string()),
                topic,
                ts: None,
                wait_s: None,
                error: None,
                http_status: None,
                retry_after: None,
            };
        }
    };

    let Some(tok) = token else {
        return TopicSyncOutcome {
            synced: false,
            dry_run: false,
            skipped: Some("no_token".to_string()),
            topic,
            ts: None,
            wait_s: None,
            error: None,
            http_status: None,
            retry_after: None,
        };
    };

    let _lock = match FileLock::acquire(&cfg.topic_state_file) {
        Ok(guard) => guard,
        Err(err) => {
            return TopicSyncOutcome {
                synced: false,
                dry_run: false,
                skipped: None,
                topic,
                ts: None,
                wait_s: None,
                error: Some(format!("lock failed: {err}")),
                http_status: None,
                retry_after: None,
            };
        }
    };

    let last = read_topic_state(&cfg.topic_state_file);
    let (final_topic, payload_json) =
        match build_topic_payload(state_snap, &last, now_ts, min_interval_s) {
            TopicDecision::SkippedUnchanged { topic } => {
                return TopicSyncOutcome {
                    synced: false,
                    dry_run: false,
                    skipped: Some("unchanged".to_string()),
                    topic,
                    ts: None,
                    wait_s: None,
                    error: None,
                    http_status: None,
                    retry_after: None,
                };
            }
            TopicDecision::SkippedCooldown { topic, wait_s } => {
                return TopicSyncOutcome {
                    synced: false,
                    dry_run: false,
                    skipped: Some("cooldown".to_string()),
                    topic,
                    ts: None,
                    wait_s: Some(wait_s),
                    error: None,
                    http_status: None,
                    retry_after: None,
                };
            }
            TopicDecision::Send {
                topic,
                payload_json,
            } => (topic, payload_json),
        };

    let url = format!("{DISCORD_API_BASE}/channels/{channel_id}");
    match discord_patch(transport, &url, tok, &payload_json) {
        Ok(_) => {
            let clean_now = safe_ts(now_ts);
            if let Err(err) =
                write_topic_state_unlocked(&cfg.topic_state_file, &final_topic, clean_now)
            {
                return TopicSyncOutcome {
                    synced: false,
                    dry_run: false,
                    skipped: None,
                    topic: final_topic,
                    ts: None,
                    wait_s: None,
                    error: Some(format!("persist topic-state failed: {err}")),
                    http_status: None,
                    retry_after: None,
                };
            }
            TopicSyncOutcome {
                synced: true,
                dry_run: false,
                skipped: None,
                topic: final_topic,
                ts: Some(clean_now),
                wait_s: None,
                error: None,
                http_status: None,
                retry_after: None,
            }
        }
        Err(DiscordError::Http {
            status,
            retry_after,
            ..
        }) => TopicSyncOutcome {
            synced: false,
            dry_run: false,
            skipped: None,
            topic: final_topic,
            ts: None,
            wait_s: None,
            error: Some(format!("http_{status}")),
            http_status: Some(status),
            retry_after,
        },
        Err(err) => TopicSyncOutcome {
            synced: false,
            dry_run: false,
            skipped: None,
            topic: final_topic,
            ts: None,
            wait_s: None,
            error: Some(scrub_secret(&err.to_string(), Some(tok))),
            http_status: None,
            retry_after: None,
        },
    }
}

/// Resolves a Unicode emoji, `mood:<name>`, or custom `name:id` / `<:name:id>` / `<a:name:id>`
/// into a canonical Discord reaction token.
pub fn resolve_reaction_token(raw: &str, seed: usize) -> Result<String, DiscordError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(DiscordError::InvalidReaction(
            "control characters not allowed in reaction".into(),
        ));
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(DiscordError::InvalidReaction("empty reaction emoji".into()));
    }
    if s.chars().any(|c| c.is_whitespace()) {
        return Err(DiscordError::InvalidReaction(format!(
            "whitespace not allowed in reaction '{s}'"
        )));
    }

    if let Some(rest) = s
        .strip_prefix("mood:")
        .or_else(|| s.strip_prefix("MOOD:"))
    {
        let mood = rest.trim().to_ascii_lowercase();
        for (name, candidates) in REACTION_MOODS {
            if name == mood {
                let idx = seed % candidates.len();
                return Ok(candidates[idx].to_string());
            }
        }
        return Err(DiscordError::InvalidReaction(format!(
            "unknown reaction mood '{mood}'"
        )));
    }

    if let Some(custom) = parse_custom_emoji_token(s) {
        return Ok(custom);
    }

    if s.is_ascii() {
        return Err(DiscordError::InvalidReaction(format!(
            "invalid reaction token '{s}' (expected Unicode emoji, mood:<name>, or name:id)"
        )));
    }

    Ok(s.to_string())
}

fn parse_custom_emoji_token(s: &str) -> Option<String> {
    let inner = if let Some(stripped) = s.strip_prefix("<a:").and_then(|x| x.strip_suffix('>')) {
        stripped
    } else if let Some(stripped) = s.strip_prefix("<:").and_then(|x| x.strip_suffix('>')) {
        stripped
    } else {
        s
    };
    let (name, id) = inner.split_once(':')?;
    if name.is_empty() || id.is_empty() {
        return None;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    if !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{name}:{id}"))
}

/// Percent-encodes a resolved reaction token for Discord's reaction URL path,
/// preserving `:` in custom `name:id` reactions.
pub fn encode_reaction_for_url(resolved: &str) -> String {
    let trimmed = resolved.trim();
    if let Some(custom) = parse_custom_emoji_token(trimmed) {
        return custom;
    }
    let mut out = String::with_capacity(trimmed.len() * 3);
    for &b in trimmed.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Patch,
    Put,
    Delete,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub retry_after: Option<f64>,
}

pub trait HttpTransport {
    fn request(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        json_body: Option<&str>,
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError>;
}

/// RAII private (`0600`) temp file holding ONLY the redacted JSON body (never the bot token).
struct TempBodyFile {
    path: PathBuf,
}

static TEMP_BODY_SEQ: AtomicU64 = AtomicU64::new(0);

impl TempBodyFile {
    fn create(bytes: &[u8]) -> Result<Self, DiscordError> {
        let seq = TEMP_BODY_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pure-discord-body-{}-{seq}-{nanos}.json",
            std::process::id()
        ));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&path)
            .map_err(|e| DiscordError::Transport(format!("temp body create failed: {e}")))?;
        #[cfg(unix)]
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(bytes)
            .map_err(|e| DiscordError::Transport(format!("temp body write failed: {e}")))?;
        file.flush()
            .map_err(|e| DiscordError::Transport(format!("temp body flush failed: {e}")))?;
        Ok(Self { path })
    }
}

impl Drop for TempBodyFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Real zero-crate HTTPS transport backed by `curl -q -sS --proto =https -H @-`.
///
/// The bot token is streamed exclusively via stdin (`-H @-`) from a zeroizing
/// buffer and is NEVER passed on the command line.
#[derive(Debug, Clone)]
pub struct CurlTransport {
    require_https: bool,
}

impl Default for CurlTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl CurlTransport {
    pub fn new() -> Self {
        Self {
            require_https: true,
        }
    }

    #[cfg(test)]
    fn allow_loopback_http_for_test() -> Self {
        Self {
            require_https: false,
        }
    }

    /// Builds `curl` argv strictly without any bot token or Authorization header.
    pub fn build_curl_args(
        &self,
        method: HttpMethod,
        url: &str,
        body_file: Option<&Path>,
        timeout_secs: u64,
    ) -> Result<Vec<String>, DiscordError> {
        if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DiscordError::InvalidUrl(
                "url contains whitespace or control chars".into(),
            ));
        }
        if self.require_https {
            if !url.starts_with("https://") {
                return Err(DiscordError::InvalidUrl(
                    "only https:// URLs are allowed".into(),
                ));
            }
        } else if !url.starts_with("https://") && !url.starts_with("http://127.0.0.1:") {
            return Err(DiscordError::InvalidUrl(
                "only https:// or http://127.0.0.1:<port> URLs are allowed".into(),
            ));
        }

        let mut args = vec![
            "-q".to_string(),
            "-sS".to_string(),
            "--max-time".to_string(),
            timeout_secs.max(1).to_string(),
        ];
        if self.require_https {
            args.push("--proto".to_string());
            args.push("=https".to_string());
        }
        args.push("-X".to_string());
        args.push(method.as_str().to_string());
        args.push("-H".to_string());
        args.push("@-".to_string());
        args.push("-D".to_string());
        args.push("-".to_string());
        if let Some(path) = body_file {
            args.push("--data-binary".to_string());
            args.push(format!("@{}", path.display()));
        }
        args.push(url.to_string());
        Ok(args)
    }

    fn build_stdin_headers(method: HttpMethod, token: &SecretToken, has_body: bool) -> ZeroizingBytes {
        let mut buf = Vec::with_capacity(token.expose().len() + 128);
        buf.extend_from_slice(b"Authorization: Bot ");
        buf.extend_from_slice(token.expose().as_bytes());
        buf.extend_from_slice(b"\nUser-Agent: ");
        buf.extend_from_slice(DISCORD_USER_AGENT.as_bytes());
        buf.extend_from_slice(b"\nExpect:\n");
        if has_body {
            buf.extend_from_slice(b"Content-Type: application/json\n");
        } else if !matches!(method, HttpMethod::Get | HttpMethod::Delete) {
            buf.extend_from_slice(b"Content-Length: 0\n");
        }
        ZeroizingBytes(buf)
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
    }
    None
}

fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn extract_retry_after(header_text: &str, body_text: &str) -> Option<f64> {
    let mut best: Option<f64> = None;
    let mut consider = |v: f64| {
        if v.is_finite() && v > 0.0 {
            best = Some(best.map_or(v, |cur| cur.max(v)));
        }
    };

    for line in header_text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if (key == "retry-after" || key == "x-ratelimit-reset-after")
                && let Ok(parsed) = v.trim().parse::<f64>()
            {
                consider(parsed);
            }
        }
    }

    if !body_text.trim().is_empty()
        && let Ok(parsed) = json::parse(body_text)
        && let Some(ra) = parsed
            .as_object()
            .and_then(|m| m.get("retry_after"))
            .and_then(JsonValue::as_f64)
    {
        consider(ra);
    }
    best
}

/// Parses `curl -D -` raw output (one or more HTTP header blocks followed by response body).
pub fn parse_curl_output(raw: &[u8]) -> Result<HttpResponse, DiscordError> {
    let mut rest = raw;
    let (status, final_headers) = loop {
        let Some((hdr_end, sep_len)) = find_header_end(rest) else {
            return Err(DiscordError::Transport(
                "malformed HTTP response from curl (missing header separator)".into(),
            ));
        };
        let hdr_str = String::from_utf8_lossy(&rest[..hdr_end]);
        let first_line = hdr_str.lines().next().unwrap_or("");
        let Some(status) = parse_status_line(first_line) else {
            return Err(DiscordError::Transport(
                "malformed HTTP status line from curl".into(),
            ));
        };
        rest = &rest[hdr_end + sep_len..];

        // Skip interim 1xx headers (e.g. 100 Continue) if another HTTP block follows.
        if (100..200).contains(&status) && rest.starts_with(b"HTTP/") {
            continue;
        }
        break (status, hdr_str.into_owned());
    };

    let body = String::from_utf8_lossy(rest).into_owned();
    let retry_after = if status == 429 {
        extract_retry_after(&final_headers, &body)
    } else {
        None
    };

    Ok(HttpResponse {
        status,
        body,
        retry_after,
    })
}

impl HttpTransport for CurlTransport {
    fn request(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        json_body: Option<&str>,
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let body_tmp = match json_body {
            Some(payload) => Some(TempBodyFile::create(payload.as_bytes())?),
            None => None,
        };
        let args = self.build_curl_args(
            method,
            url,
            body_tmp.as_ref().map(|t| t.path.as_path()),
            timeout_secs,
        )?;
        let stdin_headers = Self::build_stdin_headers(method, token, json_body.is_some());

        let mut child = Command::new("curl")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| DiscordError::Transport(format!("failed to spawn curl: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&stdin_headers.0).map_err(|e| {
                DiscordError::Transport(scrub_secret(
                    &format!("failed writing headers to curl stdin: {e}"),
                    Some(token),
                ))
            })?;
        }

        let output = child.wait_with_output().map_err(|e| {
            DiscordError::Transport(scrub_secret(
                &format!("failed waiting for curl: {e}"),
                Some(token),
            ))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let clean = scrub_secret(stderr.trim(), Some(token));
            return Err(DiscordError::Transport(format!(
                "curl exited with {}: {}",
                output.status,
                clean.chars().take(240).collect::<String>()
            )));
        }

        parse_curl_output(&output.stdout)
    }
}

fn check_http_success(
    resp: HttpResponse,
    token: &SecretToken,
) -> Result<HttpResponse, DiscordError> {
    if (200..300).contains(&resp.status) {
        return Ok(resp);
    }
    let clean_msg: String = scrub_secret(resp.body.trim(), Some(token))
        .chars()
        .take(240)
        .collect();
    Err(DiscordError::Http {
        status: resp.status,
        message: clean_msg,
        retry_after: resp.retry_after,
    })
}

pub fn discord_get<T: HttpTransport>(
    transport: &T,
    url: &str,
    token: &SecretToken,
) -> Result<HttpResponse, DiscordError> {
    let resp = transport.request(
        HttpMethod::Get,
        url,
        token,
        None,
        DEFAULT_HTTP_TIMEOUT_SECS,
    )?;
    check_http_success(resp, token)
}

/// Fetches the Discord Gateway v10 WebSocket URL via `GET /gateway/bot` and normalizes
/// it with `/?v=10&encoding=json`. Rejects non-`wss://` or malformed URLs.
pub fn fetch_gateway_url<T: HttpTransport>(
    transport: &T,
    token: &SecretToken,
) -> Result<String, DiscordError> {
    let url = format!("{DISCORD_API_BASE}/gateway/bot");
    let resp = discord_get(transport, &url, token)?;
    let parsed = json::parse(&resp.body).map_err(|e| {
        DiscordError::Transport(format!("invalid JSON from /gateway/bot: {e}"))
    })?;
    let raw_gw = parsed
        .as_object()
        .and_then(|m| m.get("url"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DiscordError::Transport("missing 'url' in /gateway/bot response".into()))?;
    if !raw_gw.starts_with("wss://") || raw_gw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DiscordError::InvalidUrl(
            "invalid gateway url returned by /gateway/bot".to_string(),
        ));
    }
    let base = raw_gw.trim_end_matches('/');
    if base.contains("v=") {
        Ok(base.to_string())
    } else if base.contains('?') {
        Ok(format!("{base}&v=10&encoding=json"))
    } else {
        Ok(format!("{base}/?v=10&encoding=json"))
    }
}

pub fn discord_post<T: HttpTransport>(
    transport: &T,
    url: &str,
    token: &SecretToken,
    json_body: &str,
) -> Result<HttpResponse, DiscordError> {
    let resp = transport.request(
        HttpMethod::Post,
        url,
        token,
        Some(json_body),
        DEFAULT_HTTP_TIMEOUT_SECS,
    )?;
    check_http_success(resp, token)
}

pub fn discord_patch<T: HttpTransport>(
    transport: &T,
    url: &str,
    token: &SecretToken,
    json_body: &str,
) -> Result<HttpResponse, DiscordError> {
    let resp = transport.request(
        HttpMethod::Patch,
        url,
        token,
        Some(json_body),
        DEFAULT_HTTP_TIMEOUT_SECS,
    )?;
    check_http_success(resp, token)
}

pub fn discord_put<T: HttpTransport>(
    transport: &T,
    url: &str,
    token: &SecretToken,
    json_body: Option<&str>,
) -> Result<HttpResponse, DiscordError> {
    let resp = transport.request(
        HttpMethod::Put,
        url,
        token,
        json_body,
        DEFAULT_HTTP_TIMEOUT_SECS,
    )?;
    check_http_success(resp, token)
}

pub fn discord_delete<T: HttpTransport>(
    transport: &T,
    url: &str,
    token: &SecretToken,
) -> Result<HttpResponse, DiscordError> {
    let resp = transport.request(
        HttpMethod::Delete,
        url,
        token,
        None,
        DEFAULT_HTTP_TIMEOUT_SECS,
    )?;
    check_http_success(resp, token)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendResult {
    pub chunks: usize,
    pub message_ids: Vec<String>,
    pub reply_to: Option<String>,
    pub settled: bool,
}

impl SendResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push_str("{\"ok\":true,\"chunks\":");
        out.push_str(&self.chunks.to_string());
        out.push_str(",\"message_ids\":[");
        for (idx, mid) in self.message_ids.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, mid);
        }
        out.push_str("],\"settled\":");
        out.push_str(if self.settled { "true" } else { "false" });
        if let Some(ref rid) = self.reply_to {
            out.push_str(",\"reply_to\":");
            push_json_str(&mut out, rid);
        }
        out.push('}');
        out
    }
}

/// Chunks `text` at 1900 chars, posts every chunk to `#chief` (`reply_to` on chunk 0 only),
/// and auto-settles `WORKING`/`RECEIVED` -> `IDLE` ONLY when `active_tasks` is empty.
pub fn send_message_chunks<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    text: &str,
    reply_to: Option<&str>,
    now_ts: f64,
) -> Result<SendResult, DiscordError> {
    let channel_id = validate_snowflake_id(&cfg.channel_id)
        .map_err(|_| DiscordError::InvalidChannelId(cfg.channel_id.clone()))?;
    let valid_reply = match reply_to {
        Some(raw) => Some(
            validate_snowflake_id(raw)
                .map_err(|_| DiscordError::InvalidReplyTo(raw.to_string()))?,
        ),
        None => None,
    };

    let redacted = redact_secrets(text);
    let chunks = chunk_message(&redacted, MAX_CHUNK_CHARS);
    if chunks.is_empty() {
        return Err(DiscordError::EmptyMessage);
    }

    let url = format!("{DISCORD_API_BASE}/channels/{channel_id}/messages");
    let mut message_ids = Vec::with_capacity(chunks.len());

    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_reply = if idx == 0 {
            valid_reply.as_deref()
        } else {
            None
        };
        let payload = build_send_payload(chunk, chunk_reply)?;
        let resp = discord_post(transport, &url, token, &payload)?;
        let msg_id = json::parse(&resp.body)
            .ok()
            .and_then(|v| {
                v.as_object()
                    .and_then(|m| m.get("id"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        message_ids.push(msg_id);
    }

    let settled = settle_state_on_send_at(cfg, now_ts)
        .map_err(|e| DiscordError::Storage(e.to_string()))?;

    Ok(SendResult {
        chunks: chunks.len(),
        message_ids,
        reply_to: valid_reply,
        settled,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactResult {
    pub message_id: String,
    pub emojis: Vec<String>,
}

impl ReactResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push_str("{\"ok\":true,\"reacted\":true,\"message_id\":");
        push_json_str(&mut out, &self.message_id);
        out.push_str(",\"emoji\":");
        push_json_str(&mut out, self.emojis.first().map_or("", String::as_str));
        out.push_str(",\"emojis\":[");
        for (idx, em) in self.emojis.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, em);
        }
        out.push_str("]}");
        out
    }
}

const REACTION_MAX_429_RETRIES: usize = 2;
const REACTION_MAX_RETRY_AFTER_S: f64 = 3.0;

fn run_reaction_with_429_retry<F>(mut op: F) -> Result<(), DiscordError>
where
    F: FnMut() -> Result<(), DiscordError>,
{
    let mut attempt = 0usize;
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(DiscordError::Http {
                status: 429,
                retry_after,
                ..
            }) if attempt < REACTION_MAX_429_RETRIES => {
                let wait_s = retry_after
                    .unwrap_or(0.5)
                    .clamp(0.05, REACTION_MAX_RETRY_AFTER_S);
                std::thread::sleep(std::time::Duration::from_secs_f64(wait_s));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Returns the persisted per-mood anti-repeat state file path (`reaction-state.json`).
pub fn reaction_state_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("reaction-state.json")
}

/// Reads `reaction-state.json` safely, degrading to an empty map if missing, unreadable,
/// corrupt, or containing non-object JSON. Non-string entries are skipped.
pub fn read_reaction_state(path: &Path) -> BTreeMap<String, String> {
    let mut state = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return state;
    };
    let Ok(parsed) = json::parse(&raw) else {
        return state;
    };
    let Some(map) = parsed.as_object() else {
        return state;
    };
    for (k, v) in map {
        if let Some(emoji) = v.as_str()
            && !k.trim().is_empty()
            && !emoji.trim().is_empty()
        {
            state.insert(k.trim().to_ascii_lowercase(), emoji.trim().to_string());
        }
    }
    state
}

/// Atomically writes `reaction-state.json` (mode `0600`). Caller must hold `FileLock::acquire(path)`.
pub fn write_reaction_state_unlocked(
    path: &Path,
    state: &BTreeMap<String, String>,
) -> Result<(), DiscordError> {
    let mut out = String::with_capacity(state.len().saturating_mul(24) + 4);
    out.push('{');
    for (idx, (k, v)) in state.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(&mut out, k);
        out.push_str(": ");
        push_json_str(&mut out, v);
    }
    out.push_str("}\n");
    write_atomic_private(path, out.as_bytes()).map_err(|e| DiscordError::Storage(e.to_string()))
}

fn parse_mood_name(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = s
        .strip_prefix("mood:")
        .or_else(|| s.strip_prefix("MOOD:"))?;
    Some(rest.trim().to_ascii_lowercase())
}

fn resolve_mood_with_state(
    mood: &str,
    seed: usize,
    state: &mut BTreeMap<String, String>,
) -> Result<String, DiscordError> {
    for (name, candidates) in REACTION_MOODS {
        if name == mood {
            let mut idx = seed % candidates.len();
            if candidates.len() > 1
                && state
                    .get(name)
                    .is_some_and(|prev| prev.as_str() == candidates[idx])
            {
                idx = (idx + 1) % candidates.len();
            }
            let chosen = candidates[idx].to_string();
            state.insert(name.to_string(), chosen.clone());
            return Ok(chosen);
        }
    }
    Err(DiscordError::InvalidReaction(format!(
        "unknown reaction mood '{mood}'"
    )))
}

/// Resolves and sends one or more reactions (`PUT .../reactions/{emoji}/@me`) to a message.
///
/// For `mood:<name>` tokens, rotates past the last persisted pick in
/// `cfg.data_dir/reaction-state.json` (mode `0600`, atomic under `FileLock`) so consecutive
/// calls avoid repeating the same emoji.
pub fn send_reactions<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    raw_msg_id: &str,
    raw_emojis: &[String],
    mood_seed: usize,
) -> Result<ReactResult, DiscordError> {
    let channel_id = validate_snowflake_id(&cfg.channel_id)
        .map_err(|_| DiscordError::InvalidChannelId(cfg.channel_id.clone()))?;
    let message_id = validate_snowflake_id(raw_msg_id)
        .map_err(|_| DiscordError::InvalidMessageId(raw_msg_id.to_string()))?;
    if raw_emojis.is_empty() {
        return Err(DiscordError::InvalidReaction(
            "at least one emoji is required".into(),
        ));
    }

    let has_mood = raw_emojis.iter().any(|tok| parse_mood_name(tok).is_some());
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::with_capacity(raw_emojis.len());

    if has_mood {
        let state_path = reaction_state_path(cfg);
        let _lock =
            FileLock::acquire(&state_path).map_err(|e| DiscordError::Storage(e.to_string()))?;
        let mut mood_state = read_reaction_state(&state_path);
        let mut changed = false;
        for (idx, tok) in raw_emojis.iter().enumerate() {
            let emoji = if let Some(mood) = parse_mood_name(tok) {
                let picked = resolve_mood_with_state(&mood, mood_seed.wrapping_add(idx), &mut mood_state)?;
                changed = true;
                picked
            } else {
                resolve_reaction_token(tok, mood_seed.wrapping_add(idx))?
            };
            if seen.insert(emoji.clone()) {
                resolved.push(emoji);
            }
        }
        if changed {
            write_reaction_state_unlocked(&state_path, &mood_state)?;
        }
    } else {
        for (idx, tok) in raw_emojis.iter().enumerate() {
            let emoji = resolve_reaction_token(tok, mood_seed.wrapping_add(idx))?;
            if seen.insert(emoji.clone()) {
                resolved.push(emoji);
            }
        }
    }

    for emoji in &resolved {
        let encoded = encode_reaction_for_url(emoji);
        let url = format!(
            "{DISCORD_API_BASE}/channels/{channel_id}/messages/{message_id}/reactions/{encoded}/@me"
        );
        run_reaction_with_429_retry(|| discord_put(transport, &url, token, None).map(|_| ()))?;
    }

    Ok(ReactResult {
        message_id,
        emojis: resolved,
    })
}

/// Deletes the bot's own reaction (`DELETE .../reactions/{emoji}/@me`), ignoring HTTP 404.
pub fn delete_reaction<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    raw_msg_id: &str,
    emoji: &str,
) -> Result<(), DiscordError> {
    let channel_id = validate_snowflake_id(&cfg.channel_id)
        .map_err(|_| DiscordError::InvalidChannelId(cfg.channel_id.clone()))?;
    let message_id = validate_snowflake_id(raw_msg_id)
        .map_err(|_| DiscordError::InvalidMessageId(raw_msg_id.to_string()))?;
    let resolved = resolve_reaction_token(emoji, 0)?;
    let encoded = encode_reaction_for_url(&resolved);
    let url = format!(
        "{DISCORD_API_BASE}/channels/{channel_id}/messages/{message_id}/reactions/{encoded}/@me"
    );
    run_reaction_with_429_retry(|| match discord_delete(transport, &url, token) {
        Ok(_) => Ok(()),
        Err(DiscordError::Http { status: 404, .. }) => Ok(()),
        Err(e) => Err(e),
    })
}

/// Fires one Discord Typing Indicator (`POST /channels/{channel_id}/typing`).
pub fn trigger_typing_once<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
) -> Result<(), DiscordError> {
    let channel_id = validate_snowflake_id(&cfg.channel_id)
        .map_err(|_| DiscordError::InvalidChannelId(cfg.channel_id.clone()))?;
    let url = format!("{DISCORD_API_BASE}/channels/{channel_id}/typing");
    discord_post(transport, &url, token, "{}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{apply_status_at, read_snapshot_or_default, save_snapshot_atomic};
    use pure_fsm::TaskEntry;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::thread;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_cfg(label: &str, channel_id: &str) -> Config {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "pure-discord-rest-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Config::with_channel_id(dir, channel_id.to_string())
    }

    fn fake_token() -> SecretToken {
        let raw = [
            "MTIzNDU2Nzg5MDEyMzQ1Njc4",
            "GhIjKl",
            "MnOpQrStUvWxYz0123456789",
        ]
        .join(".");
        SecretToken::new(raw).unwrap()
    }

    struct MockCall {
        method: HttpMethod,
        url: String,
        body: Option<String>,
    }

    type MockResponder =
        Box<dyn Fn(HttpMethod, &str, Option<&str>) -> Result<HttpResponse, DiscordError>>;

    struct MockTransport {
        calls: RefCell<Vec<MockCall>>,
        responder: MockResponder,
    }

    impl MockTransport {
        fn ok_with_id(prefix: &'static str) -> Self {
            let counter = AtomicU64::new(1);
            Self {
                calls: RefCell::new(Vec::new()),
                responder: Box::new(move |_m, _u, _b| {
                    let n = counter.fetch_add(1, Ordering::Relaxed);
                    Ok(HttpResponse {
                        status: 200,
                        body: format!("{{\"id\":\"{prefix}{n}\"}}"),
                        retry_after: None,
                    })
                }),
            }
        }

        fn failing(err: DiscordError) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                responder: Box::new(move |_m, _u, _b| Err(err.clone())),
            }
        }
    }

    impl HttpTransport for MockTransport {
        fn request(
            &self,
            method: HttpMethod,
            url: &str,
            _token: &SecretToken,
            json_body: Option<&str>,
            _timeout_secs: u64,
        ) -> Result<HttpResponse, DiscordError> {
            self.calls.borrow_mut().push(MockCall {
                method,
                url: url.to_string(),
                body: json_body.map(str::to_string),
            });
            (self.responder)(method, url, json_body)
        }
    }

    #[test]
    fn secret_token_redacts_debug_display_and_rejects_header_injection() {
        let tok = fake_token();
        let raw = tok.expose().to_string();
        assert_eq!(format!("{tok:?}"), "[REDACTED]");
        assert_eq!(format!("{tok}"), "[REDACTED]");
        assert!(!format!("{tok:?}").contains(&raw));

        // Negative: empty, spaces, and CRLF header injection MUST be rejected.
        for bad in ["", "   ", "abc def", "tok\r\nX-Injected: 1", "tok\nnext", "tok\0null"] {
            assert!(
                SecretToken::new(bad).is_err(),
                "expected SecretToken::new to reject {bad:?}"
            );
        }

        // Positive: file fallback ordering (env override > primary > fallback).
        let cfg = temp_cfg("tok-load", "111");
        let p1 = cfg.data_dir.join("primary.env");
        let p2 = cfg.data_dir.join("debian.env");
        fs::write(&p2, format!("DISCORD_BOT_TOKEN=\"{raw}\"\n")).unwrap();
        let loaded_fb = load_bot_token_from_sources(None, &[&p1, &p2]).unwrap();
        assert_eq!(loaded_fb.expose(), raw);

        let override_raw = "OVERRIDE_TOKEN_9876543210";
        let loaded_env = load_bot_token_from_sources(Some(override_raw), &[&p1, &p2]).unwrap();
        assert_eq!(loaded_env.expose(), override_raw);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn chunk_message_preserves_utf8_cjk_emoji_and_prefers_clean_breaks() {
        assert!(chunk_message("   \r\n\t  ", 1900).is_empty());

        // CJK + 4-byte emoji strictly counted in Unicode scalar values (never panics on byte offsets).
        let cjk: String = "台灣直播主🔥".repeat(450); // 6 chars * 450 = 2700 chars
        let chunks = chunk_message(&cjk, MAX_CHUNK_CHARS);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].chars().count(), 1900);
        assert_eq!(chunks[1].chars().count(), 800);
        assert_eq!(chunks.concat(), cjk);

        // Paragraph break preferred over mid-word cut.
        let p1 = "甲".repeat(1200);
        let p2 = "乙".repeat(1200);
        let para = format!("{p1}\r\n\r\n{p2}");
        let para_chunks = chunk_message(&para, MAX_CHUNK_CHARS);
        assert_eq!(para_chunks, vec![p1, p2]);

        // Tiny limit (1 char) on 4-byte emoji works cleanly.
        let tiny = chunk_message("🔥🚀👌", 1);
        assert_eq!(tiny, vec!["🔥", "🚀", "👌"]);
    }

    #[test]
    fn build_send_payload_validates_reply_to_and_redacts_secrets() {
        let p1 = build_send_payload("你好，系統正常", None).unwrap();
        let parsed1 = json::parse(&p1).unwrap();
        let obj1 = parsed1.as_object().unwrap();
        assert_eq!(obj1.get("content").and_then(JsonValue::as_str), Some("你好，系統正常"));
        assert!(!obj1.contains_key("message_reference"));

        let p2 = build_send_payload("收到！", Some("123456789012345678")).unwrap();
        let parsed2 = json::parse(&p2).unwrap();
        let obj2 = parsed2.as_object().unwrap();
        let mref = obj2.get("message_reference").unwrap().as_object().unwrap();
        assert_eq!(
            mref.get("message_id").and_then(JsonValue::as_str),
            Some("123456789012345678")
        );
        assert_eq!(
            mref.get("fail_if_not_exists").and_then(JsonValue::as_bool),
            Some(false)
        );
        let am = obj2.get("allowed_mentions").unwrap().as_object().unwrap();
        assert_eq!(am.get("replied_user").and_then(JsonValue::as_bool), Some(false));

        // Secret redaction in outbound message content.
        let fake_sk = ["sk", "proj", "FAKE_SECRET_0123456789abcdef"].join("-");
        let p_red = build_send_payload(&format!("key={fake_sk}"), None).unwrap();
        assert!(!p_red.contains("FAKE_SECRET_0123456789abcdef"));
        assert!(p_red.contains("[REDACTED_API_KEY]"));

        // Negative: invalid reply_to values MUST be rejected.
        for bad_reply in ["", "abc", "123abc", "-100", "123 456", "123\",\"x\":1"] {
            assert!(
                matches!(
                    build_send_payload("ok", Some(bad_reply)),
                    Err(DiscordError::InvalidReplyTo(_))
                ),
                "expected invalid reply_to {bad_reply:?} to be rejected"
            );
        }

        // Negative: empty and oversized (>2000 chars) payloads rejected.
        assert_eq!(build_send_payload("   ", None), Err(DiscordError::EmptyMessage));
        assert!(matches!(
            build_send_payload(&"a".repeat(2001), None),
            Err(DiscordError::MessageTooLong { len: 2001, max: 2000 })
        ));
    }

    #[test]
    fn topic_formatter_and_cooldown_guard_match_python_parity() {
        // 2026-12-22 22:43 CST (UTC+8) = 2026-12-22 14:43:00 UTC = 1797950580
        let ts_2243_cst = 1_797_950_580.0;
        let snap = ChatSnapshot {
            state: ChatState::Working,
            prev_state: Some(ChatState::Received),
            reason: "status:working".to_string(),
            seq: 12,
            ts: ts_2243_cst,
            ..ChatSnapshot::default()
        };
        assert_eq!(
            build_channel_topic(&snap),
            "施工中｜背景任務｜seq#12｜22:43｜RECEIVED->WORKING"
        );

        // Huge reason truncates to 1024 chars while preserving metadata suffix.
        let long_snap = ChatSnapshot {
            reason: "x".repeat(2000),
            ..snap.clone()
        };
        let long_topic = build_channel_topic(&long_snap);
        assert_eq!(long_topic.chars().count(), CHANNEL_TOPIC_MAX_LEN);
        assert!(long_topic.ends_with("｜seq#12｜22:43｜RECEIVED->WORKING"));

        // Negative: overflow timestamp ignored safely.
        let overflow_snap = ChatSnapshot {
            state: ChatState::Working,
            ts: 1e30,
            ..ChatSnapshot::default()
        };
        assert_eq!(build_channel_topic(&overflow_snap), "施工中｜背景任務");

        // Cooldown guard + 0600 persistence + failure safety.
        let cfg = temp_cfg("topic-sync", "9988776655");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("ch");

        let idle_snap = ChatSnapshot::default();
        let r1 = sync_channel_topic_if_due(
            &cfg,
            &idle_snap,
            Some(&tok),
            &mock,
            1000.0,
            CHANNEL_TOPIC_MIN_INTERVAL_S,
            false,
        );
        assert!(r1.synced);
        assert_eq!(r1.topic, "待命中｜全系統正常");
        assert_eq!(mock.calls.borrow().len(), 1);
        assert_eq!(mock.calls.borrow()[0].method, HttpMethod::Patch);
        assert_eq!(
            mock.calls.borrow()[0].url,
            "https://discord.com/api/v10/channels/9988776655"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(&cfg.topic_state_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Unchanged topic skipped even after cooldown elapsed.
        let done_snap = ChatSnapshot {
            state: ChatState::Done,
            ..ChatSnapshot::default()
        };
        let r_same = sync_channel_topic_if_due(
            &cfg,
            &done_snap,
            Some(&tok),
            &mock,
            2000.0,
            CHANNEL_TOPIC_MIN_INTERVAL_S,
            false,
        );
        assert!(!r_same.synced);
        assert_eq!(r_same.skipped.as_deref(), Some("unchanged"));
        assert_eq!(mock.calls.borrow().len(), 1);

        // Negative: inside cooldown window -> throttled, zero HTTP call.
        let work_snap = ChatSnapshot {
            state: ChatState::Working,
            ..ChatSnapshot::default()
        };
        let r_cool = sync_channel_topic_if_due(
            &cfg,
            &work_snap,
            Some(&tok),
            &mock,
            1100.0,
            CHANNEL_TOPIC_MIN_INTERVAL_S,
            false,
        );
        assert!(!r_cool.synced);
        assert_eq!(r_cool.skipped.as_deref(), Some("cooldown"));
        assert_eq!(r_cool.wait_s, Some(200.0));
        assert_eq!(mock.calls.borrow().len(), 1);

        // Positive: after cooldown elapsed -> sends PATCH.
        let r2 = sync_channel_topic_if_due(
            &cfg,
            &work_snap,
            Some(&tok),
            &mock,
            1300.0,
            CHANNEL_TOPIC_MIN_INTERVAL_S,
            false,
        );
        assert!(r2.synced);
        assert_eq!(r2.topic, "施工中｜背景任務");
        assert_eq!(mock.calls.borrow().len(), 2);

        // Negative: failed HTTP 429 MUST NOT overwrite persisted topic-state.json or leak token.
        let fail_429 = MockTransport::failing(DiscordError::Http {
            status: 429,
            message: format!("rate limited {}", tok.expose()),
            retry_after: Some(12.5),
        });
        let warn_snap = ChatSnapshot {
            state: ChatState::Warn,
            ..ChatSnapshot::default()
        };
        let r_429 = sync_channel_topic_if_due(
            &cfg,
            &warn_snap,
            Some(&tok),
            &fail_429,
            1700.0,
            CHANNEL_TOPIC_MIN_INTERVAL_S,
            false,
        );
        assert!(!r_429.synced);
        assert_eq!(r_429.http_status, Some(429));
        assert_eq!(r_429.retry_after, Some(12.5));
        assert!(!r_429.to_json().contains(tok.expose()));
        assert_eq!(read_topic_state(&cfg.topic_state_file).topic, "施工中｜背景任務");

        // Dry-run never mutates topic-state.json or calls transport.
        let r_dry = sync_channel_topic_if_due(
            &cfg,
            &warn_snap,
            None,
            &mock,
            1700.0,
            CHANNEL_TOPIC_MIN_INTERVAL_S,
            true,
        );
        assert!(!r_dry.synced);
        assert!(r_dry.dry_run);
        assert_eq!(r_dry.skipped.as_deref(), Some("dry_run"));
        assert_eq!(mock.calls.borrow().len(), 2);
        assert_eq!(read_topic_state(&cfg.topic_state_file).topic, "施工中｜背景任務");

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn send_chunks_auto_settles_only_when_active_tasks_empty() {
        let cfg = temp_cfg("send-settle", "123456789");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("900");

        // Working with empty active_tasks -> send settles to IDLE.
        apply_status_at(&cfg, "working", "writing reply", 500.0).unwrap();
        let long_msg = "測".repeat(2100);
        let res = send_message_chunks(&cfg, &tok, &mock, &long_msg, Some("77777"), 505.0).unwrap();
        assert_eq!(res.chunks, 2);
        assert_eq!(res.message_ids, vec!["9001", "9002"]);
        assert_eq!(res.reply_to.as_deref(), Some("77777"));
        assert!(res.settled);
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Idle
        );

        // Verify reply_to was attached ONLY to chunk 0.
        let calls = mock.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].body.as_deref().unwrap().contains("\"message_reference\""));
        assert!(!calls[1].body.as_deref().unwrap().contains("\"message_reference\""));
        drop(calls);

        // Negative: active_tasks non-empty -> send succeeds, settled=false, stays WORKING.
        let mut tasks = BTreeMap::new();
        tasks.insert(
            "worker-1".to_string(),
            TaskEntry {
                state: ChatState::Working,
                reason: "running".to_string(),
                ts: 600.0,
                message_id: String::new(),
            },
        );
        let busy = ChatSnapshot {
            state: ChatState::Working,
            active_tasks: tasks,
            ts: 600.0,
            seq: 9,
            ..ChatSnapshot::default()
        };
        save_snapshot_atomic(&cfg.state_snapshot_file, &busy).unwrap();
        let res2 = send_message_chunks(&cfg, &tok, &mock, "progress note", None, 605.0).unwrap();
        assert!(!res2.settled);
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Working
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn reaction_resolution_and_url_encoding_match_discord_spec() {
        assert_eq!(encode_reaction_for_url("👌"), "%F0%9F%91%8C");
        assert_eq!(encode_reaction_for_url("⚙️"), "%E2%9A%99%EF%B8%8F");
        assert_eq!(encode_reaction_for_url("pepe_ok:123456"), "pepe_ok:123456");

        assert_eq!(resolve_reaction_token("👌", 0).unwrap(), "👌");
        assert_eq!(resolve_reaction_token("mood:win", 0).unwrap(), "🏆");
        assert_eq!(
            resolve_reaction_token("<:chief_ok:98765>", 0).unwrap(),
            "chief_ok:98765"
        );
        assert_eq!(
            resolve_reaction_token("<a:spin:42>", 0).unwrap(),
            "spin:42"
        );

        // Negative: plain ASCII, whitespace, unknown mood rejected.
        for bad in ["", "ok", "hello world", "mood:nonexistent", "../etc", "👌\n"] {
            assert!(
                resolve_reaction_token(bad, 0).is_err(),
                "expected invalid reaction {bad:?} to be rejected"
            );
        }

        let cfg = temp_cfg("react", "555666");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("r");
        let r = send_reactions(
            &cfg,
            &tok,
            &mock,
            "888999",
            &["👌".to_string(), "mood:fire".to_string()],
            0,
        )
        .unwrap();
        assert_eq!(r.message_id, "888999");
        assert_eq!(r.emojis, vec!["👌", "⚡"]);
        assert_eq!(mock.calls.borrow().len(), 2);
        assert_eq!(mock.calls.borrow()[0].method, HttpMethod::Put);
        assert!(
            mock.calls.borrow()[0]
                .url
                .ends_with("/channels/555666/messages/888999/reactions/%F0%9F%91%8C/@me")
        );

        // Negative: non-numeric message_id rejected before touching transport.
        assert!(matches!(
            send_reactions(&cfg, &tok, &mock, "bad_id", &["👌".to_string()], 0),
            Err(DiscordError::InvalidMessageId(_))
        ));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn curl_transport_never_puts_token_in_argv_and_sends_auth_over_stdin_pipe() {
        let tok = fake_token();
        let prod = CurlTransport::new();

        // Negative: production transport rejects plain http:// URLs.
        assert!(matches!(
            prod.build_curl_args(HttpMethod::Post, "http://discord.com/api/v10", None, 10),
            Err(DiscordError::InvalidUrl(_))
        ));

        // Positive: argv uses `-H @-` and NEVER contains the bot token.
        let prod_args = prod
            .build_curl_args(
                HttpMethod::Post,
                "https://discord.com/api/v10/channels/1/messages",
                None,
                15,
            )
            .unwrap();
        assert!(prod_args.windows(2).any(|w| w == ["-H", "@-"]));
        assert!(prod_args.windows(2).any(|w| w == ["--proto", "=https"]));
        for arg in &prod_args {
            assert!(
                !arg.contains(tok.expose()),
                "bot token MUST NEVER appear in curl argv"
            );
        }

        // End-to-end loopback test with real `curl` verifying stdin Authorization header & UTF-8 body.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"id\":\"7777\"}";
            stream.write_all(resp.as_bytes()).unwrap();
            req
        });

        let loop_transport = CurlTransport::allow_loopback_http_for_test();
        let url = format!("http://127.0.0.1:{}/channels/1/messages", addr.port());
        let body = build_send_payload("測試 stdin header", None).unwrap();
        let resp = discord_post(&loop_transport, &url, &tok, &body).unwrap();
        let raw_req = server.join().unwrap();

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "{\"id\":\"7777\"}");
        assert!(raw_req.contains(&format!("Authorization: Bot {}", tok.expose())));
        assert!(raw_req.contains("Content-Type: application/json"));
        assert!(raw_req.contains("測試 stdin header"));

        // Negative loopback: HTTP 403 echoing the token MUST redact it before returning error.
        let listener_err = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_err = listener_err.local_addr().unwrap();
        let leaked_body = format!("{{\"message\":\"bad token {}\"}}", tok.expose());
        let server_err = thread::spawn(move || {
            let (mut stream, _) = listener_err.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).unwrap();
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                leaked_body.len(),
                leaked_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let err_url = format!("http://127.0.0.1:{}/channels/1", addr_err.port());
        let err = discord_patch(&loop_transport, &err_url, &tok, "{\"topic\":\"x\"}").unwrap_err();
        server_err.join().unwrap();
        match err {
            DiscordError::Http { status, message, .. } => {
                assert_eq!(status, 403);
                assert!(!message.contains(tok.expose()), "403 error leaked token: {message}");
                assert!(message.contains("[REDACTED]"));
            }
            other => panic!("expected DiscordError::Http, got {other:?}"),
        }
    }

    #[test]
    fn parse_curl_output_handles_http2_interim_100_and_429_retry_after() {
        let with_100 = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 204 \r\nserver: cloudflare\r\n\r\n";
        let r1 = parse_curl_output(with_100).unwrap();
        assert_eq!(r1.status, 204);
        assert!(r1.body.is_empty());

        let rate_limited = b"HTTP/2 429\r\nRetry-After: 4.5\r\nContent-Type: application/json\r\n\r\n{\"message\":\"rate limited\",\"retry_after\":6.25}";
        let r2 = parse_curl_output(rate_limited).unwrap();
        assert_eq!(r2.status, 429);
        assert_eq!(r2.retry_after, Some(6.25));

        // Negative: garbage without HTTP header separator rejected.
        assert!(parse_curl_output(b"not http at all").is_err());
    }

    #[test]
    fn fetch_gateway_url_normalizes_wss_and_rejects_invalid_responses() {
        let tok = fake_token();

        let ok_transport = MockTransport {
            calls: RefCell::new(Vec::new()),
            responder: Box::new(|method, url, body| {
                assert_eq!(method, HttpMethod::Get);
                assert_eq!(url, "https://discord.com/api/v10/gateway/bot");
                assert!(body.is_none());
                Ok(HttpResponse {
                    status: 200,
                    body: r#"{"url":"wss://gateway.discord.gg/"}"#.to_string(),
                    retry_after: None,
                })
            }),
        };
        let gw = fetch_gateway_url(&ok_transport, &tok).unwrap();
        assert_eq!(gw, "wss://gateway.discord.gg/?v=10&encoding=json");

        // Negative 1: non-wss URL rejected.
        let bad_scheme = MockTransport {
            calls: RefCell::new(Vec::new()),
            responder: Box::new(|_, _, _| {
                Ok(HttpResponse {
                    status: 200,
                    body: r#"{"url":"ws://evil.example.com"}"#.to_string(),
                    retry_after: None,
                })
            }),
        };
        assert!(fetch_gateway_url(&bad_scheme, &tok).is_err());

        // Negative 2: missing url field rejected.
        let missing_url = MockTransport {
            calls: RefCell::new(Vec::new()),
            responder: Box::new(|_, _, _| {
                Ok(HttpResponse {
                    status: 200,
                    body: r#"{"shards":1}"#.to_string(),
                    retry_after: None,
                })
            }),
        };
        assert!(fetch_gateway_url(&missing_url, &tok).is_err());
    }

    #[test]
    fn reaction_429_retry_retries_bounded_and_fails_on_non_429() {
        let mut attempts = 0usize;
        let ok = run_reaction_with_429_retry(|| {
            attempts += 1;
            if attempts == 1 {
                Err(DiscordError::Http {
                    status: 429,
                    message: "rate limited".into(),
                    retry_after: Some(0.05),
                })
            } else {
                Ok(())
            }
        });
        assert!(ok.is_ok());
        assert_eq!(attempts, 2);

        let mut fail_attempts = 0usize;
        let err = run_reaction_with_429_retry(|| {
            fail_attempts += 1;
            Err(DiscordError::Http {
                status: 403,
                message: "forbidden".into(),
                retry_after: None,
            })
        });
        assert!(matches!(err, Err(DiscordError::Http { status: 403, .. })));
        assert_eq!(fail_attempts, 1);
    }

    #[test]
    fn reaction_mood_persists_mode_0600_and_avoids_repeat() {
        let cfg = temp_cfg("mood-persist", "555666");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("m");
        let state_path = reaction_state_path(&cfg);

        // First call with mood:ack persists pick with mode 0600.
        let r1 = send_reactions(&cfg, &tok, &mock, "100001", &["mood:ack".to_string()], 0).unwrap();
        assert_eq!(r1.emojis.len(), 1);
        assert!(state_path.is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "reaction-state.json must be mode 0600, got {mode:o}");
        }
        let s1 = read_reaction_state(&state_path);
        assert_eq!(s1.get("ack").map(String::as_str), Some(r1.emojis[0].as_str()));

        // Second call with the EXACT SAME seed MUST rotate to a different emoji.
        let r2 = send_reactions(&cfg, &tok, &mock, "100002", &["mood:ack".to_string()], 0).unwrap();
        assert_eq!(r2.emojis.len(), 1);
        assert_ne!(r1.emojis[0], r2.emojis[0], "consecutive mood:ack must not repeat");
        let s2 = read_reaction_state(&state_path);
        assert_eq!(s2.get("ack").map(String::as_str), Some(r2.emojis[0].as_str()));

        // Another mood preserves existing "ack" key.
        let r3 = send_reactions(&cfg, &tok, &mock, "100003", &["mood:win".to_string()], 0).unwrap();
        let s3 = read_reaction_state(&state_path);
        assert_eq!(s3.get("ack").map(String::as_str), Some(r2.emojis[0].as_str()));
        assert_eq!(s3.get("win").map(String::as_str), Some(r3.emojis[0].as_str()));

        // Raw emoji reaction does not overwrite mood state.
        let _ = send_reactions(&cfg, &tok, &mock, "100004", &["👌".to_string()], 0).unwrap();
        assert_eq!(read_reaction_state(&state_path), s3);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn reaction_mood_degrades_safely_on_missing_or_corrupt_state() {
        let cfg = temp_cfg("mood-corrupt", "555666");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("c");
        let state_path = reaction_state_path(&cfg);

        for bad in ["{corrupt json", "[1,2,3]", "{\"ack\": 42, \"ok\": null}"] {
            fs::write(&state_path, bad).unwrap();
            let res =
                send_reactions(&cfg, &tok, &mock, "200001", &["mood:ack".to_string()], 0).unwrap();
            assert_eq!(res.emojis.len(), 1);
            let parsed = read_reaction_state(&state_path);
            assert_eq!(
                parsed.get("ack").map(String::as_str),
                Some(res.emojis[0].as_str())
            );
            #[cfg(unix)]
            {
                let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn reaction_mood_unknown_fails_without_modifying_state() {
        let cfg = temp_cfg("mood-unknown", "555666");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("u");
        let state_path = reaction_state_path(&cfg);

        // Missing file stays missing on unknown mood.
        let err_missing = send_reactions(
            &cfg,
            &tok,
            &mock,
            "300001",
            &["mood:nonexistent".to_string()],
            0,
        );
        assert!(matches!(err_missing, Err(DiscordError::InvalidReaction(_))));
        assert!(!state_path.exists());
        assert!(mock.calls.borrow().is_empty());

        // Existing file stays byte-for-byte unchanged even when preceded by a valid mood.
        let initial = "{\"ack\": \"🫡\"}\n";
        fs::write(&state_path, initial).unwrap();
        let err_mixed = send_reactions(
            &cfg,
            &tok,
            &mock,
            "300002",
            &["mood:ack".to_string(), "mood:nonexistent".to_string()],
            0,
        );
        assert!(matches!(err_mixed, Err(DiscordError::InvalidReaction(_))));
        assert_eq!(fs::read_to_string(&state_path).unwrap(), initial);
        assert!(mock.calls.borrow().is_empty());

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }
}
