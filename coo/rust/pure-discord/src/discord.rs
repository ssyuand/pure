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
use crate::crypto::fill_random_bytes;
use crate::gateway::{GatewayScheme, GatewayStream, GatewayUrl};
use crate::json::{self, JsonValue, push_json_f64, push_json_str, safe_ts};
use crate::lock::FileLock;
use crate::store::{
    HistoryRecord, TopicState, collapse_whitespace_truncate, extract_embeds_summary,
    read_topic_state, record_history_best_effort, settle_state_for_send_at,
    write_topic_state_unlocked,
};
use pure_fsm::{ChatSnapshot, ChatState, redact_secrets, write_atomic_private};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DISCORD_API_BASE: &str = "https://discord.com/api/v10";
pub const DISCORD_USER_AGENT: &str = "DiscordBot (https://github.com/ssyuand/pure, 1.0)";
pub const MAX_CHUNK_CHARS: usize = 1900;
pub const DISCORD_HARD_MESSAGE_LIMIT: usize = 2000;
pub const MAX_ATTACHMENTS: usize = 10;
pub const MAX_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_TOTAL_ATTACHMENT_BYTES: u64 = 25 * 1024 * 1024;
pub const CHANNEL_TOPIC_MAX_LEN: usize = 1024;
pub const CHANNEL_TOPIC_MIN_INTERVAL_S: f64 = 300.0;
const CHANNEL_TOPIC_CST_OFFSET_SECS: i64 = 8 * 3600;
const MAX_TOPIC_UNIX_SECS: f64 = 253_402_300_799.0; // 9999-12-31T23:59:59Z
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 15;
const MULTIPART_HTTP_TIMEOUT_SECS: u64 = 60;
const FALLBACK_ATTACHMENT_NAME: &str = "attachment.bin";
const MAX_MULTIPART_BOUNDARY_LEN: usize = 70;
const MAX_BOUNDARY_ATTEMPTS: usize = 8;

pub const REACTION_MOODS: [(&str, &[&str]); 12] = [
    (
        "ack",
        &[
            "🫡", "👀", "🤝", "👌", "👍", "☑️", "✔️", "📌", "📝", "🙌", "🤙", "🫶",
        ],
    ),
    (
        "ok",
        &[
            "👌", "👍", "🤝", "✅", "🫡", "✌️", "🤙", "💯", "🙌", "🆗", "☑️", "🟢",
        ],
    ),
    (
        "win",
        &[
            "🏆", "💯", "👑", "🚀", "🥳", "🎉", "🎊", "🥇", "🌟", "⭐", "💎", "🍾",
        ],
    ),
    (
        "fire",
        &[
            "🔥", "⚡", "💥", "🚀", "💣", "☄️", "🌋", "🏎️", "💨", "⚙️", "🛠️", "🎯",
        ],
    ),
    (
        "smirk",
        &[
            "😈", "😏", "🤭", "😎", "😜", "🤪", "😉", "🫠", "🙃", "🤡", "🎭", "🃏",
        ],
    ),
    (
        "laugh",
        &[
            "😂", "🤣", "💀", "😆", "😄", "😁", "😅", "😝", "🤭", "🥹", "😭", "🤪",
        ],
    ),
    (
        "love",
        &[
            "🫶", "💖", "🥰", "😍", "❤️", "💕", "💗", "💓", "💝", "🧡", "💛", "💜",
        ],
    ),
    (
        "cool",
        &[
            "😎", "🥶", "🧊", "🥂", "✨", "🤩", "🫡", "🤙", "🎧", "🕶️", "🪩", "🌊",
        ],
    ),
    (
        "think",
        &[
            "🤔", "🧠", "🧐", "💭", "🤨", "🔍", "🔎", "💡", "🧩", "📊", "📐", "🗂️",
        ],
    ),
    (
        "facepalm",
        &[
            "🤦", "🤷", "🙄", "😮‍💨", "🫠", "😬", "🥴", "😵‍💫", "😔", "🫡", "🫣", "😓",
        ],
    ),
    (
        "shock",
        &[
            "🤯", "😱", "😳", "👀", "🫨", "😲", "😯", "😮", "🚨", "⚡", "💥", "⁉️",
        ],
    ),
    (
        "angry",
        &[
            "🤬", "😡", "💢", "😤", "😠", "⚡", "🔥", "💥", "🙄", "😒", "🤨", "🚫",
        ],
    ),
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
    InvalidLabel(String),
    InvalidAttachment(String),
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
            DiscordError::InvalidLabel(m) => write!(f, "invalid UI label: {m}"),
            DiscordError::InvalidAttachment(m) => write!(f, "invalid attachment: {m}"),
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

/// Validated file attachment ready for Discord multipart upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

fn sanitize_header_filename(raw: &str) -> String {
    let leaf = raw
        .split(['/', '\\'])
        .rev()
        .find(|seg| !seg.trim().is_empty())
        .unwrap_or("");
    let cleaned: String = leaf
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\r' | '\n' | '"' | '/' | '\\' | ';'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        FALLBACK_ATTACHMENT_NAME.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Extracts basename and strips CR/LF, quotes, backslashes, semicolons, and control chars.
/// Falls back to `"attachment.bin"` when nothing safe remains.
pub fn sanitize_attachment_filename(path: &Path) -> String {
    let Some(base) = path.file_name() else {
        return FALLBACK_ATTACHMENT_NAME.to_string();
    };
    sanitize_header_filename(&base.to_string_lossy())
}

/// Derives MIME `Content-Type` from the lowercase file extension.
pub fn infer_attachment_mime(filename: &str) -> &'static str {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("txt" | "log") => "text/plain",
        Some("json") => "application/json",
        Some("md") => "text/markdown",
        Some("pdf") => "application/pdf",
        Some("ogg") => "audio/ogg",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        _ => "application/octet-stream",
    }
}

fn open_and_stat_attachment(path: &Path) -> Result<(fs::File, u64), DiscordError> {
    if path.as_os_str().is_empty() {
        return Err(DiscordError::InvalidAttachment("empty file path".into()));
    }
    #[cfg(not(unix))]
    {
        let sym_meta = fs::symlink_metadata(path).map_err(|e| {
            DiscordError::InvalidAttachment(format!("cannot stat attachment '{}': {e}", path.display()))
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(DiscordError::InvalidAttachment(format!(
                "symlinks are not allowed: '{}'",
                path.display()
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        DiscordError::InvalidAttachment(format!("cannot open attachment '{}': {e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        DiscordError::InvalidAttachment(format!(
            "cannot inspect attachment '{}': {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(DiscordError::InvalidAttachment(format!(
            "attachment is not a regular file: '{}'",
            path.display()
        )));
    }
    if meta.len() > MAX_ATTACHMENT_BYTES {
        return Err(DiscordError::InvalidAttachment(format!(
            "attachment '{}' is {} bytes (max {MAX_ATTACHMENT_BYTES} bytes)",
            path.display(),
            meta.len()
        )));
    }
    Ok((file, meta.len()))
}

fn read_opened_attachment(
    path: &Path,
    file: fs::File,
    expected_len: u64,
    remaining_total: u64,
) -> Result<Attachment, DiscordError> {
    let cap = MAX_ATTACHMENT_BYTES.min(remaining_total);
    let mut bytes = Vec::with_capacity(expected_len.min(cap) as usize);
    file.take(cap + 1).read_to_end(&mut bytes).map_err(|e| {
        DiscordError::InvalidAttachment(format!(
            "cannot read attachment '{}': {e}",
            path.display()
        ))
    })?;
    let read_len = bytes.len() as u64;
    if read_len > MAX_ATTACHMENT_BYTES {
        return Err(DiscordError::InvalidAttachment(format!(
            "attachment '{}' exceeded {MAX_ATTACHMENT_BYTES} bytes while reading",
            path.display()
        )));
    }
    if read_len > remaining_total {
        return Err(DiscordError::InvalidAttachment(format!(
            "total attachment size exceeded {MAX_TOTAL_ATTACHMENT_BYTES} bytes while reading '{}'",
            path.display()
        )));
    }

    let filename = sanitize_attachment_filename(path);
    let mime_type = infer_attachment_mime(&filename).to_string();
    Ok(Attachment {
        filename,
        mime_type,
        bytes,
    })
}

/// Safely opens and reads a single regular, non-symlink attachment bounded to `MAX_ATTACHMENT_BYTES`.
pub fn load_attachment(path: &Path) -> Result<Attachment, DiscordError> {
    let (file, meta_len) = open_and_stat_attachment(path)?;
    read_opened_attachment(path, file, meta_len, MAX_ATTACHMENT_BYTES)
}

/// Validates attachment count (`<= MAX_ATTACHMENTS`) and cumulative size
/// (`<= MAX_TOTAL_ATTACHMENT_BYTES`) via pre-read `fstat` before reading any file bodies.
pub fn load_attachments(paths: &[PathBuf]) -> Result<Vec<Attachment>, DiscordError> {
    if paths.len() > MAX_ATTACHMENTS {
        return Err(DiscordError::InvalidAttachment(format!(
            "too many attachments: {} (max {MAX_ATTACHMENTS})",
            paths.len()
        )));
    }
    let mut opened = Vec::with_capacity(paths.len());
    let mut total_meta_bytes: u64 = 0;
    for path in paths {
        let (file, meta_len) = open_and_stat_attachment(path)?;
        total_meta_bytes = total_meta_bytes
            .checked_add(meta_len)
            .ok_or_else(|| DiscordError::InvalidAttachment("total attachment size overflow".into()))?;
        if total_meta_bytes > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(DiscordError::InvalidAttachment(format!(
                "total attachment size {total_meta_bytes} bytes exceeds {MAX_TOTAL_ATTACHMENT_BYTES} bytes"
            )));
        }
        opened.push((path, file, meta_len));
    }

    let mut out = Vec::with_capacity(opened.len());
    let mut total_read_bytes: u64 = 0;
    for (path, file, meta_len) in opened {
        let remaining = MAX_TOTAL_ATTACHMENT_BYTES.saturating_sub(total_read_bytes);
        let att = read_opened_attachment(path, file, meta_len, remaining)?;
        total_read_bytes = total_read_bytes.saturating_add(att.bytes.len() as u64);
        out.push(att);
    }
    Ok(out)
}

fn validate_attachments(attachments: &[Attachment]) -> Result<(), DiscordError> {
    if attachments.len() > MAX_ATTACHMENTS {
        return Err(DiscordError::InvalidAttachment(format!(
            "too many attachments: {} (max {MAX_ATTACHMENTS})",
            attachments.len()
        )));
    }
    let mut total: u64 = 0;
    for att in attachments {
        let len = att.bytes.len() as u64;
        if len > MAX_ATTACHMENT_BYTES {
            return Err(DiscordError::InvalidAttachment(format!(
                "attachment '{}' is {len} bytes (max {MAX_ATTACHMENT_BYTES} bytes)",
                att.filename
            )));
        }
        total = total
            .checked_add(len)
            .ok_or_else(|| DiscordError::InvalidAttachment("total attachment size overflow".into()))?;
        if total > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(DiscordError::InvalidAttachment(format!(
                "total attachment size {total} bytes exceeds {MAX_TOTAL_ATTACHMENT_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

/// Builds a Discord `POST /channels/{id}/messages` JSON payload with optional attachments.
/// Omits `"content"` when `text` is empty/whitespace and `attachments` is non-empty.
pub fn build_send_payload_with_attachments(
    text: &str,
    reply_to: Option<&str>,
    attachments: &[Attachment],
) -> Result<String, DiscordError> {
    validate_attachments(attachments)?;
    if attachments.is_empty() {
        return build_send_payload(text, reply_to);
    }

    let valid_reply = match reply_to {
        Some(raw) => Some(
            validate_snowflake_id(raw)
                .map_err(|_| DiscordError::InvalidReplyTo(raw.to_string()))?,
        ),
        None => None,
    };

    let redacted = redact_secrets(text);
    let content = redacted.trim();
    if !content.is_empty() {
        let char_len = content.chars().count();
        if char_len > DISCORD_HARD_MESSAGE_LIMIT {
            return Err(DiscordError::MessageTooLong {
                len: char_len,
                max: DISCORD_HARD_MESSAGE_LIMIT,
            });
        }
    }

    let mut out = String::with_capacity(content.len() + attachments.len() * 64 + 128);
    out.push('{');
    let mut need_comma = false;
    if !content.is_empty() {
        out.push_str("\"content\":");
        push_json_str(&mut out, content);
        need_comma = true;
    }
    if let Some(ref mid) = valid_reply {
        if need_comma {
            out.push(',');
        }
        out.push_str("\"message_reference\":{\"message_id\":");
        push_json_str(&mut out, mid);
        out.push_str(",\"fail_if_not_exists\":false},\"allowed_mentions\":{\"replied_user\":false}");
        need_comma = true;
    }
    if need_comma {
        out.push(',');
    }
    out.push_str("\"attachments\":[");
    for (idx, att) in attachments.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let safe_name = sanitize_header_filename(&att.filename);
        out.push_str("{\"id\":");
        out.push_str(&idx.to_string());
        out.push_str(",\"filename\":");
        push_json_str(&mut out, &safe_name);
        out.push('}');
    }
    out.push_str("]}");
    Ok(out)
}

fn validate_multipart_boundary(boundary: &str) -> Result<(), DiscordError> {
    if boundary.is_empty()
        || boundary.len() > MAX_MULTIPART_BOUNDARY_LEN
        || !boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DiscordError::InvalidAttachment(
            "invalid multipart boundary".into(),
        ));
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_rfc_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn sanitize_mime_header(raw: &str) -> &str {
    const MAX_MIME_PART_LEN: usize = 127;
    let Some((ty, sub)) = raw.split_once('/') else {
        return "application/octet-stream";
    };
    if ty.is_empty()
        || sub.is_empty()
        || ty.len() > MAX_MIME_PART_LEN
        || sub.len() > MAX_MIME_PART_LEN
        || !ty.bytes().all(is_rfc_tchar)
        || !sub.bytes().all(is_rfc_tchar)
    {
        "application/octet-stream"
    } else {
        raw
    }
}

/// Generates a CSPRNG RFC 7578 multipart boundary using only safe ASCII characters.
pub fn generate_multipart_boundary() -> Result<String, DiscordError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut rand = [0u8; 16];
    fill_random_bytes(&mut rand)
        .map_err(|e| DiscordError::Transport(format!("failed generating boundary entropy: {e}")))?;
    let mut out = String::with_capacity(19 + rand.len() * 2);
    out.push_str("PureDiscordBoundary");
    for b in rand {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn generate_safe_multipart_boundary(
    payload_json: &str,
    attachments: &[Attachment],
) -> Result<String, DiscordError> {
    for _ in 0..MAX_BOUNDARY_ATTEMPTS {
        let candidate = generate_multipart_boundary()?;
        let needle = candidate.as_bytes();
        let collides = contains_subslice(payload_json.as_bytes(), needle)
            || attachments
                .iter()
                .any(|att| contains_subslice(&att.bytes, needle));
        if !collides {
            return Ok(candidate);
        }
    }
    Err(DiscordError::Transport(
        "failed to generate collision-free multipart boundary".into(),
    ))
}

/// Encodes `payload_json` and raw attachment bytes into an RFC 7578 `multipart/form-data` body.
/// Preserves raw binary attachment bytes verbatim and sanitizes every `filename`/`Content-Type` header.
pub fn build_multipart_body(
    boundary: &str,
    payload_json: &str,
    attachments: &[Attachment],
) -> Result<Vec<u8>, DiscordError> {
    validate_multipart_boundary(boundary)?;
    validate_attachments(attachments)?;
    let needle = boundary.as_bytes();
    if contains_subslice(payload_json.as_bytes(), needle)
        || attachments
            .iter()
            .any(|att| contains_subslice(&att.bytes, needle))
    {
        return Err(DiscordError::InvalidAttachment(
            "multipart boundary collides with body content".into(),
        ));
    }

    let extra_bytes: usize = attachments.iter().map(|a| a.bytes.len() + 192).sum();
    let mut body = Vec::with_capacity(payload_json.len() + extra_bytes + 256);

    body.extend_from_slice(b"--");
    body.extend_from_slice(needle);
    body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n");
    body.extend_from_slice(payload_json.as_bytes());
    body.extend_from_slice(b"\r\n");

    for (idx, att) in attachments.iter().enumerate() {
        let safe_name = sanitize_header_filename(&att.filename);
        let safe_mime = sanitize_mime_header(&att.mime_type);
        body.extend_from_slice(b"--");
        body.extend_from_slice(needle);
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"files[");
        body.extend_from_slice(idx.to_string().as_bytes());
        body.extend_from_slice(b"]\"; filename=\"");
        body.extend_from_slice(safe_name.as_bytes());
        body.extend_from_slice(b"\"\r\nContent-Type: ");
        body.extend_from_slice(safe_mime.as_bytes());
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(&att.bytes);
        body.extend_from_slice(b"\r\n");
    }

    body.extend_from_slice(b"--");
    body.extend_from_slice(needle);
    body.extend_from_slice(b"--\r\n");
    Ok(body)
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

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_RATELIMIT_WAIT_S: f64 = 30.0;
const CF_BACKOFF_BASE_S: f64 = 2.0;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RateLimitHeaders {
    pub bucket: Option<String>,
    pub remaining: Option<u32>,
    pub reset_after_s: Option<f64>,
    pub retry_after_s: Option<f64>,
    pub is_global: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub retry_after: Option<f64>,
    pub ratelimit: RateLimitHeaders,
    pub is_cloudflare_429: bool,
}

impl HttpResponse {
    pub fn simple(status: u16, body: impl Into<String>) -> Self {
        let body = body.into();
        let is_cloudflare_429 = is_cloudflare_rate_limit(status, &body);
        Self {
            status,
            body,
            retry_after: None,
            ratelimit: RateLimitHeaders::default(),
            is_cloudflare_429,
        }
    }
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

    /// Sends a raw RFC 7578 `multipart/form-data` payload.
    fn request_multipart(
        &self,
        _method: HttpMethod,
        _url: &str,
        _token: &SecretToken,
        _boundary: &str,
        _body: &[u8],
        _timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        Err(DiscordError::Transport(
            "multipart upload not supported by this transport".into(),
        ))
    }

    /// Optional hook to reap idle/exited persistent transport children.
    fn reap_if_stale(&self) {}
}

impl<T: HttpTransport> HttpTransport for Arc<T> {
    fn request(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        json_body: Option<&str>,
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        (**self).request(method, url, token, json_body, timeout_secs)
    }

    fn request_multipart(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        boundary: &str,
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        (**self).request_multipart(method, url, token, boundary, body, timeout_secs)
    }

    fn reap_if_stale(&self) {
        (**self).reap_if_stale();
    }
}

/// Detects non-JSON Cloudflare HTML `429` or Error `1015` rate-limit responses.
pub fn is_cloudflare_rate_limit(status: u16, body: &str) -> bool {
    if status != 429 {
        return false;
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    let looks_html = low.starts_with("<!doctype")
        || low.starts_with("<html")
        || low.contains("<html")
        || low.contains("<body");
    if looks_html {
        return true;
    }
    low.contains("error 1015")
        || low.contains("cloudflare")
        || (!trimmed.starts_with('{') && low.contains("you are being rate limited"))
}

/// Normalizes a Discord REST URL into a per-route rate-limit bucket key.
/// Collapses reaction emoji segments and message IDs while preserving channel IDs.
pub fn rate_limit_route_key(method: HttpMethod, url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let path = if let Some(idx) = without_query.find("/api/v") {
        let rest = &without_query[idx + 5..]; // starts with "v10/..."
        rest.find('/').map_or("/", |p| &rest[p..])
    } else if let Some(rest) = without_query.strip_prefix("https://").or_else(|| without_query.strip_prefix("http://")) {
        rest.find('/').map_or("/", |p| &rest[p..])
    } else {
        without_query
    };

    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut norm: Vec<&str> = Vec::with_capacity(segs.len());
    let mut i = 0;
    while i < segs.len() {
        let seg = segs[i];
        norm.push(seg);
        if seg == "reactions" {
            // Collapse everything under /reactions/... into one bucket per channel.
            break;
        }
        if seg == "messages"
            && let Some(next) = segs.get(i + 1)
            && !next.is_empty()
            && next.bytes().all(|b| b.is_ascii_digit())
        {
            norm.push(":id");
            i += 2;
            continue;
        }
        i += 1;
    }
    format!("{}:/{}", method.as_str(), norm.join("/"))
}

#[derive(Debug, Clone, Copy)]
struct BucketState {
    remaining: u32,
    reset_at_s: f64,
}

#[derive(Debug, Default)]
struct RateLimitState {
    bucket_by_route: BTreeMap<String, String>,
    buckets: BTreeMap<String, BucketState>,
    global_reset_at_s: f64,
    cf_consecutive: u32,
}

/// Thread-safe in-memory tracker for Discord dynamic `X-RateLimit-Bucket` headers,
/// global backoff, and Cloudflare HTML `429`/`1015` exponential backoff.
#[derive(Debug, Default)]
pub struct RateLimitTracker {
    state: Mutex<RateLimitState>,
}

impl RateLimitTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns seconds to wait before issuing `route` (0.0 when clear, capped at 30s).
    pub fn check_wait_s(&self, route: &str, now_s: f64) -> f64 {
        let Ok(guard) = self.state.lock() else {
            return 0.0;
        };
        let mut wait = 0.0f64;
        if guard.global_reset_at_s > now_s {
            wait = wait.max(guard.global_reset_at_s - now_s);
        }
        if let Some(bucket_id) = guard.bucket_by_route.get(route)
            && let Some(bs) = guard.buckets.get(bucket_id)
            && bs.remaining == 0
            && bs.reset_at_s > now_s
        {
            wait = wait.max(bs.reset_at_s - now_s);
        }
        wait.clamp(0.0, MAX_RATELIMIT_WAIT_S)
    }

    /// Records response rate-limit headers and returns bounded backoff delay (if 429/CF).
    pub fn record_response(
        &self,
        route: &str,
        status: u16,
        headers: &RateLimitHeaders,
        body: &str,
        now_s: f64,
    ) -> f64 {
        let Ok(mut guard) = self.state.lock() else {
            return 0.0;
        };
        if let Some(ref bucket_id) = headers.bucket {
            // Bound map size against unexpected dynamic routes.
            if guard.bucket_by_route.len() > 256 {
                guard.bucket_by_route.clear();
            }
            if guard.buckets.len() > 256 {
                guard.buckets.retain(|_, bs| bs.reset_at_s > now_s);
            }
            guard
                .bucket_by_route
                .insert(route.to_string(), bucket_id.clone());
            if let Some(rem) = headers.remaining {
                let reset_after = headers
                    .reset_after_s
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(0.0);
                guard.buckets.insert(
                    bucket_id.clone(),
                    BucketState {
                        remaining: rem,
                        reset_at_s: now_s + reset_after,
                    },
                );
            }
        }

        if status != 429 {
            guard.cf_consecutive = 0;
            return 0.0;
        }

        if is_cloudflare_rate_limit(status, body) {
            let exp = guard.cf_consecutive.min(4);
            guard.cf_consecutive = guard.cf_consecutive.saturating_add(1);
            let computed = (CF_BACKOFF_BASE_S * (1u32 << exp) as f64).min(MAX_RATELIMIT_WAIT_S);
            let delay = headers
                .retry_after_s
                .filter(|v| v.is_finite() && *v > 0.0)
                .map_or(computed, |ra| ra.max(computed))
                .min(MAX_RATELIMIT_WAIT_S);
            guard.global_reset_at_s = guard.global_reset_at_s.max(now_s + delay);
            return delay;
        }

        guard.cf_consecutive = 0;
        let delay = headers
            .retry_after_s
            .or(headers.reset_after_s)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(1.0)
            .min(MAX_RATELIMIT_WAIT_S);
        if headers.is_global {
            guard.global_reset_at_s = guard.global_reset_at_s.max(now_s + delay);
        }
        delay
    }
}

fn now_unix_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn parse_ratelimit_headers(header_text: &str, body_text: &str) -> RateLimitHeaders {
    let mut rl = RateLimitHeaders::default();
    for line in header_text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "x-ratelimit-bucket" if !val.is_empty() => rl.bucket = Some(val.to_string()),
            "x-ratelimit-remaining" => {
                if let Ok(n) = val.parse::<u32>() {
                    rl.remaining = Some(n);
                }
            }
            "x-ratelimit-reset-after" => {
                if let Ok(f) = val.parse::<f64>()
                    && f.is_finite()
                    && f >= 0.0
                {
                    rl.reset_after_s = Some(f);
                }
            }
            "retry-after" => {
                if let Ok(f) = val.parse::<f64>()
                    && f.is_finite()
                    && f > 0.0
                {
                    rl.retry_after_s = Some(rl.retry_after_s.map_or(f, |cur| cur.max(f)));
                }
            }
            "x-ratelimit-global" if val.eq_ignore_ascii_case("true") => {
                rl.is_global = true;
            }
            _ => {}
        }
    }

    if !body_text.trim().is_empty()
        && body_text.trim_start().starts_with('{')
        && let Ok(parsed) = json::parse(body_text)
        && let Some(obj) = parsed.as_object()
    {
        if let Some(ra) = obj.get("retry_after").and_then(JsonValue::as_f64)
            && ra.is_finite()
            && ra > 0.0
        {
            rl.retry_after_s = Some(rl.retry_after_s.map_or(ra, |cur| cur.max(ra)));
        }
        if obj.get("global").and_then(JsonValue::as_bool) == Some(true) {
            rl.is_global = true;
        }
    }
    rl
}

/// RAII private (`0600`) temp file holding ONLY the request body (never the bot token).
struct TempBodyFile {
    path: PathBuf,
}

static TEMP_BODY_SEQ: AtomicU64 = AtomicU64::new(0);

impl TempBodyFile {
    fn create(bytes: &[u8]) -> Result<Self, DiscordError> {
        Self::create_with_ext(bytes, "json")
    }

    fn create_with_ext(bytes: &[u8], ext: &str) -> Result<Self, DiscordError> {
        let seq = TEMP_BODY_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pure-discord-body-{}-{seq}-{nanos}.{ext}",
            std::process::id()
        ));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&path)
            .map_err(|e| DiscordError::Transport(format!("temp body create failed: {e}")))?;
        let guard = Self { path };
        #[cfg(unix)]
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(bytes)
            .map_err(|e| DiscordError::Transport(format!("temp body write failed: {e}")))?;
        file.flush()
            .map_err(|e| DiscordError::Transport(format!("temp body flush failed: {e}")))?;
        Ok(guard)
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
            args.push("--proto-redir".to_string());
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

    fn build_stdin_headers(
        method: HttpMethod,
        token: &SecretToken,
        content_type: Option<&str>,
    ) -> ZeroizingBytes {
        let mut buf = Vec::with_capacity(token.expose().len() + 160);
        buf.extend_from_slice(b"Authorization: Bot ");
        buf.extend_from_slice(token.expose().as_bytes());
        buf.extend_from_slice(b"\nUser-Agent: ");
        buf.extend_from_slice(DISCORD_USER_AGENT.as_bytes());
        buf.extend_from_slice(b"\nExpect:\n");
        if let Some(ct) = content_type {
            buf.extend_from_slice(b"Content-Type: ");
            buf.extend_from_slice(ct.as_bytes());
            buf.push(b'\n');
        } else if !matches!(method, HttpMethod::Get | HttpMethod::Delete) {
            buf.extend_from_slice(b"Content-Length: 0\n");
        }
        ZeroizingBytes(buf)
    }

    fn execute_curl(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        body_tmp: Option<&TempBodyFile>,
        content_type: Option<&str>,
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let args = self.build_curl_args(
            method,
            url,
            body_tmp.map(|t| t.path.as_path()),
            timeout_secs,
        )?;
        let stdin_headers = Self::build_stdin_headers(method, token, content_type);

        let mut child = Command::new("curl")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| DiscordError::Transport(format!("failed to spawn curl: {e}")))?;

        if let Some(mut stdin) = child.stdin.take()
            && let Err(e) = stdin.write_all(&stdin_headers.0)
        {
            drop(stdin);
            let _ = child.wait();
            return Err(DiscordError::Transport(scrub_secret(
                &format!("failed writing headers to curl stdin: {e}"),
                Some(token),
            )));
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
    let ratelimit = parse_ratelimit_headers(&final_headers, &body);
    let is_cloudflare_429 = is_cloudflare_rate_limit(status, &body);
    let retry_after = if status == 429 {
        extract_retry_after(&final_headers, &body)
    } else {
        None
    };

    Ok(HttpResponse {
        status,
        body,
        retry_after,
        ratelimit,
        is_cloudflare_429,
    })
}

struct ParsedHttpUrl {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_http_url(url: &str, require_https: bool) -> Result<ParsedHttpUrl, DiscordError> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DiscordError::InvalidUrl(
            "url contains whitespace or control chars".into(),
        ));
    }
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if !require_https
        && let Some(r) = url.strip_prefix("http://")
    {
        (false, r, 80u16)
    } else {
        return Err(DiscordError::InvalidUrl(
            "only https:// URLs are allowed".into(),
        ));
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (&rest[..idx], pq)
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(DiscordError::InvalidUrl("invalid authority in url".into()));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p_str)) => {
            let p: u16 = p_str
                .parse()
                .map_err(|_| DiscordError::InvalidUrl("invalid port".into()))?;
            if p == 0 {
                return Err(DiscordError::InvalidUrl("port must be non-zero".into()));
            }
            (h, p)
        }
        None => (authority, default_port),
    };
    if !is_https && host != "127.0.0.1" {
        return Err(DiscordError::InvalidUrl(
            "plaintext http:// is restricted strictly to 127.0.0.1 loopback".into(),
        ));
    }
    let host_header = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedHttpUrl {
        is_https,
        host: host.to_string(),
        port,
        host_header,
        path_and_query,
    })
}

fn find_crlf_pos(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn decode_chunked_body_from(
    stream: &mut GatewayStream,
    buf: &mut Vec<u8>,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, DiscordError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let size_end = loop {
            if let Some(pos) = find_crlf_pos(buf) {
                break pos;
            }
            read_more_http(stream, buf, &mut tmp, deadline)?;
        };
        let size_line = String::from_utf8_lossy(&buf[..size_end]);
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| DiscordError::Transport("invalid chunked transfer size".into()))?;
        buf.drain(..size_end + 2);
        if chunk_len == 0 {
            // Drain trailing CRLF (or trailer headers ending with CRLF).
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    return Ok(out);
                }
                if let Some(end) = find_header_end(buf) {
                    buf.drain(..end.0 + end.1);
                    return Ok(out);
                }
                read_more_http(stream, buf, &mut tmp, deadline)?;
            }
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(DiscordError::Transport("HTTP response body too large".into()));
        }
        while buf.len() < chunk_len + 2 {
            read_more_http(stream, buf, &mut tmp, deadline)?;
        }
        out.extend_from_slice(&buf[..chunk_len]);
        buf.drain(..chunk_len + 2);
    }
}

fn read_more_http(
    stream: &mut GatewayStream,
    buf: &mut Vec<u8>,
    tmp: &mut [u8],
    deadline: std::time::Instant,
) -> Result<(), DiscordError> {
    let now = std::time::Instant::now();
    if now >= deadline {
        return Err(DiscordError::Transport("keep-alive HTTP timeout".into()));
    }
    let rem = deadline.saturating_duration_since(now);
    let ready = stream
        .wait_readable(rem)
        .map_err(|e| DiscordError::Transport(format!("keep-alive poll failed: {e}")))?;
    if !ready {
        return Err(DiscordError::Transport("keep-alive HTTP timeout".into()));
    }
    let n = stream
        .read_some(tmp)
        .map_err(|e| DiscordError::Transport(format!("keep-alive read failed: {e}")))?;
    if n == 0 {
        return Err(DiscordError::Transport("keep-alive EOF".into()));
    }
    buf.extend_from_slice(&tmp[..n]);
    Ok(())
}

pub const KEEP_ALIVE_IDLE_TTL: Duration = Duration::from_secs(60);

struct KeepAliveConn {
    host: String,
    port: u16,
    is_https: bool,
    stream: GatewayStream,
    read_buf: Vec<u8>,
    requests_sent: u64,
    last_used: Instant,
}

impl KeepAliveConn {
    fn connect(parsed: &ParsedHttpUrl, timeout: Duration) -> Result<Self, DiscordError> {
        let gw_url = GatewayUrl {
            scheme: if parsed.is_https {
                GatewayScheme::Wss
            } else {
                GatewayScheme::WsLoopback
            },
            host: parsed.host.clone(),
            port: parsed.port,
            path_and_query: parsed.path_and_query.clone(),
        };
        let stream = GatewayStream::connect(&gw_url, timeout)
            .map_err(|e| DiscordError::Transport(format!("keep-alive connect failed: {e}")))?;
        Ok(Self {
            host: parsed.host.clone(),
            port: parsed.port,
            is_https: parsed.is_https,
            stream,
            read_buf: Vec::with_capacity(4096),
            requests_sent: 0,
            last_used: Instant::now(),
        })
    }

    fn matches(&self, parsed: &ParsedHttpUrl) -> bool {
        self.is_https == parsed.is_https && self.host == parsed.host && self.port == parsed.port
    }

    fn is_stale(&mut self, now: Instant, idle_ttl: Duration) -> bool {
        now.duration_since(self.last_used) >= idle_ttl || !self.stream.is_child_alive()
    }

    fn send_and_read(
        &mut self,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        token: &SecretToken,
        json_body: Option<&str>,
        timeout: Duration,
    ) -> Result<(HttpResponse, bool), DiscordError> {
        let body_bytes = json_body.map(str::as_bytes).unwrap_or(&[]);
        let mut req = Vec::with_capacity(body_bytes.len() + token.expose().len() + 256);
        req.extend_from_slice(method.as_str().as_bytes());
        req.push(b' ');
        req.extend_from_slice(parsed.path_and_query.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(parsed.host_header.as_bytes());
        req.extend_from_slice(b"\r\nAuthorization: Bot ");
        req.extend_from_slice(token.expose().as_bytes());
        req.extend_from_slice(b"\r\nUser-Agent: ");
        req.extend_from_slice(DISCORD_USER_AGENT.as_bytes());
        req.extend_from_slice(b"\r\nConnection: keep-alive\r\n");
        if json_body.is_some() {
            req.extend_from_slice(b"Content-Type: application/json\r\nContent-Length: ");
            req.extend_from_slice(body_bytes.len().to_string().as_bytes());
            req.extend_from_slice(b"\r\n\r\n");
            req.extend_from_slice(body_bytes);
        } else if !matches!(method, HttpMethod::Get | HttpMethod::Delete) {
            req.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        } else {
            req.extend_from_slice(b"\r\n");
        }
        let req_buf = ZeroizingBytes(req);
        self.stream
            .write_all(&req_buf.0)
            .map_err(|e| DiscordError::Transport(scrub_secret(&format!("keep-alive write failed: {e}"), Some(token))))?;
        drop(req_buf);
        self.requests_sent = self.requests_sent.saturating_add(1);

        let deadline = std::time::Instant::now() + timeout;
        let mut tmp = [0u8; 4096];
        let (status, hdr_str) = loop {
            let (hdr_end, sep_len) = loop {
                if let Some(found) = find_header_end(&self.read_buf) {
                    break found;
                }
                if self.read_buf.len() > MAX_HTTP_HEADER_BYTES {
                    return Err(DiscordError::Transport("HTTP response headers too large".into()));
                }
                read_more_http(&mut self.stream, &mut self.read_buf, &mut tmp, deadline)?;
            };
            let hdr = String::from_utf8_lossy(&self.read_buf[..hdr_end]).into_owned();
            self.read_buf.drain(..hdr_end + sep_len);
            let first = hdr.lines().next().unwrap_or("");
            let code = parse_status_line(first).ok_or_else(|| {
                DiscordError::Transport("malformed HTTP status line on keep-alive stream".into())
            })?;
            if (100..200).contains(&code) {
                continue;
            }
            break (code, hdr);
        };

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut should_close = false;
        for line in hdr_str.lines().skip(1) {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => {
                    if let Ok(n) = val.parse::<usize>() {
                        content_length = Some(n);
                    }
                }
                "transfer-encoding" => {
                    if val.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                }
                "connection"
                    if val
                        .split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("close")) =>
                {
                    should_close = true;
                }
                _ => {}
            }
        }

        let body_bytes = if matches!(status, 204 | 304) {
            Vec::new()
        } else if is_chunked {
            decode_chunked_body_from(&mut self.stream, &mut self.read_buf, deadline)?
        } else if let Some(cl) = content_length {
            if cl > MAX_HTTP_BODY_BYTES {
                return Err(DiscordError::Transport("HTTP response body too large".into()));
            }
            while self.read_buf.len() < cl {
                read_more_http(&mut self.stream, &mut self.read_buf, &mut tmp, deadline)?;
            }
            self.read_buf.drain(..cl).collect()
        } else {
            // No Content-Length or chunked: read until EOF and close socket.
            should_close = true;
            let mut out = std::mem::take(&mut self.read_buf);
            while read_more_http(&mut self.stream, &mut out, &mut tmp, deadline).is_ok() {
                if out.len() > MAX_HTTP_BODY_BYTES {
                    return Err(DiscordError::Transport("HTTP response body too large".into()));
                }
            }
            out
        };

        let body = String::from_utf8_lossy(&body_bytes).into_owned();
        let ratelimit = parse_ratelimit_headers(&hdr_str, &body);
        let is_cloudflare_429 = is_cloudflare_rate_limit(status, &body);
        let retry_after = if status == 429 {
            extract_retry_after(&hdr_str, &body)
        } else {
            None
        };

        Ok((
            HttpResponse {
                status,
                body,
                retry_after,
                ratelimit,
                is_cloudflare_429,
            },
            should_close,
        ))
    }
}

/// Persistent HTTP/1.1 keep-alive HTTPS client backed by `openssl s_client` (zero external crates).
///
/// Reuses a single encrypted TLS connection across hot paths (`typing`, `reaction`, `message`),
/// tracks dynamic `X-RateLimit-Bucket` / `X-RateLimit-Reset-After` headers and Cloudflare
/// HTML `429`/`1015` backoff, auto-reconnects cleanly on EOF/reset, and falls back to
/// `CurlTransport` if persistent TLS is unavailable.
pub struct KeepAliveTransport {
    require_https: bool,
    conn: Mutex<Option<KeepAliveConn>>,
    pub ratelimit: RateLimitTracker,
    fallback: CurlTransport,
    connects: AtomicU64,
    reuses: AtomicU64,
}

impl Default for KeepAliveTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl KeepAliveTransport {
    pub fn new() -> Self {
        Self {
            require_https: true,
            conn: Mutex::new(None),
            ratelimit: RateLimitTracker::new(),
            fallback: CurlTransport::new(),
            connects: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn allow_loopback_http_for_test() -> Self {
        Self {
            require_https: false,
            conn: Mutex::new(None),
            ratelimit: RateLimitTracker::new(),
            fallback: CurlTransport::allow_loopback_http_for_test(),
            connects: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
        }
    }

    pub fn connect_count(&self) -> u64 {
        self.connects.load(Ordering::Relaxed)
    }

    pub fn reuse_count(&self) -> u64 {
        self.reuses.load(Ordering::Relaxed)
    }

    /// Drops and reaps any cached keep-alive connection that is idle past `KEEP_ALIVE_IDLE_TTL`
    /// or whose underlying TLS `openssl` child has already exited.
    pub fn reap_if_stale(&self) -> bool {
        let Ok(mut guard) = self.conn.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some(c) = guard.as_mut()
            && c.is_stale(now, KEEP_ALIVE_IDLE_TTL)
        {
            *guard = None;
            return true;
        }
        false
    }
}

impl HttpTransport for KeepAliveTransport {
    fn request(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        json_body: Option<&str>,
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let parsed = parse_http_url(url, self.require_https)?;
        let route = rate_limit_route_key(method, url);
        let wait_s = self.ratelimit.check_wait_s(&route, now_unix_f64());
        if wait_s > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(wait_s.min(5.0)));
        }

        let timeout = Duration::from_secs(timeout_secs.max(1));
        let mut last_err: Option<DiscordError> = None;

        for attempt in 0..2 {
            let mut guard = self
                .conn
                .lock()
                .map_err(|_| DiscordError::Transport("keep-alive mutex poisoned".into()))?;
            let now = Instant::now();
            let need_connect = match guard.as_mut() {
                Some(c) => {
                    if c.matches(&parsed) && !c.is_stale(now, KEEP_ALIVE_IDLE_TTL) {
                        false
                    } else {
                        *guard = None;
                        true
                    }
                }
                None => true,
            };
            if need_connect {
                match KeepAliveConn::connect(&parsed, timeout) {
                    Ok(c) => {
                        self.connects.fetch_add(1, Ordering::Relaxed);
                        *guard = Some(c);
                    }
                    Err(e) => {
                        last_err = Some(e);
                        *guard = None;
                        break;
                    }
                }
            } else {
                self.reuses.fetch_add(1, Ordering::Relaxed);
            }

            let conn = guard.as_mut().expect("keep-alive conn initialized");
            let was_warm = !need_connect;
            match conn.send_and_read(method, &parsed, token, json_body, timeout) {
                Ok((resp, should_close)) => {
                    if should_close {
                        *guard = None;
                    } else {
                        conn.last_used = Instant::now();
                    }
                    drop(guard);
                    self.ratelimit.record_response(
                        &route,
                        resp.status,
                        &resp.ratelimit,
                        &resp.body,
                        now_unix_f64(),
                    );
                    return Ok(resp);
                }
                Err(e) => {
                    *guard = None;
                    drop(guard);
                    last_err = Some(e);
                    if was_warm && attempt == 0 {
                        continue;
                    }
                    break;
                }
            }
        }

        // Safe fallback to curl transport if persistent TLS pipe failed.
        let resp = self
            .fallback
            .request(method, url, token, json_body, timeout_secs)
            .map_err(|fallback_err| combine_keepalive_and_fallback_err(last_err, fallback_err))?;
        self.ratelimit.record_response(
            &route,
            resp.status,
            &resp.ratelimit,
            &resp.body,
            now_unix_f64(),
        );
        Ok(resp)
    }

    fn request_multipart(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        boundary: &str,
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let _ = parse_http_url(url, self.require_https)?;
        let route = rate_limit_route_key(method, url);
        let wait_s = self.ratelimit.check_wait_s(&route, now_unix_f64());
        if wait_s > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(wait_s.min(5.0)));
        }
        let resp = self
            .fallback
            .request_multipart(method, url, token, boundary, body, timeout_secs)?;
        self.ratelimit.record_response(
            &route,
            resp.status,
            &resp.ratelimit,
            &resp.body,
            now_unix_f64(),
        );
        Ok(resp)
    }

    fn reap_if_stale(&self) {
        let _ = KeepAliveTransport::reap_if_stale(self);
    }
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
        let ct = json_body.map(|_| "application/json");
        self.execute_curl(method, url, token, body_tmp.as_ref(), ct, timeout_secs)
    }

    fn request_multipart(
        &self,
        method: HttpMethod,
        url: &str,
        token: &SecretToken,
        boundary: &str,
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        validate_multipart_boundary(boundary)?;
        let body_tmp = TempBodyFile::create_with_ext(body, "multipart")?;
        let ct = format!("multipart/form-data; boundary={boundary}");
        self.execute_curl(method, url, token, Some(&body_tmp), Some(&ct), timeout_secs)
    }
}

pub fn combine_keepalive_and_fallback_err(
    last_err: Option<DiscordError>,
    fallback_err: DiscordError,
) -> DiscordError {
    match last_err {
        Some(primary) => DiscordError::Transport(format!("{primary}; curl fallback: {fallback_err}")),
        None => fallback_err,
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
    pub files: Vec<String>,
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
        if !self.files.is_empty() {
            out.push_str(",\"files\":[");
            for (idx, fname) in self.files.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, fname);
            }
            out.push(']');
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
    send_message_chunks_opts(cfg, token, transport, text, reply_to, now_ts, true)
}

/// Like [`send_message_chunks`], with explicit control over whether to auto-settle
/// `WORKING`/`RECEIVED` -> `IDLE` (pass `settle = false` for `--no-settle`).
pub fn send_message_chunks_opts<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    text: &str,
    reply_to: Option<&str>,
    now_ts: f64,
    settle: bool,
) -> Result<SendResult, DiscordError> {
    send_message_with_attachments_opts(cfg, token, transport, text, reply_to, &[], now_ts, settle)
}

/// Sends chunked text and/or up to `MAX_ATTACHMENTS` files via Discord REST v10.
/// Attachments are uploaded via `multipart/form-data` on the final chunk (or as a
/// standalone attachment-only message when `text` is empty).
#[allow(clippy::too_many_arguments)]
pub fn send_message_with_attachments_opts<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    text: &str,
    reply_to: Option<&str>,
    attachments: &[Attachment],
    now_ts: f64,
    settle: bool,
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
    validate_attachments(attachments)?;

    let redacted = redact_secrets(text);
    let mut chunks = chunk_message(&redacted, MAX_CHUNK_CHARS);
    if chunks.is_empty() {
        if attachments.is_empty() {
            return Err(DiscordError::EmptyMessage);
        }
        chunks.push(String::new());
    }

    let url = format!("{DISCORD_API_BASE}/channels/{channel_id}/messages");
    let total_chunks = chunks.len();
    let mut message_ids = Vec::with_capacity(total_chunks);
    let mut recorded_files: Vec<String> = Vec::with_capacity(attachments.len());

    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_reply = if idx == 0 {
            valid_reply.as_deref()
        } else {
            None
        };
        let chunk_attachments: &[Attachment] = if idx + 1 == total_chunks {
            attachments
        } else {
            &[]
        };
        let resp = if chunk_attachments.is_empty() {
            let payload = build_send_payload(chunk, chunk_reply)?;
            discord_post(transport, &url, token, &payload)?
        } else {
            let payload_json =
                build_send_payload_with_attachments(chunk, chunk_reply, chunk_attachments)?;
            let boundary = generate_safe_multipart_boundary(&payload_json, chunk_attachments)?;
            let body = build_multipart_body(&boundary, &payload_json, chunk_attachments)?;
            let raw = transport.request_multipart(
                HttpMethod::Post,
                &url,
                token,
                &boundary,
                &body,
                MULTIPART_HTTP_TIMEOUT_SECS,
            )?;
            check_http_success(raw, token)?
        };
        let parsed_resp = json::parse(&resp.body).ok();
        let resp_obj = parsed_resp.as_ref().and_then(JsonValue::as_object);
        let msg_id = resp_obj
            .and_then(|m| m.get("id"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let hist_id = if msg_id.is_empty() {
            static LOCAL_HISTORY_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = LOCAL_HISTORY_SEQ.fetch_add(1, Ordering::Relaxed);
            format!("local_{}_{seq}", pure_common::time::now_ns())
        } else {
            msg_id.clone()
        };
        let hist_ts = resp_obj
            .and_then(|m| m.get("timestamp"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| pure_common::time::utc_now_iso(now_ts));
        let resp_author = resp_obj.and_then(|m| m.get("author")).and_then(JsonValue::as_object);
        let hist_author = resp_author
            .and_then(|a| {
                a.get("global_name")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        a.get("username")
                            .and_then(JsonValue::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
            })
            .unwrap_or("Chief")
            .to_string();
        let hist_author_id = resp_author
            .and_then(|a| a.get("id"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let hist_is_bot = resp_author
            .and_then(|a| a.get("bot"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let hist_is_webhook = resp_obj
            .and_then(|m| m.get("webhook_id"))
            .is_some_and(|wh| match wh {
                JsonValue::Null => false,
                JsonValue::String(s) => !s.trim().is_empty(),
                _ => true,
            });
        let hist_embeds = extract_embeds_summary(resp_obj.and_then(|m| m.get("embeds")));
        let hist_files: Vec<String> = chunk_attachments
            .iter()
            .map(|a| sanitize_header_filename(&a.filename))
            .collect();
        if !hist_files.is_empty() {
            recorded_files.extend(hist_files.iter().cloned());
        }
        record_history_best_effort(
            &cfg.history_file,
            &HistoryRecord {
                id: hist_id,
                ts: hist_ts,
                author: hist_author,
                author_id: hist_author_id,
                is_bot: hist_is_bot,
                is_webhook: hist_is_webhook,
                channel_id: channel_id.clone(),
                content: chunk.clone(),
                images: Vec::new(),
                audio: Vec::new(),
                files: hist_files,
                source: "send".to_string(),
                embeds_text: hist_embeds,
            },
        );
        message_ids.push(msg_id);
    }

    let settled = if settle {
        settle_state_for_send_at(cfg, now_ts)
            .map_err(|e| DiscordError::Storage(e.to_string()))?
            .is_settled()
    } else {
        false
    };

    Ok(SendResult {
        chunks: total_chunks,
        message_ids,
        reply_to: valid_reply,
        settled,
        files: recorded_files,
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

/// Rolling recency cap for cross-mood/cross-intake emoji anti-repeat in `reaction-state.json`.
pub const REACTION_RECENCY_CAP: usize = 16;

/// SplitMix64 mixing function for deterministic yet non-cyclic pseudo-random selection.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash_str_fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Mixes message ID, sequence counter, and sub-second wall-clock entropy so live
/// emoji picks jump unpredictably instead of cycling modulo-style.
pub fn runtime_entropy_seed(msg_id: &str, seq: usize) -> usize {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let h = hash_str_fnv1a(msg_id) ^ nanos ^ (seq as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    splitmix64(h) as usize
}

/// Returns `true` if `ch` is an emoji, pictograph, or emoji variation/joiner code point.
fn is_emoji_codepoint(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x200D
            | 0x20E3
            | 0x2300..=0x23FF
            | 0x2600..=0x27BF
            | 0x2B50..=0x2B55
            | 0xFE0F
            | 0x1F000..=0x1FAFF
    )
}

/// Validates that a Discord UI label (button or Select Menu `type=3`) contains zero emoji.
pub fn validate_label_no_emoji(label: &str) -> Result<(), DiscordError> {
    for ch in label.chars() {
        if is_emoji_codepoint(ch) {
            return Err(DiscordError::InvalidLabel(format!(
                "emoji U+{:04X} not allowed in UI label '{label}'",
                ch as u32
            )));
        }
    }
    Ok(())
}

/// Validates a custom Discord guild emoji token (`name:digits`).
fn is_valid_guild_emoji_token(tok: &str) -> bool {
    let Some((name, id)) = tok.split_once(':') else {
        return false;
    };
    if id.contains(':') {
        return false;
    }
    let name_ok = !name.is_empty()
        && name.len() <= 32
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let id_ok = (15..=22).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit());
    name_ok && id_ok
}

/// Loads optional cached custom server emojis from `<data_dir>/guild-emojis.json`.
/// Accepts `["name:id", ...]`, `[{"name": "...", "id": "..."}]`, or the synced object
/// wrapper `{"guild_id": "...", "emojis": [...]}`.
/// Degrades gracefully to an empty list on missing, unreadable, or corrupt JSON.
pub fn load_guild_emojis(data_dir: &Path) -> Vec<String> {
    let path = data_dir.join("guild-emojis.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(parsed) = json::parse(&raw) else {
        return Vec::new();
    };
    let arr = if let Some(a) = parsed.as_array() {
        a
    } else if let Some(a) = parsed
        .as_object()
        .and_then(|o| o.get("emojis"))
        .and_then(JsonValue::as_array)
    {
        a
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let candidate = if let Some(s) = item.as_str() {
            Some(s.trim().to_string())
        } else if let Some(obj) = item.as_object() {
            let name = obj.get("name").and_then(|v| v.as_str()).map(str::trim);
            let id = obj.get("id").and_then(|v| v.as_str()).map(str::trim);
            match (name, id) {
                (Some(n), Some(i)) if !n.is_empty() && !i.is_empty() => Some(format!("{n}:{i}")),
                _ => None,
            }
        } else {
            None
        };
        if let Some(tok) = candidate
            && is_valid_guild_emoji_token(&tok)
            && !out.contains(&tok)
        {
            out.push(tok);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuildEmojiSyncResult {
    pub guild_id: String,
    pub count: usize,
    pub names: Vec<String>,
    pub file: String,
}

impl GuildEmojiSyncResult {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(192);
        out.push_str("{\"ok\":true,\"synced\":true,\"guild_id\":");
        push_json_str(&mut out, &self.guild_id);
        out.push_str(",\"count\":");
        out.push_str(&self.count.to_string());
        out.push_str(",\"names\":[");
        for (idx, n) in self.names.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, n);
        }
        out.push_str("],\"file\":");
        push_json_str(&mut out, &self.file);
        out.push('}');
        out
    }
}

/// Fetches custom guild emojis from `/guilds/{guild_id}/emojis` (resolving `guild_id`
/// from `/channels/{channel_id}` when `cfg.guild_id` is empty) and writes
/// `<data_dir>/guild-emojis.json` atomically (`0600`).
pub fn sync_guild_emojis<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    now_ts: f64,
) -> Result<GuildEmojiSyncResult, DiscordError> {
    let guild_id = if !cfg.guild_id.trim().is_empty() {
        validate_snowflake_id(&cfg.guild_id)
            .map_err(|_| DiscordError::InvalidChannelId(cfg.guild_id.clone()))?
    } else {
        let ch_id = validate_snowflake_id(&cfg.channel_id)
            .map_err(|_| DiscordError::InvalidChannelId(cfg.channel_id.clone()))?;
        let ch_url = format!("{DISCORD_API_BASE}/channels/{ch_id}");
        let resp = discord_get(transport, &ch_url, token)?;
        let parsed = json::parse(&resp.body).map_err(|e| {
            DiscordError::Transport(format!("invalid JSON from /channels/{ch_id}: {e}"))
        })?;
        let gid = parsed
            .as_object()
            .and_then(|o| o.get("guild_id"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .unwrap_or("");
        validate_snowflake_id(gid).map_err(|_| {
            DiscordError::Transport("channel metadata missing valid guild_id".to_string())
        })?
    };

    let url = format!("{DISCORD_API_BASE}/guilds/{guild_id}/emojis");
    let resp = discord_get(transport, &url, token)?;
    let parsed = json::parse(&resp.body).map_err(|e| {
        DiscordError::Transport(format!("invalid JSON from /guilds/{guild_id}/emojis: {e}"))
    })?;
    let raw_arr = parsed.as_array().ok_or_else(|| {
        DiscordError::Transport("expected array from /guilds/{guild_id}/emojis".to_string())
    })?;

    let mut names = Vec::new();
    let mut items_json = String::with_capacity(raw_arr.len() * 96 + 2);
    items_json.push('[');
    let mut count = 0usize;
    for raw in raw_arr {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let eid = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .unwrap_or("");
        let ename = obj
            .get("name")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .unwrap_or("");
        if eid.is_empty() || ename.is_empty() {
            continue;
        }
        let animated = obj
            .get("animated")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let available = obj
            .get("available")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let tok_str = format!("{ename}:{eid}");
        if count > 0 {
            items_json.push(',');
        }
        items_json.push_str("{\"id\":");
        push_json_str(&mut items_json, eid);
        items_json.push_str(",\"name\":");
        push_json_str(&mut items_json, ename);
        items_json.push_str(",\"animated\":");
        items_json.push_str(if animated { "true" } else { "false" });
        items_json.push_str(",\"available\":");
        items_json.push_str(if available { "true" } else { "false" });
        items_json.push_str(",\"token\":");
        push_json_str(&mut items_json, &tok_str);
        items_json.push('}');
        names.push(ename.to_string());
        count += 1;
    }
    items_json.push(']');

    let out_path = cfg.data_dir.join("guild-emojis.json");
    let mut body = String::with_capacity(items_json.len() + 128);
    body.push_str("{\"guild_id\":");
    push_json_str(&mut body, &guild_id);
    body.push_str(",\"synced_at\":");
    let synced_at = format!("{now_ts:.0}");
    push_json_str(&mut body, &synced_at);
    body.push_str(",\"count\":");
    body.push_str(&count.to_string());
    body.push_str(",\"emojis\":");
    body.push_str(&items_json);
    body.push_str("}\n");

    let _lock = FileLock::acquire(&out_path).map_err(|e| DiscordError::Storage(e.to_string()))?;
    write_atomic_private(&out_path, body.as_bytes())
        .map_err(|e| DiscordError::Storage(e.to_string()))?;

    Ok(GuildEmojiSyncResult {
        guild_id,
        count,
        names,
        file: out_path.display().to_string(),
    })
}

/// Formats `pure-discord emojis list` JSON matching `chief-discord.py`'s shape.
pub fn format_emojis_list_json(data_dir: &Path) -> String {
    let cached = load_guild_emojis(data_dir);
    let mut out = String::with_capacity(1024);
    out.push_str("{\"ok\":true,\"moods\":{");
    for (m_idx, (mood, emojis)) in REACTION_MOODS.iter().enumerate() {
        if m_idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, mood);
        out.push_str(":[");
        for (e_idx, em) in emojis.iter().enumerate() {
            if e_idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, em);
        }
        out.push(']');
    }
    out.push_str("},\"mood_count\":");
    out.push_str(&REACTION_MOODS.len().to_string());
    out.push_str(",\"guild_emojis\":[");
    for (idx, g) in cached.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, g);
    }
    out.push_str("],\"guild_emoji_count\":");
    out.push_str(&cached.len().to_string());
    out.push('}');
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReactionState {
    pub moods: BTreeMap<String, String>,
    pub recent: Vec<String>,
}

impl ReactionState {
    pub fn record_pick(&mut self, key: &str, emoji: &str) {
        let k = key.trim().to_ascii_lowercase();
        let em = emoji.trim().to_string();
        if !k.is_empty() && !em.is_empty() {
            self.moods.insert(k, em.clone());
        }
        if !em.is_empty() {
            self.recent.retain(|e| e != &em);
            self.recent.push(em);
            if self.recent.len() > REACTION_RECENCY_CAP {
                let drop_n = self.recent.len() - REACTION_RECENCY_CAP;
                self.recent.drain(0..drop_n);
            }
        }
    }
}

/// Returns the persisted per-mood anti-repeat state file path (`reaction-state.json`).
pub fn reaction_state_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("reaction-state.json")
}

/// Reads full `reaction-state.json` (backward-compatible with legacy `{"mood": "emoji"}` objects
/// plus optional `"_recent": [...]` rolling buffer capped at 5).
pub fn read_reaction_state_full(path: &Path) -> ReactionState {
    let mut state = ReactionState::default();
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
        if k == "_recent" {
            if let Some(arr) = v.as_array() {
                for item in arr {
                    if let Some(em) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        state.recent.push(em.to_string());
                    }
                }
                if state.recent.len() > REACTION_RECENCY_CAP {
                    let drop_n = state.recent.len() - REACTION_RECENCY_CAP;
                    state.recent.drain(0..drop_n);
                }
            }
            continue;
        }
        if let Some(emoji) = v.as_str()
            && !k.trim().is_empty()
            && !emoji.trim().is_empty()
        {
            state
                .moods
                .insert(k.trim().to_ascii_lowercase(), emoji.trim().to_string());
        }
    }
    state
}

/// Reads `reaction-state.json` mood map safely, degrading to an empty map if missing,
/// unreadable, corrupt, or non-object. Excludes `"_recent"` metadata array.
pub fn read_reaction_state(path: &Path) -> BTreeMap<String, String> {
    read_reaction_state_full(path).moods
}

/// Atomically writes full `reaction-state.json` (mode `0600`). Caller must hold `FileLock::acquire(path)`.
pub fn write_reaction_state_full_unlocked(
    path: &Path,
    state: &ReactionState,
) -> Result<(), DiscordError> {
    let mut out = String::with_capacity(state.moods.len().saturating_mul(24) + 64);
    out.push('{');
    let mut first = true;
    for (k, v) in &state.moods {
        if !first {
            out.push_str(", ");
        }
        first = false;
        push_json_str(&mut out, k);
        out.push_str(": ");
        push_json_str(&mut out, v);
    }
    if !state.recent.is_empty() {
        if !first {
            out.push_str(", ");
        }
        push_json_str(&mut out, "_recent");
        out.push_str(": [");
        for (idx, em) in state.recent.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, em);
        }
        out.push(']');
    }
    out.push_str("}\n");
    write_atomic_private(path, out.as_bytes()).map_err(|e| DiscordError::Storage(e.to_string()))
}

/// Atomically writes `reaction-state.json` (mode `0600`). Caller must hold `FileLock::acquire(path)`.
pub fn write_reaction_state_unlocked(
    path: &Path,
    state: &BTreeMap<String, String>,
) -> Result<(), DiscordError> {
    let full = ReactionState {
        moods: state.clone(),
        recent: Vec::new(),
    };
    write_reaction_state_full_unlocked(path, &full)
}

/// Selects an emoji from `pool` using non-cyclic SplitMix64 selection over candidates
/// that avoid both the key's previous pick and the cross-mood rolling recency buffer
/// (`_recent`, cap `REACTION_RECENCY_CAP`). Updates `state` in place.
pub fn pick_from_pool_with_state<'a>(
    key: &str,
    pool: &[&'a str],
    seed: usize,
    state: &mut ReactionState,
) -> &'a str {
    let k = key.trim().to_ascii_lowercase();
    let prev = state.moods.get(&k).map(String::as_str);
    let len = pool.len();
    let mixed = splitmix64((seed as u64) ^ hash_str_fnv1a(&k));

    // 1. Prefer candidates matching neither prev pick nor rolling recent buffer.
    let mut fresh: Vec<&'a str> = Vec::with_capacity(len);
    for &cand in pool {
        if prev != Some(cand) && !state.recent.iter().any(|r| r == cand) {
            fresh.push(cand);
        }
    }
    let final_pick = if !fresh.is_empty() {
        let idx = (mixed as usize) % fresh.len();
        fresh[idx]
    } else {
        // 2. Fallback: pick among least-recently-used candidates excluding prev pick.
        let mut min_idx: Option<usize> = None;
        let mut lru: Vec<&'a str> = Vec::new();
        for &cand in pool {
            if len > 1 && prev == Some(cand) {
                continue;
            }
            let recency_idx = state
                .recent
                .iter()
                .position(|r| r == cand)
                .unwrap_or(0);
            match min_idx {
                None => {
                    min_idx = Some(recency_idx);
                    lru.push(cand);
                }
                Some(best) if recency_idx < best => {
                    min_idx = Some(recency_idx);
                    lru.clear();
                    lru.push(cand);
                }
                Some(best) if recency_idx == best => {
                    lru.push(cand);
                }
                Some(_) => {}
            }
        }
        if !lru.is_empty() {
            lru[(mixed as usize) % lru.len()]
        } else {
            pool[(mixed as usize) % len]
        }
    };
    state.record_pick(&k, final_pick);
    final_pick
}

/// Thread-safe helper that persists a pool pick under `<data_dir>/reaction-state.json`.
/// Logs lock failures and refuses to mutate the state file unlocked.
pub fn pick_from_pool_persisted<'a>(
    data_dir: &Path,
    key: &str,
    pool: &[&'a str],
    seed: usize,
) -> &'a str {
    let path = data_dir.join("reaction-state.json");
    match FileLock::acquire(&path) {
        Ok(_lock) => {
            let mut state = read_reaction_state_full(&path);
            let picked = pick_from_pool_with_state(key, pool, seed, &mut state);
            if let Err(err) = write_reaction_state_full_unlocked(&path, &state) {
                eprintln!(
                    "pure-discord: failed writing reaction state {}: {err}",
                    path.display()
                );
            }
            picked
        }
        Err(err) => {
            eprintln!(
                "pure-discord: reaction-state lock failed for {}: {err} (skipping unlocked write)",
                path.display()
            );
            let mut fallback = ReactionState::default();
            pick_from_pool_with_state(key, pool, seed, &mut fallback)
        }
    }
}

/// Thread-safe helper that merges optional cached custom guild emojis with a static base
/// pool and persists the non-cyclic pick under `<data_dir>/reaction-state.json`.
/// Logs lock failures and refuses to mutate the state file unlocked.
pub fn pick_from_pool_with_extras_persisted(
    data_dir: &Path,
    key: &str,
    base_pool: &[&str],
    extras: &[String],
    seed: usize,
) -> String {
    let path = data_dir.join("reaction-state.json");
    let mut merged: Vec<&str> = Vec::with_capacity(base_pool.len() + extras.len());
    merged.extend_from_slice(base_pool);
    for ex in extras {
        merged.push(ex.as_str());
    }
    match FileLock::acquire(&path) {
        Ok(_lock) => {
            let mut state = read_reaction_state_full(&path);
            let picked = pick_from_pool_with_state(key, &merged, seed, &mut state).to_string();
            if let Err(err) = write_reaction_state_full_unlocked(&path, &state) {
                eprintln!(
                    "pure-discord: failed writing reaction state {}: {err}",
                    path.display()
                );
            }
            picked
        }
        Err(err) => {
            eprintln!(
                "pure-discord: reaction-state lock failed for {}: {err} (skipping unlocked write)",
                path.display()
            );
            let mut fallback = ReactionState::default();
            pick_from_pool_with_state(key, &merged, seed, &mut fallback).to_string()
        }
    }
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
    extras: &[String],
    state: &mut ReactionState,
) -> Result<String, DiscordError> {
    for (name, candidates) in REACTION_MOODS {
        if name == mood {
            if extras.is_empty() {
                let chosen = pick_from_pool_with_state(name, candidates, seed, state);
                return Ok(chosen.to_string());
            }
            let mut merged: Vec<&str> = Vec::with_capacity(candidates.len() + extras.len());
            merged.extend_from_slice(candidates);
            for ex in extras {
                merged.push(ex.as_str());
            }
            let chosen = pick_from_pool_with_state(name, &merged, seed, state);
            return Ok(chosen.to_string());
        }
    }
    Err(DiscordError::InvalidReaction(format!(
        "unknown reaction mood '{mood}'"
    )))
}

/// Resolves and sends one or more reactions (`PUT .../reactions/{emoji}/@me`) to a message.
///
/// For `mood:<name>` tokens, selects non-cyclically past both the mood's last persisted pick
/// and the rolling `_recent` buffer (cap 16) in `cfg.data_dir/reaction-state.json` (mode `0600`,
/// atomic under `FileLock`), merging any valid cached `<data_dir>/guild-emojis.json` entries.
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
        let mut mood_state = read_reaction_state_full(&state_path);
        let guild_extras = load_guild_emojis(&cfg.data_dir);
        let mut changed = false;
        for (idx, tok) in raw_emojis.iter().enumerate() {
            let emoji = if let Some(mood) = parse_mood_name(tok) {
                let picked = resolve_mood_with_state(
                    &mood,
                    mood_seed.wrapping_add(idx),
                    &guild_extras,
                    &mut mood_state,
                )?;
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
            write_reaction_state_full_unlocked(&state_path, &mood_state)?;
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
                    Ok(HttpResponse::simple(200, format!("{{\"id\":\"{prefix}{n}\"}}")))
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
    fn send_no_settle_does_not_transition_working_to_idle() {
        let cfg = temp_cfg("send-no-settle", "123456789");
        let tok = fake_token();
        let mock = MockTransport::ok_with_id("950");

        apply_status_at(&cfg, "working", "still working", 700.0).unwrap();
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Working
        );

        // Negative: settle=false (--no-settle) MUST NOT settle state even with empty active_tasks.
        let res_no_settle =
            send_message_chunks_opts(&cfg, &tok, &mock, "interim ping", None, 705.0, false)
                .unwrap();
        assert!(!res_no_settle.settled);
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Working
        );

        // Positive: settle=true (normal send) settles WORKING -> IDLE.
        let res_settle =
            send_message_chunks_opts(&cfg, &tok, &mock, "final reply", None, 710.0, true).unwrap();
        assert!(res_settle.settled);
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Idle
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
        assert_eq!(r.emojis[0], "👌");
        let fire_pool = REACTION_MOODS
            .iter()
            .find(|(n, _)| *n == "fire")
            .unwrap()
            .1;
        assert!(
            fire_pool.contains(&r.emojis[1].as_str()),
            "expected mood:fire pick in fire pool, got {}",
            r.emojis[1]
        );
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
        assert!(prod_args.windows(2).any(|w| w == ["--proto-redir", "=https"]));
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
    fn curl_transport_multipart_loopback_preserves_raw_bytes_and_hides_token() {
        let tok = fake_token();
        let png: Vec<u8> = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0x0D, 0x0A, 0x00,
        ];
        let att = Attachment {
            filename: "shot.png".to_string(),
            mime_type: "image/png".to_string(),
            bytes: png.clone(),
        };
        let payload_json =
            build_send_payload_with_attachments("hi", None, std::slice::from_ref(&att)).unwrap();
        let boundary = generate_safe_multipart_boundary(&payload_json, std::slice::from_ref(&att)).unwrap();
        let multipart = build_multipart_body(&boundary, &payload_json, std::slice::from_ref(&att)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_len = multipart.len();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if let Some((hdr_end, sep_len)) = find_header_end(&raw)
                    && raw.len() >= hdr_end + sep_len + expected_len
                {
                    break;
                }
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"id\":\"8888\"}";
            stream.write_all(resp.as_bytes()).unwrap();
            raw
        });

        let loop_transport = CurlTransport::allow_loopback_http_for_test();
        let url = format!("http://127.0.0.1:{}/channels/1/messages", addr.port());
        let resp = loop_transport
            .request_multipart(HttpMethod::Post, &url, &tok, &boundary, &multipart, 10)
            .unwrap();
        let raw_req = server.join().unwrap();

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "{\"id\":\"8888\"}");
        let (hdr_end, sep_len) = find_header_end(&raw_req).expect("HTTP request headers");
        let hdr_text = String::from_utf8_lossy(&raw_req[..hdr_end]);
        assert!(hdr_text.contains(&format!("Authorization: Bot {}", tok.expose())));
        assert!(hdr_text.to_ascii_lowercase().contains(&format!(
            "content-type: multipart/form-data; boundary={}",
            boundary.to_ascii_lowercase()
        )));
        let req_body = &raw_req[hdr_end + sep_len..];
        assert_eq!(req_body, multipart.as_slice());
        assert!(contains_subslice(req_body, &png));

        // Negative: invalid boundary rejected before spawning curl or writing temp file.
        assert!(matches!(
            loop_transport.request_multipart(
                HttpMethod::Post,
                &url,
                &tok,
                "bad\r\nboundary",
                &multipart,
                10,
            ),
            Err(DiscordError::InvalidAttachment(_))
        ));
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
                Ok(HttpResponse::simple(200, r#"{"url":"wss://gateway.discord.gg/"}"#))
            }),
        };
        let gw = fetch_gateway_url(&ok_transport, &tok).unwrap();
        assert_eq!(gw, "wss://gateway.discord.gg/?v=10&encoding=json");

        // Negative 1: non-wss URL rejected.
        let bad_scheme = MockTransport {
            calls: RefCell::new(Vec::new()),
            responder: Box::new(|_, _, _| {
                Ok(HttpResponse::simple(200, r#"{"url":"ws://evil.example.com"}"#))
            }),
        };
        assert!(fetch_gateway_url(&bad_scheme, &tok).is_err());

        // Negative 2: missing url field rejected.
        let missing_url = MockTransport {
            calls: RefCell::new(Vec::new()),
            responder: Box::new(|_, _, _| {
                Ok(HttpResponse::simple(200, r#"{"shards":1}"#))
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

    #[test]
    fn keepalive_transport_reuses_socket_handles_chunked_and_reconnects_on_eof() {
        use std::sync::atomic::AtomicUsize;

        let tok = fake_token();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            // Connection 1: serve 2 warm requests (one fixed-length, one chunked), then close!
            let (mut s1, _) = listener.accept().unwrap();
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            s1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; 4096];

            // Request 1
            let n1 = s1.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..n1]).contains("Connection: keep-alive"));
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nX-RateLimit-Bucket: bkt-a\r\nX-RateLimit-Remaining: 1\r\nX-RateLimit-Reset-After: 0.5\r\nContent-Length: 10\r\n\r\n{\"id\":\"1\"}",
            )
            .unwrap();

            // Request 2 (same socket, chunked response!)
            let n2 = s1.read(&mut buf).unwrap();
            assert!(n2 > 0);
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-RateLimit-Bucket: bkt-a\r\nX-RateLimit-Remaining: 0\r\nX-RateLimit-Reset-After: 0.05\r\n\r\n5\r\n{\"ok\"\r\n5\r\n:true\r\n1\r\n}\r\n0\r\n\r\n",
            )
            .unwrap();
            s1.flush().unwrap();
            drop(s1);

            // Connection 2: client must transparently reconnect after EOF on warm socket.
            let (mut s2, _) = listener.accept().unwrap();
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            let n3 = s2.read(&mut buf).unwrap();
            assert!(n3 > 0);
            s2.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        let ka = KeepAliveTransport::allow_loopback_http_for_test();
        let url1 = format!("http://127.0.0.1:{}/api/v10/channels/1/typing", addr.port());
        let url2 = format!("http://127.0.0.1:{}/api/v10/channels/1/typing", addr.port());

        let r1 = ka.request(HttpMethod::Post, &url1, &tok, Some("{}"), 5).unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, "{\"id\":\"1\"}");
        assert_eq!(r1.ratelimit.bucket.as_deref(), Some("bkt-a"));
        assert_eq!(r1.ratelimit.remaining, Some(1));
        assert_eq!(ka.connect_count(), 1);
        assert_eq!(ka.reuse_count(), 0);

        let r2 = ka.request(HttpMethod::Post, &url2, &tok, Some("{}"), 5).unwrap();
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, "{\"ok\":true}");
        assert_eq!(ka.connect_count(), 1, "second request MUST reuse warm socket");
        assert_eq!(ka.reuse_count(), 1);

        // Third request hits EOF on dropped socket -> reconnects transparently.
        let r3 = ka.request(HttpMethod::Delete, &url1, &tok, None, 5).unwrap();
        assert_eq!(r3.status, 204);
        assert!(r3.body.is_empty());
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(ka.connect_count(), 2);

        server.join().unwrap();
    }

    #[test]
    fn ratelimit_tracker_buckets_and_cloudflare_html_1015_backoff() {
        let tracker = RateLimitTracker::new();
        let r_react1 = rate_limit_route_key(
            HttpMethod::Put,
            "https://discord.com/api/v10/channels/123/messages/456/reactions/%F0%9F%91%8C/@me",
        );
        let r_react2 = rate_limit_route_key(
            HttpMethod::Put,
            "https://discord.com/api/v10/channels/123/messages/789/reactions/%E2%9C%A8/@me",
        );
        assert_eq!(r_react1, r_react2);
        assert_eq!(r_react1, "PUT:/channels/123/messages/:id/reactions");

        // Record bucket remaining=0 reset_after=2.5s.
        let h = RateLimitHeaders {
            bucket: Some("bucket-rx".to_string()),
            remaining: Some(0),
            reset_after_s: Some(2.5),
            retry_after_s: None,
            is_global: false,
        };
        assert_eq!(tracker.record_response(&r_react1, 204, &h, "", 100.0), 0.0);
        assert!((tracker.check_wait_s(&r_react2, 100.5) - 2.0).abs() < 0.01);
        assert_eq!(tracker.check_wait_s(&r_react2, 103.0), 0.0);

        // Cloudflare HTML 429 / Error 1015 detection & exponential backoff.
        assert!(is_cloudflare_rate_limit(429, "<!DOCTYPE html><html>Error 1015</html>"));
        assert!(is_cloudflare_rate_limit(429, "You are being rate limited - Cloudflare"));
        assert!(!is_cloudflare_rate_limit(429, "{\"message\":\"rate limited\",\"retry_after\":1.0}"));
        assert!(!is_cloudflare_rate_limit(500, "<html>500</html>"));

        let empty_h = RateLimitHeaders::default();
        let b1 = tracker.record_response(&r_react1, 429, &empty_h, "<html>Error 1015</html>", 200.0);
        let b2 = tracker.record_response(&r_react1, 429, &empty_h, "<html>Error 1015</html>", 201.0);
        let b3 = tracker.record_response(&r_react1, 429, &empty_h, "<html>Error 1015</html>", 202.0);
        assert_eq!(b1, 2.0);
        assert_eq!(b2, 4.0);
        assert_eq!(b3, 8.0);
        assert!(tracker.check_wait_s("POST:/channels/999/typing", 202.5) > 0.0);

        // Non-429 resets CF exponential counter.
        tracker.record_response(&r_react1, 200, &empty_h, "{}", 211.0);
        let b_reset = tracker.record_response(&r_react1, 429, &empty_h, "<html>1015</html>", 212.0);
        assert_eq!(b_reset, 2.0);
    }

    #[test]
    fn reaction_state_rolling_recency_buffer_avoids_cross_mood_repeats() {
        let cfg = temp_cfg("mood-recency", "555666");
        let path = reaction_state_path(&cfg);

        assert_eq!(REACTION_RECENCY_CAP, 16);

        // Backward compat: legacy object without `_recent` reads cleanly.
        fs::write(&path, "{\"ack\": \"🫡\", \"win\": \"🏆\"}\n").unwrap();
        let mut st = read_reaction_state_full(&path);
        assert_eq!(st.moods.get("ack").map(String::as_str), Some("🫡"));
        assert!(st.recent.is_empty());

        // Seed shared emoji across moods; pick_from_pool_with_state skips `_recent`.
        st.record_pick("fire", "⚡");
        st.record_pick("ok", "👌");
        st.record_pick("smirk", "😎");
        let pick_cool = pick_from_pool_with_state("cool", &["😎", "🥶", "🧊", "🥂", "⚡"], 0, &mut st);
        assert!(
            pick_cool != "😎" && pick_cool != "⚡",
            "must skip 😎 and ⚡ present in _recent, got {pick_cool}"
        );

        // 16 consecutive picks from a pool of 20 must all be unique and cap `_recent` at 16.
        let pool20: Vec<&str> = vec![
            "😀", "😄", "😁", "😆", "😅", "🤣", "😂", "🙂", "😉", "😊",
            "🥰", "😍", "🤩", "😘", "😎", "🥳", "🤗", "🤔", "🫡", "🙌",
        ];
        let mut st16 = ReactionState::default();
        let mut seen16 = std::collections::BTreeSet::new();
        let mut picks_seq: Vec<&str> = Vec::new();
        for i in 0..16 {
            let p = pick_from_pool_with_state("variety", &pool20, i * 17 + 3, &mut st16);
            assert!(seen16.insert(p), "repeat {p} within 16-step window at i={i}");
            picks_seq.push(p);
        }
        assert_eq!(st16.recent.len(), 16);
        assert_ne!(
            picks_seq[..4],
            pool20[..4],
            "non-cyclic pick must not strictly step 0,1,2,3"
        );

        // Cap enforcement when adding a 17th item.
        st16.record_pick("overflow", "🔥");
        assert_eq!(st16.recent.len(), REACTION_RECENCY_CAP);
        assert!(!st16.recent.contains(&picks_seq[0].to_string()));

        write_reaction_state_full_unlocked(&path, &st16).unwrap();
        let reread = read_reaction_state_full(&path);
        assert_eq!(reread.recent, st16.recent);
        // Legacy map reader skips `_recent` array.
        assert!(!read_reaction_state(&path).contains_key("_recent"));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn reaction_moods_library_has_100_plus_unique_and_excludes_vetoed() {
        let mut unique = BTreeSet::new();
        for (name, pool) in REACTION_MOODS {
            assert!(!pool.is_empty(), "mood {name} must not be empty");
            for &em in pool {
                assert_ne!(em, "👂", "vetoed emoji 👂 in mood {name}");
                assert_ne!(em, "😼", "vetoed emoji 😼 in mood {name}");
                unique.insert(em);
            }
        }
        assert!(
            unique.len() >= 100,
            "expected >= 100 unique emojis in REACTION_MOODS, got {}",
            unique.len()
        );
    }

    #[test]
    fn load_guild_emojis_validates_and_degrades_gracefully() {
        let cfg = temp_cfg("guild-emojis", "555666");
        let path = cfg.data_dir.join("guild-emojis.json");

        // Missing file -> empty
        assert!(load_guild_emojis(&cfg.data_dir).is_empty());

        // Corrupt JSON -> empty
        fs::write(&path, "{not valid json").unwrap();
        assert!(load_guild_emojis(&cfg.data_dir).is_empty());

        // Mixed valid & invalid string/object entries
        fs::write(
            &path,
            r#"["shipit:123456789012345678", {"name":"party_blob","id":"987654321098765432"}, "bad token", "x:12", "dup:123456789012345678", "shipit:123456789012345678"]"#,
        )
        .unwrap();
        let loaded = load_guild_emojis(&cfg.data_dir);
        assert_eq!(
            loaded,
            vec![
                "shipit:123456789012345678".to_string(),
                "party_blob:987654321098765432".to_string(),
                "dup:123456789012345678".to_string(),
            ]
        );

        // Object wrapper format matching chief-discord.py `emojis sync` output.
        fs::write(
            &path,
            r#"{"guild_id":"111222333444555666","synced_at":"1700000000","count":1,"emojis":[{"id":"123456789012345678","name":"chief_ok","animated":false,"available":true,"token":"chief_ok:123456789012345678"}]}"#,
        )
        .unwrap();
        assert_eq!(
            load_guild_emojis(&cfg.data_dir),
            vec!["chief_ok:123456789012345678".to_string()]
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn sync_guild_emojis_resolves_guild_id_and_writes_0600() {
        struct GuildMock(RefCell<Vec<String>>);
        impl HttpTransport for GuildMock {
            fn request(
                &self,
                _method: HttpMethod,
                url: &str,
                _token: &SecretToken,
                _json_body: Option<&str>,
                _timeout_secs: u64,
            ) -> Result<HttpResponse, DiscordError> {
                self.0.borrow_mut().push(url.to_string());
                if url.contains("/channels/") {
                    Ok(HttpResponse {
                        status: 200,
                        body: r#"{"id":"555666","guild_id":"999888777666555444"}"#.to_string(),
                        retry_after: None,
                        ratelimit: RateLimitHeaders::default(),
                        is_cloudflare_429: false,
                    })
                } else {
                    Ok(HttpResponse {
                        status: 200,
                        body: r#"[{"id":"123456789012345678","name":"ship_it","animated":false,"available":true}]"#.to_string(),
                        retry_after: None,
                        ratelimit: RateLimitHeaders::default(),
                        is_cloudflare_429: false,
                    })
                }
            }
        }

        let cfg = temp_cfg("guild-sync", "555666");
        let tok = fake_token();
        let mock = GuildMock(RefCell::new(Vec::new()));
        let res = sync_guild_emojis(&cfg, &tok, &mock, 1700000123.0).unwrap();
        assert_eq!(res.guild_id, "999888777666555444");
        assert_eq!(res.count, 1);
        assert_eq!(res.names, vec!["ship_it".to_string()]);
        assert_eq!(
            load_guild_emojis(&cfg.data_dir),
            vec!["ship_it:123456789012345678".to_string()]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(cfg.data_dir.join("guild-emojis.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let list_json = format_emojis_list_json(&cfg.data_dir);
        assert!(list_json.contains("\"mood_count\":12"));
        assert!(list_json.contains("ship_it:123456789012345678"));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn validate_label_no_emoji_accepts_plain_text_and_rejects_emoji() {
        for ok in [
            "Approve deploy",
            "Rollback to previous",
            "確認執行（正式環境）",
            "Option A · fast path →",
            "Option B - skip",
        ] {
            assert!(
                validate_label_no_emoji(ok).is_ok(),
                "expected plain label to pass: {ok:?}"
            );
        }
        for bad in [
            "OK 👌",
            "Deploy 🚀",
            "Done ✅",
            "Alert ⚠️",
            "Fast ⚡",
            "Love ❤️",
            "Star ⭐",
            "Check ✔️",
            "Info 1️⃣",
        ] {
            assert!(
                matches!(validate_label_no_emoji(bad), Err(DiscordError::InvalidLabel(_))),
                "expected emoji label to fail: {bad:?}"
            );
        }
    }

    #[test]
    fn combine_keepalive_and_fallback_err_preserves_both_diagnostics() {
        // Positive: both keep-alive timeout and curl fallback error are surfaced (never masked).
        let combined = combine_keepalive_and_fallback_err(
            Some(DiscordError::Transport("keep-alive HTTP timeout".into())),
            DiscordError::Transport("curl exited with exit status: 28: timed out".into()),
        );
        let msg = combined.to_string();
        assert!(msg.contains("keep-alive HTTP timeout"), "missing primary: {msg}");
        assert!(msg.contains("curl fallback:"), "missing separator: {msg}");
        assert!(msg.contains("curl exited with exit status: 28"), "missing curl err: {msg}");

        // Negative: when keep-alive was not attempted, fallback error passes through unmodified.
        let only_fb = combine_keepalive_and_fallback_err(
            None,
            DiscordError::Transport("curl exited with exit status: 6".into()),
        );
        assert_eq!(
            only_fb.to_string(),
            "transport error: curl exited with exit status: 6"
        );
    }

    #[test]
    fn keep_alive_conn_reaps_stale_idle_and_exited_child() {
        // Positive: fresh connection within TTL is usable.
        let mut child_sleep = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child_sleep.stdin.take();
        let stdout = child_sleep.stdout.take().unwrap();
        let stderr = child_sleep.stderr.take();
        let mut conn = KeepAliveConn {
            host: "discord.com".to_string(),
            port: 443,
            is_https: true,
            stream: GatewayStream::Tls {
                child: child_sleep,
                stdin,
                stdout,
                stderr,
            },
            read_buf: Vec::new(),
            requests_sent: 1,
            last_used: Instant::now(),
        };
        assert!(!conn.is_stale(Instant::now(), Duration::from_secs(60)));
        // Past idle TTL -> marked stale.
        assert!(conn.is_stale(
            Instant::now() + Duration::from_secs(61),
            Duration::from_secs(60)
        ));
        // Dead child within idle TTL -> reaped immediately & marked stale.
        let mut child_exit = std::process::Command::new("true")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Wait briefly via polling or direct exit check (no zombie).
        std::thread::sleep(Duration::from_millis(50));
        let stdin2 = child_exit.stdin.take();
        let stdout2 = child_exit.stdout.take().unwrap();
        let stderr2 = child_exit.stderr.take();
        let mut dead_conn = KeepAliveConn {
            host: "discord.com".to_string(),
            port: 443,
            is_https: true,
            stream: GatewayStream::Tls {
                child: child_exit,
                stdin: stdin2,
                stdout: stdout2,
                stderr: stderr2,
            },
            read_buf: Vec::new(),
            requests_sent: 1,
            last_used: Instant::now(),
        };
        assert!(dead_conn.is_stale(Instant::now(), Duration::from_secs(60)));
        conn.stream.close();
        dead_conn.stream.close();
    }
}
