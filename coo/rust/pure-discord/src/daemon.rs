//! Live Discord Gateway v10 daemon loop, graceful `SIGTERM`/`SIGINT` shutdown,
//! `MESSAGE_CREATE` dispatch filter -> `inbox.jsonl` (`0600` + `FileLock`),
//! 30-second periodic maintenance tick (watchdog + reconciler + topic sync + `OP 3` presence),
//! atomic `health.json` (`0600`) telemetry, and `--dry-run` preflight.

use crate::config::Config;
use crate::discord::{
    CHANNEL_TOPIC_MIN_INTERVAL_S, DISCORD_API_BASE, HttpTransport, KeepAliveTransport,
    SecretToken, build_send_payload, delete_reaction, discord_post, fetch_gateway_url,
    load_bot_token, pick_from_pool_persisted, send_reactions, sync_channel_topic_if_due,
    trigger_typing_once, validate_snowflake_id,
};
use crate::gateway::{
    AuthMode, DEFAULT_GATEWAY_BASE_URL, GatewayError, GatewayEvent, GatewaySession, GatewayUrl,
    HeartbeatTracker, INITIAL_BACKOFF_S, MAX_BACKOFF_S, MAX_MISSED_HEARTBEAT_ACKS,
    SessionDirective, WsConnection, WsEvent, check_openssl_available, parse_gateway_event,
};
use crate::json::{JsonValue, push_json_f64, push_json_str, safe_ts};
use crate::lock::FileLock;
use crate::store::{
    STUCK_WORKING_TIMEOUT_S, check_stale_working_state, now_unix_secs, read_presence_or_default,
    read_snapshot_or_default, reconcile_presence,
};
use crate::ws::{build_heartbeat_payload, build_presence_payload};
use pure_fsm::{ChatState, ModelCheckReport, redact_secrets, verify_model, write_atomic_private};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const PERIODIC_TICK_INTERVAL_S: f64 = 30.0;
const DEFAULT_IO_TIMEOUT_SECS: u64 = 20;
const DEFAULT_POLL_SLICE_MS: u64 = 250;
const HEALTH_ERROR_MAX_CHARS: usize = 240;

#[cfg(unix)]
const SIGINT: c_int = 2;
#[cfg(unix)]
const SIGTERM: c_int = 15;

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: c_int, handler: usize) -> usize;
}

/// Process-wide graceful stop flag set by `SIGTERM`/`SIGINT` signal handlers.
pub static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Installs async-signal-safe `SIGTERM` and `SIGINT` handlers that set [`STOP_REQUESTED`].
pub fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    {
        let handler_addr = handle_termination_signal as *const () as usize;
        // SAFETY: `handle_termination_signal` only executes an async-signal-safe atomic store.
        unsafe {
            signal(SIGTERM, handler_addr);
            signal(SIGINT, handler_addr);
        }
    }
}

pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn is_stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonError {
    Config(String),
    Fsm(String),
    Gateway(String),
    Storage(String),
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DaemonError::Config(m) => write!(f, "daemon config error: {m}"),
            DaemonError::Fsm(m) => write!(f, "fsm verification error: {m}"),
            DaemonError::Gateway(m) => write!(f, "gateway error: {m}"),
            DaemonError::Storage(m) => write!(f, "storage error: {m}"),
        }
    }
}

impl std::error::Error for DaemonError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxRecord {
    pub id: String,
    pub ts: String,
    pub author: String,
    pub content: String,
    pub images: Vec<String>,
    pub audio: Vec<String>,
    pub files: Vec<String>,
}

impl InboxRecord {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.content.len() + 128);
        out.push_str("{\"id\":");
        push_json_str(&mut out, &self.id);
        out.push_str(",\"ts\":");
        push_json_str(&mut out, &self.ts);
        out.push_str(",\"author\":");
        push_json_str(&mut out, &self.author);
        out.push_str(",\"content\":");
        push_json_str(&mut out, &self.content);
        out.push_str(",\"images\":");
        push_json_str_array(&mut out, &self.images);
        out.push_str(",\"audio\":");
        push_json_str_array(&mut out, &self.audio);
        out.push_str(",\"files\":");
        push_json_str_array(&mut out, &self.files);
        out.push('}');
        out
    }
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageAction {
    IgnoredChannel,
    IgnoredBot,
    IgnoredWebhook,
    IgnoredUnallowedUser,
    IgnoredEmpty,
    Enqueued(InboxRecord),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InteractionAction {
    IgnoredChannel,
    IgnoredBot,
    IgnoredUnallowedUser,
    IgnoredUnsupported,
    Enqueued(InboxRecord),
}

/// Processes a Discord Gateway `INTERACTION_CREATE` dispatch payload (buttons
/// `component_type=2` and select menus `component_type=3`):
/// 1. Enforces strict channel, bot/self, and fail-closed owner/allowlist ACL.
/// 2. Immediately POSTs `{"type":6}` (`DEFERRED_UPDATE_MESSAGE`) to the interaction
///    callback endpoint so Discord does not time out.
/// 3. Appends `[Button: <custom_id>]` or `[Select: <custom_id>] <values>` to
///    `cfg.inbox_file` (`0600` + `FileLock`).
///
/// Never logs or includes the interaction `token` in errors or inbox records.
pub fn process_interaction_create<T: HttpTransport>(
    cfg: &Config,
    bot_token: &SecretToken,
    transport: &T,
    data: &JsonValue,
    bot_user_id: &str,
) -> Result<InteractionAction, DaemonError> {
    let Some(obj) = data.as_object() else {
        return Ok(InteractionAction::IgnoredUnsupported);
    };

    // 1. Strict channel filter.
    let expected_ch = cfg.channel_id.trim();
    let ev_ch = obj
        .get("channel_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if expected_ch.is_empty() || ev_ch != expected_ch {
        return Ok(InteractionAction::IgnoredChannel);
    }

    // 2. Anti-loop bot & self guard (`member.user` for guild, `user` for DM).
    let member_obj = obj.get("member").and_then(JsonValue::as_object);
    let user_obj = member_obj
        .and_then(|m| m.get("user"))
        .and_then(JsonValue::as_object)
        .or_else(|| obj.get("user").and_then(JsonValue::as_object));
    let is_bot = user_obj
        .and_then(|u| u.get("bot"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let user_id = user_obj
        .and_then(|u| u.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if user_id.is_empty()
        || is_bot
        || (!bot_user_id.trim().is_empty() && user_id == bot_user_id.trim())
    {
        return Ok(InteractionAction::IgnoredBot);
    }

    // 3. Fail-closed authorization guard.
    if !cfg.is_authorized_user(user_id) {
        return Ok(InteractionAction::IgnoredUnallowedUser);
    }

    // 4. Only handle interaction type 3 (MESSAGE_COMPONENT).
    let ix_type = obj.get("type").and_then(JsonValue::as_u64_exact).unwrap_or(0);
    if ix_type != 3 {
        return Ok(InteractionAction::IgnoredUnsupported);
    }

    let ix_id = obj
        .get("id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    let ix_id = validate_snowflake_id(ix_id)
        .map_err(|_| DaemonError::Gateway("invalid interaction id".into()))?;
    let ix_token = obj
        .get("token")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control() || c.is_whitespace()))
        .ok_or_else(|| DaemonError::Gateway("missing or invalid interaction token".into()))?;

    let ix_data = obj.get("data").and_then(JsonValue::as_object);
    let component_type = ix_data
        .and_then(|d| d.get("component_type"))
        .and_then(JsonValue::as_u64_exact)
        .unwrap_or(2);
    let custom_id = ix_data
        .and_then(|d| d.get("custom_id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if custom_id.is_empty() {
        return Ok(InteractionAction::IgnoredUnsupported);
    }

    let content = match component_type {
        2 => format!("[Button: {custom_id}]"),
        3 => {
            let values: Vec<String> = ix_data
                .and_then(|d| d.get("values"))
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
            if values.is_empty() {
                format!("[Select: {custom_id}]")
            } else {
                format!("[Select: {custom_id}] {}", values.join(", "))
            }
        }
        _ => return Ok(InteractionAction::IgnoredUnsupported),
    };

    // 5. Immediately ACK Discord with type 6 (DEFERRED_UPDATE_MESSAGE).
    // Never include `ix_token` in any error message.
    let cb_url = format!("{DISCORD_API_BASE}/interactions/{ix_id}/{ix_token}/callback");
    if let Err(err) = discord_post(transport, &cb_url, bot_token, "{\"type\":6}") {
        let safe_err = err.to_string().replace(ix_token, "[REDACTED]");
        return Err(DaemonError::Gateway(format!(
            "interaction callback failed: {}",
            redact_secrets(&safe_err)
        )));
    }

    // 6. Enqueue to inbox.jsonl (0600 + FileLock).
    let author = member_obj
        .and_then(|m| {
            m.get("nick")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            user_obj.and_then(|u| {
                u.get("global_name")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        u.get("username")
                            .and_then(JsonValue::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
            })
        })
        .unwrap_or("syuan")
        .to_string();

    let record = InboxRecord {
        id: format!("ix-{ix_id}"),
        ts: format!("{:.3}", now_unix_secs()),
        author,
        content,
        images: Vec::new(),
        audio: Vec::new(),
        files: Vec::new(),
    };
    append_inbox_record(&cfg.inbox_file, &record)?;
    Ok(InteractionAction::Enqueued(record))
}

fn ensure_private_parent(path: &Path) -> Result<(), DaemonError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        #[cfg(unix)]
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| DaemonError::Storage(format!("mkdir failed: {e}")))?;
        #[cfg(not(unix))]
        fs::create_dir_all(parent)
            .map_err(|e| DaemonError::Storage(format!("mkdir failed: {e}")))?;
    }
    Ok(())
}

/// Appends one single-line JSON record to `inbox.jsonl` (`0600`) under an exclusive `FileLock`
/// and calls `sync_data()` (`fsync`).
pub fn append_inbox_record(path: &Path, record: &InboxRecord) -> Result<(), DaemonError> {
    let _lock = FileLock::acquire(path)
        .map_err(|e| DaemonError::Storage(format!("inbox lock failed: {e}")))?;
    ensure_private_parent(path)?;
    let mut line = record.to_json();
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(path)
        .map_err(|e| DaemonError::Storage(format!("open inbox failed: {e}")))?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| DaemonError::Storage(format!("chmod inbox 0600 failed: {e}")))?;
    file.write_all(line.as_bytes())
        .map_err(|e| DaemonError::Storage(format!("write inbox failed: {e}")))?;
    file.flush()
        .map_err(|e| DaemonError::Storage(format!("flush inbox failed: {e}")))?;
    file.sync_data()
        .map_err(|e| DaemonError::Storage(format!("fsync inbox failed: {e}")))?;
    Ok(())
}

fn classify_attachment_filename(att: &BTreeMapRef<'_>) -> Option<(AttachmentKind, String)> {
    let filename = att
        .get("filename")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let ctype = att
        .get("content_type")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let lower = filename.to_ascii_lowercase();
    let kind = if ctype.starts_with("image/")
        || lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".gif")
    {
        AttachmentKind::Image
    } else if ctype.starts_with("audio/")
        || lower.ends_with(".ogg")
        || lower.ends_with(".mp3")
        || lower.ends_with(".wav")
        || lower.ends_with(".m4a")
        || lower.ends_with(".opus")
    {
        AttachmentKind::Audio
    } else {
        AttachmentKind::File
    };
    Some((kind, filename.to_string()))
}

type BTreeMapRef<'a> = std::collections::BTreeMap<String, JsonValue>;

#[derive(Clone, Copy)]
enum AttachmentKind {
    Image,
    Audio,
    File,
}

/// Filters a Discord Gateway `MESSAGE_CREATE` dispatch payload with strict channel check,
/// bot/webhook anti-loop guard, and fail-closed owner/allowlist ACL, enqueuing valid user
/// messages to `cfg.inbox_file` (`0600`) under `FileLock`.
pub fn process_message_create(
    cfg: &Config,
    data: &JsonValue,
    bot_user_id: &str,
) -> Result<MessageAction, DaemonError> {
    let Some(obj) = data.as_object() else {
        return Ok(MessageAction::IgnoredEmpty);
    };

    // 1. Strict channel filter.
    let expected_ch = cfg.channel_id.trim();
    let msg_ch = obj
        .get("channel_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if expected_ch.is_empty() || msg_ch != expected_ch {
        return Ok(MessageAction::IgnoredChannel);
    }

    // 2. Anti-loop webhook guard.
    if let Some(wh) = obj.get("webhook_id") {
        let is_webhook = match wh {
            JsonValue::Null => false,
            JsonValue::String(s) => !s.trim().is_empty(),
            _ => true,
        };
        if is_webhook {
            return Ok(MessageAction::IgnoredWebhook);
        }
    }

    // 3. Anti-loop bot & self-message guard.
    let author_obj = obj.get("author").and_then(JsonValue::as_object);
    let is_bot = author_obj
        .and_then(|a| a.get("bot"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let author_id = author_obj
        .and_then(|a| a.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if is_bot || (!bot_user_id.trim().is_empty() && author_id == bot_user_id.trim()) {
        return Ok(MessageAction::IgnoredBot);
    }

    // 4. Fail-closed authorization guard (matches chief-discord.py).
    if !cfg.is_authorized_user(author_id) {
        return Ok(MessageAction::IgnoredUnallowedUser);
    }

    // 5. Extract fields & attachments.
    let id = obj
        .get("id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let ts = obj
        .get("timestamp")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{:.3}", now_unix_secs()));
    let author = author_obj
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
        .unwrap_or("syuan")
        .to_string();
    let content = obj
        .get("content")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();

    let mut images = Vec::new();
    let mut audio = Vec::new();
    let mut files = Vec::new();
    let safe_id: String = id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if let Some(atts) = obj.get("attachments").and_then(JsonValue::as_array) {
        for (idx, att) in atts.iter().enumerate() {
            if let Some(att_obj) = att.as_object()
                && let Some((kind, name)) = classify_attachment_filename(att_obj)
            {
                let has_cdn_url = att_obj
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .is_some_and(is_allowed_discord_media_url);
                let recorded_name = if has_cdn_url && !safe_id.is_empty() {
                    format!("{safe_id}_{idx}_{}", sanitize_attachment_filename(&name))
                } else {
                    name
                };
                match kind {
                    AttachmentKind::Image => images.push(recorded_name),
                    AttachmentKind::Audio => audio.push(recorded_name),
                    AttachmentKind::File => files.push(recorded_name),
                }
            }
        }
    }

    if content.trim().is_empty() && images.is_empty() && audio.is_empty() && files.is_empty() {
        return Ok(MessageAction::IgnoredEmpty);
    }

    let record = InboxRecord {
        id,
        ts,
        author,
        content,
        images,
        audio,
        files,
    };
    append_inbox_record(&cfg.inbox_file, &record)?;
    Ok(MessageAction::Enqueued(record))
}

const SEEN_EMOJI_TEXT: &str = "👌";
const SEEN_EMOJI_THINKING: &str = "💭";
const SEEN_EMOJI_WORKING: &str = "⚙️";
const SEEN_EMOJI_WARN: &str = "⚠️";
const SEEN_EMOJI_IMAGE: &str = "🖼️";
const SEEN_EMOJI_AUDIO: &str = "🎧";
const SEEN_EMOJI_FILE: &str = "📎";
const PENDING_SEEN_MAX_AGE_S: f64 = 3600.0;
const PENDING_SEEN_MAX_ITEMS: usize = 12;
pub const STALE_THINKING_REACTION_TIMEOUT_S: f64 = 90.0;
pub const TYPING_REFRESH_INTERVAL_SECS: u64 = 7;
pub const TYPING_MAX_DURATION_SECS: u64 = 90;
pub const DEFAULT_SILENCE_GUARD_SECS: u64 = 12;
pub const SILENCE_NUDGE_COOLDOWN_S: f64 = 60.0;

static ACTIVE_MESSAGE_GEN: AtomicU64 = AtomicU64::new(0);

fn is_status_emoji(emoji: &str) -> bool {
    matches!(
        emoji,
        SEEN_EMOJI_THINKING | SEEN_EMOJI_WORKING | SEEN_EMOJI_WARN
    )
}

fn read_pending_seen_items(path: &Path, now_s: f64) -> Vec<(String, f64, String)> {
    let mut items: Vec<(String, f64, String)> = Vec::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return items;
    };
    let Ok(val) = crate::json::parse(&raw) else {
        return items;
    };
    let Some(obj) = val.as_object() else {
        return items;
    };
    let fallback_ts = obj
        .get("ts")
        .and_then(JsonValue::as_f64)
        .unwrap_or(now_s);
    let fallback_em = obj
        .get("emoji")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(SEEN_EMOJI_TEXT);
    if let Some(arr) = obj.get("items").and_then(JsonValue::as_array) {
        for it in arr {
            let Some(it_obj) = it.as_object() else {
                continue;
            };
            let id = it_obj
                .get("id")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            let its = it_obj
                .get("ts")
                .and_then(JsonValue::as_f64)
                .unwrap_or(fallback_ts);
            let iem = it_obj
                .get("emoji")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(SEEN_EMOJI_TEXT);
            if !id.is_empty() && (now_s - its) <= PENDING_SEEN_MAX_AGE_S {
                items.push((id.to_string(), safe_ts(its), iem.to_string()));
            }
        }
    } else if let Some(mids) = obj.get("message_ids").and_then(JsonValue::as_array) {
        if (now_s - fallback_ts) <= PENDING_SEEN_MAX_AGE_S {
            for m in mids {
                if let Some(s) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    items.push((s.to_string(), safe_ts(fallback_ts), fallback_em.to_string()));
                }
            }
        }
    } else if let Some(single) = obj
        .get("message_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && (now_s - fallback_ts) <= PENDING_SEEN_MAX_AGE_S
    {
        items.push((single.to_string(), safe_ts(fallback_ts), fallback_em.to_string()));
    }
    items
}

fn write_pending_seen_items(
    path: &Path,
    items: &[(String, f64, String)],
    now_s: f64,
) -> Result<(), DaemonError> {
    if items.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    let (last_id, _, last_em) = &items[items.len() - 1];
    let mut out = String::with_capacity(256);
    out.push_str("{\"message_id\":");
    push_json_str(&mut out, last_id);
    out.push_str(",\"message_ids\":[");
    for (idx, (id, _, _)) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, id);
    }
    out.push_str("],\"emoji\":");
    push_json_str(&mut out, last_em);
    out.push_str(",\"items\":[");
    for (idx, (id, its, iem)) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(&mut out, id);
        out.push_str(",\"ts\":");
        push_json_f64(&mut out, *its);
        out.push_str(",\"emoji\":");
        push_json_str(&mut out, iem);
        out.push('}');
    }
    out.push_str("],\"ts\":");
    push_json_f64(&mut out, now_s);
    out.push_str("}\n");
    write_atomic_private(path, out.as_bytes())
        .map_err(|e| DaemonError::Storage(format!("write pending-seen failed: {e}")))
}

/// Writes monotonic/epoch stop timestamp to `<data_dir>/typing-stop.ts` (`0600`)
/// so any active typing indicator exits cleanly without ghost typing.
pub fn write_typing_stop_signal(data_dir: &Path, now_ts: f64) {
    let path = data_dir.join("typing-stop.ts");
    let body = format!("{:.6}\n", safe_ts(now_ts));
    let _ = write_atomic_private(&path, body.as_bytes());
}

/// Reads `<data_dir>/typing-stop.ts` (returns `0.0` when missing or corrupt).
pub fn read_typing_stop_signal(data_dir: &Path) -> f64 {
    let path = data_dir.join("typing-stop.ts");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

/// Decides whether the daemon should emit a live Discord typing indicator.
/// Quiet wrap-ups (`好`, `ok`, `收到`, etc.) and test gateways skip typing.
pub fn should_auto_typing(
    record: &InboxRecord,
    is_test_gateway: bool,
    env_val: Option<&str>,
) -> bool {
    if record.files.is_empty()
        && record.images.is_empty()
        && record.audio.is_empty()
        && is_quiet_wrapup_message(&record.content)
    {
        return false;
    }
    match env_val.map(str::trim) {
        Some("0") | Some("false") | Some("FALSE") | Some("off") | Some("OFF") => false,
        Some("1") | Some("true") | Some("TRUE") | Some("on") | Some("ON") => true,
        _ => !is_test_gateway,
    }
}

/// Drives a self-healing typing refresh loop: fires immediately, then refreshes every
/// `interval_s` until `should_stop()` returns true or `max_duration_s` elapses.
pub fn run_typing_loop<F, S, W>(
    interval: Duration,
    max_duration: Duration,
    slice: Duration,
    mut fire_typing: F,
    mut should_stop: S,
    mut sleep_fn: W,
) -> usize
where
    F: FnMut(),
    S: FnMut() -> bool,
    W: FnMut(Duration),
{
    let mut fired = 0usize;
    let mut elapsed = Duration::ZERO;
    let mut next_fire = Duration::ZERO;
    let step = slice.max(Duration::from_millis(1));
    loop {
        if should_stop() {
            break;
        }
        if elapsed >= next_fire {
            fire_typing();
            fired = fired.saturating_add(1);
            next_fire = elapsed.saturating_add(interval.max(Duration::from_millis(1)));
        }
        if elapsed >= max_duration {
            break;
        }
        let rem_max = max_duration.saturating_sub(elapsed);
        let rem_fire = next_fire.saturating_sub(elapsed);
        let wait = step.min(rem_max).min(rem_fire).max(Duration::from_millis(1));
        sleep_fn(wait);
        elapsed = elapsed.saturating_add(wait);
    }
    fired
}

fn spawn_typing_indicator(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    record: &InboxRecord,
    is_test_gateway: bool,
    msg_gen: u64,
    arrival_ts: f64,
) {
    let env_val = std::env::var("PURE_DISCORD_AUTO_TYPING").ok();
    if !should_auto_typing(record, is_test_gateway, env_val.as_deref()) {
        return;
    }
    let cfg_clone = cfg.clone();
    let tok_clone = token.clone();
    let tr_clone = Arc::clone(transport);
    let _ = std::thread::Builder::new()
        .name("pure-typing".to_string())
        .spawn(move || {
            let interval = Duration::from_secs(TYPING_REFRESH_INTERVAL_SECS);
            let max_dur = Duration::from_secs(TYPING_MAX_DURATION_SECS);
            let slice = Duration::from_millis(500);
            run_typing_loop(
                interval,
                max_dur,
                slice,
                || {
                    let _ = trigger_typing_once(&cfg_clone, &tok_clone, &tr_clone);
                },
                || {
                    STOP_REQUESTED.load(Ordering::SeqCst)
                        || ACTIVE_MESSAGE_GEN.load(Ordering::SeqCst) != msg_gen
                        || read_typing_stop_signal(&cfg_clone.data_dir) >= arrival_ts
                },
                std::thread::sleep,
            );
        });
}

/// Parses `PURE_DISCORD_SILENCE_GUARD_SECS` (default `12`, `0` disables; disabled on
/// test gateways unless explicitly opted in).
pub fn parse_silence_guard_secs(is_test_gateway: bool, env_val: Option<&str>) -> Option<u64> {
    match env_val.map(str::trim) {
        Some("0") | Some("false") | Some("FALSE") | Some("off") | Some("OFF") => None,
        Some(raw) if !raw.is_empty() => raw.parse::<u64>().ok().and_then(|v| {
            if v == 0 { None } else { Some(v.clamp(1, 300)) }
        }),
        _ => {
            if is_test_gateway {
                None
            } else {
                Some(DEFAULT_SILENCE_GUARD_SECS)
            }
        }
    }
}

fn read_last_silence_nudge_ts(data_dir: &Path) -> f64 {
    let path = data_dir.join("last-silence-nudge.ts");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

fn write_last_silence_nudge_ts(data_dir: &Path, now_ts: f64) {
    let path = data_dir.join("last-silence-nudge.ts");
    let body = format!("{:.6}\n", safe_ts(now_ts));
    let _ = write_atomic_private(&path, body.as_bytes());
}

fn clean_live_reason(raw: &str) -> Option<String> {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("presence:")
        || matches!(
            low.as_str(),
            "settled"
                | "status:working"
                | "status:done"
                | "status:warn"
                | "status:idle"
                | "received"
                | "working"
                | "done"
                | "idle"
                | "ok"
        )
    {
        return None;
    }
    let redacted = redact_secrets(trimmed);
    let mut out = String::new();
    for ch in redacted.chars().take(60) {
        out.push(ch);
    }
    let final_s = out.trim().to_string();
    if final_s.is_empty() { None } else { Some(final_s) }
}

/// Composes 1 short natural Traditional Chinese status line referencing real live state.
/// Returns `None` when idle or when no meaningful live reason exists (never emits Siri filler).
pub fn compose_silence_nudge(snap: &pure_fsm::ChatSnapshot) -> Option<String> {
    let task_reason = snap
        .active_tasks
        .values()
        .max_by(|a, b| a.ts.total_cmp(&b.ts))
        .and_then(|t| clean_live_reason(&t.reason));
    let snap_reason = clean_live_reason(&snap.reason);

    match snap.state {
        ChatState::Working => {
            let reason = task_reason.or(snap_reason)?;
            Some(format!("還在跑「{reason}」，弄好馬上回你。"))
        }
        ChatState::NeedInput => {
            let reason = snap_reason.or(task_reason)?;
            Some(format!("先等你確認：{reason}"))
        }
        ChatState::Warn => {
            let reason = snap_reason.or(task_reason)?;
            Some(format!("剛撞到狀況（{reason}），正在查。"))
        }
        ChatState::Received => {
            let reason = task_reason.or(snap_reason)?;
            Some(format!("還在看「{reason}」，等我一下。"))
        }
        ChatState::Idle | ChatState::Done => {
            task_reason.map(|reason| format!("還在跑「{reason}」，弄好馬上回你。"))
        }
    }
}

/// Pure testable decision helper for the 12s real-state silence guard.
pub fn evaluate_silence_nudge(
    snap: &pure_fsm::ChatSnapshot,
    arrival_ts: f64,
    typing_stop_ts: f64,
    last_nudge_ts: f64,
    now_ts: f64,
    cooldown_s: f64,
) -> Option<String> {
    if typing_stop_ts >= arrival_ts {
        return None;
    }
    if last_nudge_ts > 0.0 && (now_ts - last_nudge_ts) < cooldown_s {
        return None;
    }
    compose_silence_nudge(snap)
}

fn spawn_silence_guard(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    record: &InboxRecord,
    is_test_gateway: bool,
    msg_gen: u64,
    arrival_ts: f64,
) {
    let env_val = std::env::var("PURE_DISCORD_SILENCE_GUARD_SECS").ok();
    let Some(guard_secs) = parse_silence_guard_secs(is_test_gateway, env_val.as_deref()) else {
        return;
    };
    if record.files.is_empty()
        && record.images.is_empty()
        && record.audio.is_empty()
        && is_quiet_wrapup_message(&record.content)
    {
        return;
    }
    let msg_id = record.id.trim().to_string();
    if msg_id.is_empty() {
        return;
    }
    let cfg_clone = cfg.clone();
    let tok_clone = token.clone();
    let tr_clone = Arc::clone(transport);
    let _ = std::thread::Builder::new()
        .name("pure-silence-guard".to_string())
        .spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(guard_secs);
            while Instant::now() < deadline {
                if STOP_REQUESTED.load(Ordering::SeqCst)
                    || ACTIVE_MESSAGE_GEN.load(Ordering::SeqCst) != msg_gen
                    || read_typing_stop_signal(&cfg_clone.data_dir) >= arrival_ts
                {
                    return;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(rem.min(Duration::from_millis(500)));
            }
            if STOP_REQUESTED.load(Ordering::SeqCst)
                || ACTIVE_MESSAGE_GEN.load(Ordering::SeqCst) != msg_gen
            {
                return;
            }
            let now_ts = now_unix_secs();
            let stop_ts = read_typing_stop_signal(&cfg_clone.data_dir);
            let last_nudge = read_last_silence_nudge_ts(&cfg_clone.data_dir);
            let snap = read_snapshot_or_default(&cfg_clone.state_snapshot_file);
            let Some(nudge) = evaluate_silence_nudge(
                &snap,
                arrival_ts,
                stop_ts,
                last_nudge,
                now_ts,
                SILENCE_NUDGE_COOLDOWN_S,
            ) else {
                return;
            };
            let Ok(channel_id) = validate_snowflake_id(&cfg_clone.channel_id) else {
                return;
            };
            let Ok(payload) = build_send_payload(&nudge, Some(&msg_id)) else {
                return;
            };
            let url = format!("{DISCORD_API_BASE}/channels/{channel_id}/messages");
            // Persist cooldown before sending? Only persist on success so transient failures can retry next message.
            if discord_post(&tr_clone, &url, &tok_clone, &payload).is_ok() {
                write_last_silence_nudge_ts(&cfg_clone.data_dir, now_ts);
            }
        });
}

/// Swaps active 3-stage status reactions (`💭`, `⚙️`, `⚠️`) in `pending-seen.json`
/// natively in Rust (`working` -> `⚙️`, `warn` -> `⚠️`, `done` -> `👌`).
pub fn update_pending_seen_status<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    status: &str,
    now_ts: f64,
) -> Result<usize, DaemonError> {
    let target_em = match status.trim().to_ascii_lowercase().as_str() {
        "working" | "work" => SEEN_EMOJI_WORKING,
        "warn" | "warning" => SEEN_EMOJI_WARN,
        "done" | "ok" | "idle" => SEEN_EMOJI_TEXT,
        other => {
            return Err(DaemonError::Config(format!(
                "invalid status reaction '{other}' (expected working|warn|done)"
            )));
        }
    };
    let is_done = target_em == SEEN_EMOJI_TEXT;
    if is_done {
        write_typing_stop_signal(&cfg.data_dir, now_ts);
    }
    let path = cfg.data_dir.join("pending-seen.json");
    if !path.exists() {
        return Ok(0);
    }
    let _lock = FileLock::acquire(&path)
        .map_err(|e| DaemonError::Storage(format!("pending-seen lock failed: {e}")))?;
    let now_s = safe_ts(now_ts);
    let mut items = read_pending_seen_items(&path, now_s);
    if items.is_empty() {
        let _ = fs::remove_file(&path);
        return Ok(0);
    }

    let mut updated = 0usize;
    if is_done {
        // Only clear transient status emojis (`💭`/`⚙️`/`⚠️`); leave semantic intake mood
        // emojis and media receipt emojis intact so messages never go blank after reply.
        for (mid, _, old_em) in &items {
            if is_status_emoji(old_em) {
                let _ = delete_reaction(cfg, token, transport, mid, old_em);
                updated = updated.saturating_add(1);
            }
        }
        let _ = fs::remove_file(&path);
    } else {
        for (mid, _, old_em) in &mut items {
            if is_status_emoji(old_em) && old_em != target_em {
                let _ = delete_reaction(cfg, token, transport, mid, old_em);
                let _ = send_reactions(
                    cfg,
                    token,
                    transport,
                    mid,
                    &[target_em.to_string()],
                    0,
                );
                *old_em = target_em.to_string();
                updated = updated.saturating_add(1);
            }
        }
        write_pending_seen_items(&path, &items, now_s)?;
    }
    Ok(updated)
}

/// Clears pending status reactions for a single explicitly-reacted message so later
/// `send` calls do not stamp or overwrite Chief's intentional reaction on it.
pub fn clear_pending_seen_for_message<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    msg_id: &str,
    now_ts: f64,
) -> Result<bool, DaemonError> {
    let target = msg_id.trim();
    if target.is_empty() {
        return Ok(false);
    }
    let path = cfg.data_dir.join("pending-seen.json");
    if !path.exists() {
        return Ok(false);
    }
    let _lock = FileLock::acquire(&path)
        .map_err(|e| DaemonError::Storage(format!("pending-seen lock failed: {e}")))?;
    let now_s = safe_ts(now_ts);
    let items = read_pending_seen_items(&path, now_s);
    if items.is_empty() {
        let _ = fs::remove_file(&path);
        return Ok(false);
    }

    let mut removed = Vec::new();
    let mut kept = Vec::new();
    for item in items {
        if item.0 == target {
            removed.push(item);
        } else {
            kept.push(item);
        }
    }
    if removed.is_empty() {
        return Ok(false);
    }

    for (mid, _, old_em) in &removed {
        if is_status_emoji(old_em) {
            let _ = delete_reaction(cfg, token, transport, mid, old_em);
        }
    }
    if kept.is_empty() {
        let _ = fs::remove_file(&path);
    } else {
        write_pending_seen_items(&path, &kept, now_s)?;
    }
    Ok(true)
}

/// Auto-clears stale pending `💭` reactions when state is `Idle` or `Done`
/// past `timeout_s` (parity with `chief-discord.py` commit `f01fce6`, without stamping `👌`).
pub fn reconcile_stale_thinking_reaction<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    snap_state: ChatState,
    now_ts: f64,
    timeout_s: f64,
) -> bool {
    if !matches!(snap_state, ChatState::Idle | ChatState::Done) {
        return false;
    }
    let path = cfg.data_dir.join("pending-seen.json");
    if !path.is_file() {
        return false;
    }
    let now_s = safe_ts(now_ts);
    let items = read_pending_seen_items(&path, now_s);
    let thinking: Vec<&(String, f64, String)> = items
        .iter()
        .filter(|(_, _, em)| em == SEEN_EMOJI_THINKING)
        .collect();
    if thinking.is_empty() {
        return false;
    }
    if thinking.iter().any(|(_, ts, _)| (now_s - *ts) < timeout_s) {
        return false;
    }
    update_pending_seen_status(cfg, token, transport, "done", now_s)
        .map(|n| n > 0)
        .unwrap_or(false)
}

/// Exact parity with `chief-discord.py`'s `is_quiet_wrapup_message()`.
pub fn is_quiet_wrapup_message(text: &str) -> bool {
    const QUIET_WRAPUP: &[&str] = &[
        "好",
        "好的",
        "可以",
        "對",
        "很棒",
        "很好",
        "ok",
        "收到",
        "了解",
        "就這樣吧",
        "就這樣",
        "沒事",
        "沒事了",
        "算了",
        "停",
        "停下來",
        "效果我很滿意",
    ];
    let trimmed = text.trim().trim_end_matches(|c: char| {
        matches!(
            c,
            ' ' | '\t' | '\r' | '\n' | '.' | '。' | '!' | '！' | '~' | '～' | ',' | '，' | '…' | '、'
        )
    });
    let cleaned = trimmed.trim();
    if cleaned.is_empty() {
        return false;
    }
    let low = cleaned.to_ascii_lowercase();
    QUIET_WRAPUP.iter().any(|w| low == *w)
}

const INTAKE_QUIET_POOL: &[&str] = &["👌", "🫡", "👍", "🤝", "✌️", "✅", "🙌"];
const INTAKE_BUG_POOL: &[&str] = &["🔧", "🫣", "😅"];
const INTAKE_ACTION_POOL: &[&str] = &["⚡", "🎯", "💪"];
const INTAKE_PRAISE_POOL: &[&str] = &["✨", "🙌", "😎", "🥳", "🫶", "💯"];
const INTAKE_CASUAL_POOL: &[&str] = &["👀", "🫡", "🤝", "✌️", "👍", "🙂", "😄", "💯"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntakeKind {
    Audio,
    Image,
    File,
    Thinking,
    Bug,
    Action,
    Praise,
    QuietAck,
    Casual,
}

/// Semantic intake classifier: reserves `💭` strictly for genuine thinking/analysis/questions.
pub fn classify_intake_kind(record: &InboxRecord) -> IntakeKind {
    if !record.audio.is_empty() {
        return IntakeKind::Audio;
    }
    if !record.images.is_empty() {
        return IntakeKind::Image;
    }
    if !record.files.is_empty() {
        return IntakeKind::File;
    }
    let text = record.content.trim();
    let low = text.to_ascii_lowercase();

    if ["喜歡", "很棒", "棒", "讚", "厲害", "很好", "滿意", "對對對"]
        .iter()
        .any(|k| text.contains(k))
    {
        return IntakeKind::Praise;
    }
    if is_quiet_wrapup_message(text) {
        return IntakeKind::QuietAck;
    }
    if ["怎麼", "為啥", "設計", "架構", "分析", "研究", "?", "？"]
        .iter()
        .any(|k| text.contains(k))
    {
        return IntakeKind::Thinking;
    }
    if ["壞了", "bug", "卡", "慢", "錯", "失敗", "又"]
        .iter()
        .any(|k| low.contains(k) || text.contains(k))
    {
        return IntakeKind::Bug;
    }
    if ["去做", "快", "加快", "優化", "修", "改", "寫", "推", "rust"]
        .iter()
        .any(|k| low.contains(k) || text.contains(k))
    {
        return IntakeKind::Action;
    }
    IntakeKind::Casual
}

/// Deterministic primary emoji for each semantic intake category.
pub fn select_seen_emoji(record: &InboxRecord) -> &'static str {
    match classify_intake_kind(record) {
        IntakeKind::Audio => SEEN_EMOJI_AUDIO,
        IntakeKind::Image => SEEN_EMOJI_IMAGE,
        IntakeKind::File => SEEN_EMOJI_FILE,
        IntakeKind::Thinking => SEEN_EMOJI_THINKING,
        IntakeKind::Bug => INTAKE_BUG_POOL[0],
        IntakeKind::Action => INTAKE_ACTION_POOL[0],
        IntakeKind::Praise => INTAKE_PRAISE_POOL[0],
        IntakeKind::QuietAck => INTAKE_QUIET_POOL[0],
        IntakeKind::Casual => INTAKE_CASUAL_POOL[0],
    }
}

/// Rotates semantic intake emojis via `reaction-state.json` rolling `_recent` buffer
/// so consecutive messages never spam the same emoji.
pub fn pick_intake_emoji(record: &InboxRecord, data_dir: &Path, seed: usize) -> &'static str {
    match classify_intake_kind(record) {
        IntakeKind::Audio => SEEN_EMOJI_AUDIO,
        IntakeKind::Image => SEEN_EMOJI_IMAGE,
        IntakeKind::File => SEEN_EMOJI_FILE,
        IntakeKind::Thinking => SEEN_EMOJI_THINKING,
        IntakeKind::Bug => pick_from_pool_persisted(data_dir, "_intake_bug", INTAKE_BUG_POOL, seed),
        IntakeKind::Action => {
            pick_from_pool_persisted(data_dir, "_intake_action", INTAKE_ACTION_POOL, seed)
        }
        IntakeKind::Praise => {
            pick_from_pool_persisted(data_dir, "_intake_praise", INTAKE_PRAISE_POOL, seed)
        }
        IntakeKind::QuietAck => {
            pick_from_pool_persisted(data_dir, "_intake_quiet", INTAKE_QUIET_POOL, seed)
        }
        IntakeKind::Casual => {
            pick_from_pool_persisted(data_dir, "_intake_casual", INTAKE_CASUAL_POOL, seed)
        }
    }
}

/// Persists `pending-seen.json` (`0600` + `FileLock`) using the exact schema read by
/// `chief-discord.py` (`status working|warn|done` and `send` auto-transition `💭 -> ⚙️/⚠️ -> 👌`).
pub fn save_pending_seen(
    path: &Path,
    msg_id: &str,
    emoji: &str,
    now_ts: f64,
) -> Result<(), DaemonError> {
    let mid = msg_id.trim();
    if mid.is_empty() {
        return Ok(());
    }
    let em = if emoji.trim().is_empty() {
        SEEN_EMOJI_TEXT
    } else {
        emoji.trim()
    };
    let _lock = FileLock::acquire(path)
        .map_err(|e| DaemonError::Storage(format!("pending-seen lock failed: {e}")))?;

    let now_s = safe_ts(now_ts);
    let mut items: Vec<(String, f64, String)> = Vec::new();
    if let Ok(raw) = fs::read_to_string(path)
        && let Ok(val) = crate::json::parse(&raw)
        && let Some(obj) = val.as_object()
    {
        let fallback_ts = obj
            .get("ts")
            .and_then(JsonValue::as_f64)
            .unwrap_or(now_s);
        let fallback_em = obj
            .get("emoji")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(SEEN_EMOJI_TEXT);
        if let Some(arr) = obj.get("items").and_then(JsonValue::as_array) {
            for it in arr {
                let Some(it_obj) = it.as_object() else {
                    continue;
                };
                let id = it_obj
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let its = it_obj
                    .get("ts")
                    .and_then(JsonValue::as_f64)
                    .unwrap_or(fallback_ts);
                let iem = it_obj
                    .get("emoji")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(SEEN_EMOJI_TEXT);
                if !id.is_empty() && (now_s - its) <= PENDING_SEEN_MAX_AGE_S {
                    items.push((id.to_string(), safe_ts(its), iem.to_string()));
                }
            }
        } else if let Some(mids) = obj.get("message_ids").and_then(JsonValue::as_array) {
            if (now_s - fallback_ts) <= PENDING_SEEN_MAX_AGE_S {
                for m in mids {
                    if let Some(s) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        items.push((s.to_string(), safe_ts(fallback_ts), fallback_em.to_string()));
                    }
                }
            }
        } else if let Some(single) = obj
            .get("message_id")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && (now_s - fallback_ts) <= PENDING_SEEN_MAX_AGE_S
        {
            items.push((single.to_string(), safe_ts(fallback_ts), fallback_em.to_string()));
        }
    }

    items.retain(|(id, _, _)| id != mid);
    items.push((mid.to_string(), now_s, em.to_string()));
    if items.len() > PENDING_SEEN_MAX_ITEMS {
        let drop_n = items.len() - PENDING_SEEN_MAX_ITEMS;
        items.drain(0..drop_n);
    }

    let mut out = String::with_capacity(256);
    out.push_str("{\"message_id\":");
    push_json_str(&mut out, mid);
    out.push_str(",\"message_ids\":[");
    for (idx, (id, _, _)) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, id);
    }
    out.push_str("],\"emoji\":");
    push_json_str(&mut out, em);
    out.push_str(",\"items\":[");
    for (idx, (id, its, iem)) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(&mut out, id);
        out.push_str(",\"ts\":");
        push_json_f64(&mut out, *its);
        out.push_str(",\"emoji\":");
        push_json_str(&mut out, iem);
        out.push('}');
    }
    out.push_str("],\"ts\":");
    push_json_f64(&mut out, now_s);
    out.push_str("}\n");

    write_atomic_private(path, out.as_bytes())
        .map_err(|e| DaemonError::Storage(format!("write pending-seen failed: {e}")))?;
    Ok(())
}

/// Enables the original 3-stage receipt reaction (`💭` / `🖼️` / `🎧` / `👌`) in production
/// by default; disabled on test gateway overrides unless `PURE_DISCORD_AUTO_REACT=1`.
pub fn should_auto_react(is_test_gateway: bool, env_val: Option<&str>) -> bool {
    match env_val.map(str::trim) {
        Some("0") | Some("false") | Some("FALSE") | Some("off") | Some("OFF") => false,
        Some("1") | Some("true") | Some("TRUE") | Some("on") | Some("ON") => true,
        _ => !is_test_gateway,
    }
}

/// Verified Discord attachment queued for background download into `<data_dir>/media/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAttachment {
    pub url: String,
    pub saved_name: String,
}

const MAX_ATTACHMENT_BYTES: &str = "26214400";

/// Allowlist strictly scoped to Discord's HTTPS CDN hosts (no userinfo, no control chars, no plain HTTP).
pub fn is_allowed_discord_media_url(raw: &str) -> bool {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let url = raw.trim();
    if url.is_empty() {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    host == "cdn.discordapp.com" || host == "media.discordapp.net"
}

/// Strips path separators, traversal markers, and unsafe chars while preserving extension.
pub fn sanitize_attachment_filename(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .replace("..", "_");
    let mut cleaned = String::new();
    for ch in base.chars() {
        if ch.is_control() {
            continue;
        }
        if ch.is_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }
    let trimmed = cleaned.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        return "attachment.bin".to_string();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len() + ch.len_utf8() > 100 {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "attachment.bin".to_string()
    } else {
        out
    }
}

/// Extracts safe, downloadable Discord CDN attachments using the existing
/// `{msg_id}_{idx}_{safe_name}` convention in `media/`.
pub fn extract_pending_attachments(data: &JsonValue, msg_id: &str) -> Vec<PendingAttachment> {
    let Some(obj) = data.as_object() else {
        return Vec::new();
    };
    let Some(atts) = obj.get("attachments").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let safe_id: String = msg_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if safe_id.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, att) in atts.iter().enumerate() {
        let Some(att_obj) = att.as_object() else {
            continue;
        };
        let Some(url) = att_obj.get("url").and_then(JsonValue::as_str) else {
            continue;
        };
        if !is_allowed_discord_media_url(url) {
            continue;
        }
        let raw_name = att_obj
            .get("filename")
            .and_then(JsonValue::as_str)
            .unwrap_or("attachment.bin");
        let safe_name = sanitize_attachment_filename(raw_name);
        out.push(PendingAttachment {
            url: url.trim().to_string(),
            saved_name: format!("{safe_id}_{idx}_{safe_name}"),
        });
    }
    out
}

/// Enables background attachment download in production by default; disabled on
/// test gateway overrides unless `PURE_DISCORD_AUTO_DOWNLOAD=1`.
pub fn should_auto_download(is_test_gateway: bool, env_val: Option<&str>) -> bool {
    match env_val.map(str::trim) {
        Some("0") | Some("false") | Some("FALSE") | Some("off") | Some("OFF") => false,
        Some("1") | Some("true") | Some("TRUE") | Some("on") | Some("ON") => true,
        _ => !is_test_gateway,
    }
}

/// Returns true if the sanitized attachment filename has a supported audio extension.
pub fn is_audio_attachment_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        ".ogg", ".opus", ".mp3", ".m4a", ".wav", ".webm", ".aac", ".flac",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn spawn_audio_sidecar_stt(audio_path: std::path::PathBuf) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let py_bin = std::path::PathBuf::from(home).join(".local/share/whisper-venv/bin/python");
    if !py_bin.is_file() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("pure-voice-stt".to_string())
        .spawn(move || {
            let txt_path = audio_path.with_file_name(format!(
                "{}.txt",
                audio_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("audio")
            ));
            if txt_path.exists() {
                return;
            }
            let script = "import sys; from faster_whisper import WhisperModel; m = WhisperModel('small', device='cpu', compute_type='int8'); segs, _ = m.transcribe(sys.argv[1], language='zh'); print(''.join(s.text for s in segs).strip())";
            let Ok(out) = std::process::Command::new(&py_bin)
                .args(["-c", script])
                .arg(&audio_path)
                .output()
            else {
                return;
            };
            if !out.status.success() {
                return;
            }
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                let _ = write_atomic_private(&txt_path, format!("{text}\n").as_bytes());
            }
        });
}

fn spawn_attachment_downloads(cfg: &Config, data: &JsonValue, msg_id: &str, is_test_gateway: bool) {
    let env_val = std::env::var("PURE_DISCORD_AUTO_DOWNLOAD").ok();
    if !should_auto_download(is_test_gateway, env_val.as_deref()) {
        return;
    }
    let items = extract_pending_attachments(data, msg_id);
    if items.is_empty() {
        return;
    }
    let media_dir = cfg.data_dir.join("media");
    let _ = std::thread::Builder::new()
        .name("pure-media-dl".to_string())
        .spawn(move || {
            #[cfg(unix)]
            let dir_res = DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&media_dir);
            #[cfg(not(unix))]
            let dir_res = fs::create_dir_all(&media_dir);
            if dir_res.is_err() {
                return;
            }
            for item in items {
                let final_path = media_dir.join(&item.saved_name);
                if final_path.exists() {
                    continue;
                }
                let tmp_path = media_dir.join(format!(".{}.part", item.saved_name));
                let status = std::process::Command::new("curl")
                    .args([
                        "-q",
                        "-fsSL",
                        "--proto",
                        "=https",
                        "--max-time",
                        "30",
                        "--max-filesize",
                        MAX_ATTACHMENT_BYTES,
                        "-o",
                    ])
                    .arg(&tmp_path)
                    .arg("--")
                    .arg(&item.url)
                    .status();
                let ok = status.map(|s| s.success()).unwrap_or(false);
                if !ok {
                    let _ = fs::remove_file(&tmp_path);
                    continue;
                }
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
                }
                if fs::rename(&tmp_path, &final_path).is_err() {
                    let _ = fs::remove_file(&tmp_path);
                    continue;
                }
                if is_audio_attachment_name(&item.saved_name) {
                    spawn_audio_sidecar_stt(final_path);
                }
            }
        });
}

fn spawn_instant_auto_react(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    record: &InboxRecord,
    is_test_gateway: bool,
    msg_gen: u64,
) {
    let env_val = std::env::var("PURE_DISCORD_AUTO_REACT").ok();
    if !should_auto_react(is_test_gateway, env_val.as_deref()) {
        return;
    }
    let msg_id = record.id.trim().to_string();
    if msg_id.is_empty() {
        return;
    }
    let emoji = pick_intake_emoji(record, &cfg.data_dir, msg_gen as usize);
    let pending_path = cfg.data_dir.join("pending-seen.json");
    let _ = save_pending_seen(&pending_path, &msg_id, emoji, now_unix_secs());
    let cfg_clone = cfg.clone();
    let tok_clone = token.clone();
    let tr_clone = Arc::clone(transport);
    let emoji_owned = emoji.to_string();
    let _ = std::thread::Builder::new()
        .name("pure-seen-put".to_string())
        .spawn(move || {
            let _ = send_reactions(&cfg_clone, &tok_clone, &tr_clone, &msg_id, &[emoji_owned], 0);
        });
}

/// Telemetry persisted atomically to `health.json` (`0600`, zero secrets).
/// Schema matches `chief-discord.py`'s `evaluate_health()`.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthTelemetry {
    pub pid: u32,
    pub started_ts: f64,
    pub updated_ts: f64,
    pub state: String,
    pub bot_username: String,
    pub bot_user_id: String,
    pub seq: Option<u64>,
    pub session_active: bool,
    pub heartbeat_interval_s: Option<f64>,
    pub heartbeat_ms: Option<u64>,
    pub last_hb_sent_ts: Option<f64>,
    pub last_ack_ts: Option<f64>,
    pub missed_acks: u32,
    pub reconnects: u64,
    pub messages_in: u64,
    pub last_event_ts: Option<f64>,
    pub last_error: String,
}

impl HealthTelemetry {
    pub fn new(started_ts: f64) -> Self {
        let ts = safe_ts(started_ts);
        Self {
            pid: std::process::id(),
            started_ts: ts,
            updated_ts: ts,
            state: "CONNECTING".to_string(),
            bot_username: String::new(),
            bot_user_id: String::new(),
            seq: None,
            session_active: false,
            heartbeat_interval_s: None,
            heartbeat_ms: None,
            last_hb_sent_ts: None,
            last_ack_ts: None,
            missed_acks: 0,
            reconnects: 0,
            messages_in: 0,
            last_event_ts: None,
            last_error: String::new(),
        }
    }

    pub fn sync_from_runtime(
        &mut self,
        session: &GatewaySession,
        hb: &HeartbeatTracker,
        now_ts: f64,
    ) {
        self.updated_ts = safe_ts(now_ts);
        self.bot_username = session.bot_username.clone();
        self.bot_user_id = session.bot_user_id.clone();
        self.seq = session.last_seq;
        self.session_active = session.session_id.is_some();
        self.heartbeat_interval_s = Some(hb.interval_s);
        self.heartbeat_ms = hb.heartbeat_ms;
        self.last_hb_sent_ts = hb.sent_ts;
        self.last_ack_ts = hb.ack_ts;
        self.missed_acks = hb.missed_acks;
        self.reconnects = session.reconnects;
    }

    pub fn set_error(&mut self, raw_error: &str) {
        self.last_error = redact_secrets(raw_error)
            .chars()
            .take(HEALTH_ERROR_MAX_CHARS)
            .collect();
    }

    pub fn to_json(&self) -> String {
        let safe_err: String = redact_secrets(&self.last_error)
            .chars()
            .take(HEALTH_ERROR_MAX_CHARS)
            .collect();
        let mut out = String::with_capacity(384);
        out.push_str("{\"pid\":");
        out.push_str(&self.pid.to_string());
        out.push_str(",\"started_ts\":");
        push_json_f64(&mut out, self.started_ts);
        out.push_str(",\"updated_ts\":");
        push_json_f64(&mut out, self.updated_ts);
        out.push_str(",\"state\":");
        push_json_str(&mut out, &self.state);
        out.push_str(",\"bot_username\":");
        push_json_str(&mut out, &self.bot_username);
        out.push_str(",\"bot_user_id\":");
        push_json_str(&mut out, &self.bot_user_id);
        out.push_str(",\"seq\":");
        match self.seq {
            Some(s) => out.push_str(&s.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"session_active\":");
        out.push_str(if self.session_active { "true" } else { "false" });
        out.push_str(",\"heartbeat_interval_s\":");
        match self.heartbeat_interval_s {
            Some(iv) => push_json_f64(&mut out, iv),
            None => out.push_str("null"),
        }
        out.push_str(",\"heartbeat_ms\":");
        match self.heartbeat_ms {
            Some(ms) => out.push_str(&ms.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"last_hb_sent_ts\":");
        match self.last_hb_sent_ts {
            Some(ts) => push_json_f64(&mut out, ts),
            None => out.push_str("null"),
        }
        out.push_str(",\"last_ack_ts\":");
        match self.last_ack_ts {
            Some(ts) => push_json_f64(&mut out, ts),
            None => out.push_str("null"),
        }
        out.push_str(",\"missed_acks\":");
        out.push_str(&self.missed_acks.to_string());
        out.push_str(",\"reconnects\":");
        out.push_str(&self.reconnects.to_string());
        out.push_str(",\"messages_in\":");
        out.push_str(&self.messages_in.to_string());
        out.push_str(",\"last_event_ts\":");
        match self.last_event_ts {
            Some(ts) => push_json_f64(&mut out, ts),
            None => out.push_str("null"),
        }
        out.push_str(",\"last_error\":");
        push_json_str(&mut out, &safe_err);
        out.push('}');
        out
    }
}

pub const HEALTH_ACK_MAX_AGE_S: f64 = 90.0;
pub const HEALTH_INBOX_MAX_LAG_S: f64 = 180.0;

#[derive(Debug, Clone, PartialEq)]
pub struct InboxStats {
    pub exists: bool,
    pub size_bytes: u64,
    pub cursor_offset: u64,
    pub total_lines: u64,
    pub unread_count: u64,
    pub oldest_unread_age_s: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HealthReport {
    pub ok: bool,
    pub reasons: Vec<String>,
    pub service: String,
    pub state: String,
    pub pid: Option<u32>,
    pub pid_alive: bool,
    pub uptime_s: Option<f64>,
    pub heartbeat_ms: Option<u64>,
    pub ack_age_s: Option<f64>,
    pub missed_acks: u32,
    pub reconnects: u64,
    pub seq: Option<u64>,
    pub session_active: bool,
    pub inbox: InboxStats,
    pub health_file: String,
}

impl HealthReport {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("{\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"status\":");
        push_json_str(&mut out, if self.ok { "PASS" } else { "FAIL" });
        out.push_str(",\"reasons\":[");
        for (i, r) in self.reasons.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, r);
        }
        out.push_str("],\"service\":");
        push_json_str(&mut out, &self.service);
        out.push_str(",\"state\":");
        push_json_str(&mut out, &self.state);
        out.push_str(",\"pid\":");
        match self.pid {
            Some(p) => out.push_str(&p.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"pid_alive\":");
        out.push_str(if self.pid_alive { "true" } else { "false" });
        out.push_str(",\"uptime_s\":");
        match self.uptime_s {
            Some(v) => push_json_f64(&mut out, (v * 10.0).round() / 10.0),
            None => out.push_str("null"),
        }
        out.push_str(",\"heartbeat_ms\":");
        match self.heartbeat_ms {
            Some(v) => out.push_str(&v.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"ack_age_s\":");
        match self.ack_age_s {
            Some(v) => push_json_f64(&mut out, (v * 10.0).round() / 10.0),
            None => out.push_str("null"),
        }
        out.push_str(&format!(
            ",\"missed_acks\":{},\"reconnects\":{},\"seq\":",
            self.missed_acks, self.reconnects
        ));
        match self.seq {
            Some(v) => out.push_str(&v.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"session_active\":");
        out.push_str(if self.session_active { "true" } else { "false" });
        out.push_str(&format!(
            ",\"inbox\":{{\"exists\":{},\"size_bytes\":{},\"cursor_offset\":{},\"total_lines\":{},\"unread_count\":{},\"oldest_unread_age_s\":",
            if self.inbox.exists { "true" } else { "false" },
            self.inbox.size_bytes,
            self.inbox.cursor_offset,
            self.inbox.total_lines,
            self.inbox.unread_count,
        ));
        push_json_f64(&mut out, (self.inbox.oldest_unread_age_s * 10.0).round() / 10.0);
        out.push_str("},\"health_file\":");
        push_json_str(&mut out, &self.health_file);
        out.push('}');
        out
    }

    pub fn format_human(&self) -> String {
        let status = if self.ok { "PASS" } else { "FAIL" };
        let pid_s = self.pid.map_or_else(|| "None".to_string(), |p| p.to_string());
        let hb_s = self
            .heartbeat_ms
            .map_or_else(|| "n/a".to_string(), |v| format!("{v}ms"));
        let ack_s = self
            .ack_age_s
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.0}s"));
        let up_s = self
            .uptime_s
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.0}s"));
        let mut out = format!(
            "[{status}] service={} state={} pid={pid_s} uptime={up_s} hb={hb_s} ack_age={ack_s} missed={} reconnects={} unread={} (lag={:.0}s)\n",
            self.service,
            self.state,
            self.missed_acks,
            self.reconnects,
            self.inbox.unread_count,
            self.inbox.oldest_unread_age_s
        );
        for r in &self.reasons {
            out.push_str(&format!("  - {r}\n"));
        }
        out
    }
}

/// Converts a Gregorian calendar date to days since Unix epoch (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let yr = if m <= 2 { y - 1 } else { y };
    let era = if yr >= 0 { yr } else { yr - 399 } / 400;
    let yoe = (yr - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parses an ISO-8601 / RFC-3339 timestamp (or numeric epoch string) into Unix seconds.
pub fn parse_iso8601_to_epoch(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = s.parse::<f64>()
        && v.is_finite()
    {
        return Some(v);
    }
    let sep = s.find(['T', 't', ' '])?;
    let (date_part, rest) = s.split_at(sep);
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: u32 = d_it.next()?.parse().ok()?;
    let day: u32 = d_it.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || d_it.next().is_some() {
        return None;
    }
    let time_tz = &rest[1..];
    let (time_part, tz_offset_s) = if let Some(t) = time_tz.strip_suffix(['Z', 'z']) {
        (t, 0i64)
    } else if let Some(pos) = time_tz.rfind(['+', '-']) {
        let sign = if &time_tz[pos..pos + 1] == "-" { -1i64 } else { 1i64 };
        let tz = &time_tz[pos + 1..];
        let mut t_it = tz.split(':');
        let th: i64 = t_it.next()?.parse().ok()?;
        let tm: i64 = t_it.next().unwrap_or("0").parse().ok()?;
        (&time_tz[..pos], sign * (th * 3600 + tm * 60))
    } else {
        (time_tz, 0i64)
    };
    let (hms, frac_s) = match time_part.split_once('.') {
        Some((main, frac)) => {
            let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
            let f = if digits.is_empty() {
                0.0
            } else {
                format!("0.{digits}").parse::<f64>().unwrap_or(0.0)
            };
            (main, f)
        }
        None => (time_part, 0.0),
    };
    let mut h_it = hms.split(':');
    let hour: i64 = h_it.next()?.parse().ok()?;
    let min: i64 = h_it.next()?.parse().ok()?;
    let sec: i64 = h_it.next().unwrap_or("0").parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_s;
    Some((secs as f64) + frac_s)
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let proc_dir = format!("/proc/{pid}");
    if Path::new(&proc_dir).exists() {
        return true;
    }
    // Fallback via kill(pid, 0) for non-/proc Unix hosts (macOS).
    unsafe extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }
    // SAFETY: signal 0 only checks process existence without sending a signal.
    unsafe { kill(pid as c_int, 0) == 0 }
}

#[cfg(not(unix))]
pub fn is_pid_alive(pid: u32) -> bool {
    pid > 0
}

pub fn query_service_active() -> String {
    let Ok(out) = std::process::Command::new("systemctl")
        .args(["--user", "is-active", "chief-discord.service"])
        .output()
    else {
        return "unknown".to_string();
    };
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        format!("rc={}", out.status.code().unwrap_or(-1))
    } else {
        s
    }
}

pub fn get_inbox_stats(inbox_file: &Path, cursor_file: &Path, now_ts: f64) -> InboxStats {
    let mut stats = InboxStats {
        exists: false,
        size_bytes: 0,
        cursor_offset: 0,
        total_lines: 0,
        unread_count: 0,
        oldest_unread_age_s: 0.0,
    };
    let Ok(meta) = fs::metadata(inbox_file) else {
        return stats;
    };
    if !meta.is_file() {
        return stats;
    }
    stats.exists = true;
    stats.size_bytes = meta.len();

    #[cfg(unix)]
    let file_inode: Option<u64> = {
        use std::os::unix::fs::MetadataExt;
        Some(meta.ino())
    };
    #[cfg(not(unix))]
    let file_inode: Option<u64> = None;

    let mut cur_inode: Option<u64> = None;
    let mut cur_offset: u64 = 0;
    if let Ok(raw_cur) = fs::read_to_string(cursor_file)
        && let Ok(val) = crate::json::parse(&raw_cur)
        && let Some(obj) = val.as_object()
    {
        cur_inode = obj.get("inode").and_then(JsonValue::as_f64).map(|v| v as u64);
        cur_offset = obj
            .get("offset")
            .and_then(JsonValue::as_f64)
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);
    }

    let start_offset = if cur_inode.is_some() && cur_inode == file_inode && cur_offset <= meta.len() {
        cur_offset
    } else {
        0
    };
    stats.cursor_offset = start_offset;

    let Ok(bytes) = fs::read(inbox_file) else {
        return stats;
    };
    let mtime_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(now_ts, |d| d.as_secs_f64());

    let mut oldest_ts: Option<f64> = None;
    let mut pos: u64 = 0;
    for raw_ln in bytes.split_inclusive(|b| *b == b'\n') {
        let line_pos = pos;
        pos = pos.saturating_add(raw_ln.len() as u64);
        let s = String::from_utf8_lossy(raw_ln);
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.total_lines = stats.total_lines.saturating_add(1);
        if line_pos >= start_offset {
            stats.unread_count = stats.unread_count.saturating_add(1);
            if oldest_ts.is_none() {
                let ts = crate::json::parse(trimmed)
                    .ok()
                    .and_then(|v| {
                        v.as_object()
                            .and_then(|o| o.get("ts"))
                            .and_then(JsonValue::as_str)
                            .and_then(parse_iso8601_to_epoch)
                    })
                    .unwrap_or(mtime_s);
                oldest_ts = Some(ts);
            }
        }
    }
    if let Some(ots) = oldest_ts {
        stats.oldest_unread_age_s = ((now_ts - ots).max(0.0) * 10.0).round() / 10.0;
    }
    stats
}

/// Evaluates `chief-discord` daemon & inbox health (byte-parity with Python `evaluate_health()`).
pub fn evaluate_health(
    cfg: &Config,
    now_ts: f64,
    service_state: Option<&str>,
    check_pid: bool,
) -> HealthReport {
    let svc = service_state
        .map(str::to_string)
        .unwrap_or_else(query_service_active);
    let cursor_path = std::env::var("CHIEF_DISCORD_INBOX_CURSOR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| cfg.data_dir.join("inbox.cursor"));
    let inbox = get_inbox_stats(&cfg.inbox_file, &cursor_path, now_ts);

    let mut reasons: Vec<String> = Vec::new();
    if svc != "active" {
        reasons.push(format!("service={svc}"));
    }

    let mut pid: Option<u32> = None;
    let mut pid_alive = false;
    let mut state = "MISSING".to_string();
    let mut uptime_s: Option<f64> = None;
    let mut heartbeat_ms: Option<u64> = None;
    let mut ack_age_s: Option<f64> = None;
    let mut missed_acks: u32 = 0;
    let mut reconnects: u64 = 0;
    let mut seq: Option<u64> = None;
    let mut session_active = false;

    let telem_opt = fs::read_to_string(&cfg.health_file)
        .ok()
        .and_then(|s| crate::json::parse(&s).ok());
    match telem_opt.as_ref().and_then(JsonValue::as_object) {
        None => reasons.push("health.json missing or unreadable".to_string()),
        Some(obj) => {
            pid = obj
                .get("pid")
                .and_then(JsonValue::as_f64)
                .filter(|v| *v > 0.0)
                .map(|v| v as u32);
            pid_alive = match pid {
                Some(p) if check_pid => is_pid_alive(p),
                Some(_) => true,
                None => false,
            };
            if !pid_alive {
                let ps = pid.map_or_else(|| "None".to_string(), |p| p.to_string());
                reasons.push(format!("daemon pid {ps} not alive"));
            }
            state = obj
                .get("state")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| "UNKNOWN".to_string());
            if state != "READY" {
                reasons.push(format!("gateway state={state}"));
            }
            missed_acks = obj
                .get("missed_acks")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u32)
                .unwrap_or(0);
            if missed_acks >= MAX_MISSED_HEARTBEAT_ACKS {
                reasons.push(format!("missed_acks={missed_acks}"));
            }
            heartbeat_ms = obj
                .get("heartbeat_ms")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u64);
            reconnects = obj
                .get("reconnects")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u64)
                .unwrap_or(0);
            seq = obj
                .get("seq")
                .and_then(JsonValue::as_f64)
                .map(|v| v.max(0.0) as u64);
            session_active = obj
                .get("session_active")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            if let Some(started) = obj
                .get("started_ts")
                .and_then(JsonValue::as_f64)
                .filter(|v| *v > 0.0)
            {
                uptime_s = Some(((now_ts - started).max(0.0) * 10.0).round() / 10.0);
            }
            match obj.get("last_ack_ts").and_then(JsonValue::as_f64) {
                Some(last_ack) => {
                    let age = ((now_ts - last_ack).max(0.0) * 10.0).round() / 10.0;
                    ack_age_s = Some(age);
                    if age > HEALTH_ACK_MAX_AGE_S {
                        reasons.push(format!(
                            "stale heartbeat ACK ({age:.0}s > {}s)",
                            HEALTH_ACK_MAX_AGE_S as u64
                        ));
                    }
                }
                None => {
                    if uptime_s.is_none_or(|u| u > 15.0) {
                        reasons.push("no heartbeat ACK received yet".to_string());
                    }
                }
            }
        }
    }

    if inbox.unread_count > 0 && inbox.oldest_unread_age_s > HEALTH_INBOX_MAX_LAG_S {
        reasons.push(format!(
            "unread inbox lag ({} msg, oldest {:.0}s > {}s)",
            inbox.unread_count, inbox.oldest_unread_age_s, HEALTH_INBOX_MAX_LAG_S as u64
        ));
    }

    HealthReport {
        ok: reasons.is_empty(),
        reasons,
        service: svc,
        state,
        pid,
        pid_alive,
        uptime_s,
        heartbeat_ms,
        ack_age_s,
        missed_acks,
        reconnects,
        seq,
        session_active,
        inbox,
        health_file: cfg.health_file.display().to_string(),
    }
}

/// Atomically writes `health.json` with mode `0600` (redacting any secrets in `last_error`).
pub fn write_health_telemetry(path: &Path, telemetry: &HealthTelemetry) -> Result<(), DaemonError> {
    let mut payload = telemetry.to_json();
    payload.push('\n');
    write_atomic_private(path, payload.as_bytes())
        .map_err(|e| DaemonError::Storage(format!("write health.json failed: {e}")))
}

pub const DEFAULT_MEDIA_MAX_AGE_S: f64 = 30.0 * 86_400.0;
const MEDIA_PRUNE_INTERVAL_S: f64 = 3600.0;

/// Removes regular non-hidden files older than `max_age_s` from `<data_dir>/media/`
/// so downloaded Discord attachments never grow unbounded.
pub fn prune_stale_media_files(media_dir: &Path, now_ts: f64, max_age_s: f64) -> usize {
    if max_age_s <= 0.0 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(media_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_s.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) else {
            continue;
        };
        let age = now_ts - dur.as_secs_f64();
        if age > max_age_s && fs::remove_file(&path).is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct PeriodicTickState {
    pub last_presence_sig: Option<(String, String)>,
    pub last_media_prune_ts: f64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeriodicTickReport {
    pub watchdog_fired: bool,
    pub presence_healed: bool,
    pub thinking_reconciled: bool,
    pub media_pruned: usize,
    pub topic_synced: bool,
    pub presence_op3_sent: bool,
    pub health_written: bool,
}

/// Executes one periodic 30-second daemon maintenance cycle:
/// 1. `check_stale_working_state` (30-min watchdog)
/// 2. `reconcile_presence` (`Observe -> Diff -> Act`)
/// 3. `sync_channel_topic_if_due` (300s cooldown PATCH)
/// 4. `OP 3` presence sync on change
/// 5. Atomic `health.json` (`0600`) telemetry write
pub fn run_periodic_tick<T, F>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    now_ts: f64,
    tick_state: &mut PeriodicTickState,
    mut send_presence_op3: F,
    health: &mut HealthTelemetry,
) -> Result<PeriodicTickReport, DaemonError>
where
    T: HttpTransport,
    F: FnMut(&str) -> Result<(), GatewayError>,
{
    let mut report = PeriodicTickReport::default();

    // 1. 30-minute WORKING watchdog.
    let (wd_fired, _) = check_stale_working_state(cfg, now_ts, STUCK_WORKING_TIMEOUT_S)
        .map_err(|e| DaemonError::Storage(format!("working watchdog failed: {e}")))?;
    report.watchdog_fired = wd_fired;

    // 2. Observe -> Diff -> Act presence reconciliation against SSOT state-snapshot.json.
    let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
    let rec = reconcile_presence(&snap, &cfg.presence_file)
        .map_err(|e| DaemonError::Storage(format!("reconcile_presence failed: {e}")))?;
    report.presence_healed = rec.healed;

    // 2b. Reconcile stale pending 💭 reactions to 👌 when idle/done past 90s.
    report.thinking_reconciled = reconcile_stale_thinking_reaction(
        cfg,
        token,
        transport,
        snap.state,
        now_ts,
        STALE_THINKING_REACTION_TIMEOUT_S,
    );

    // 2c. Hourly retention pruning of downloaded media older than 30 days.
    if tick_state.last_media_prune_ts == 0.0
        || (now_ts - tick_state.last_media_prune_ts) >= MEDIA_PRUNE_INTERVAL_S
    {
        tick_state.last_media_prune_ts = now_ts;
        report.media_pruned = prune_stale_media_files(
            &cfg.data_dir.join("media"),
            now_ts,
            DEFAULT_MEDIA_MAX_AGE_S,
        );
    }

    // 3. Channel topic sync if due (best-effort on HTTP error so gateway stays alive).
    let topic_out = sync_channel_topic_if_due(
        cfg,
        &snap,
        Some(token),
        transport,
        now_ts,
        CHANNEL_TOPIC_MIN_INTERVAL_S,
        false,
    );
    report.topic_synced = topic_out.synced;

    // 4. OP 3 Presence Update on change.
    let pres = read_presence_or_default(&cfg.presence_file);
    let sig = (pres.discord_status.clone(), pres.text.clone());
    if tick_state.last_presence_sig.as_ref() != Some(&sig) {
        let op3_payload = build_presence_payload(&pres);
        send_presence_op3(&op3_payload)
            .map_err(|e| DaemonError::Gateway(redact_secrets(&e.to_string())))?;
        tick_state.last_presence_sig = Some(sig);
        report.presence_op3_sent = true;
    }

    // 5. Atomic health.json telemetry write (0600).
    health.updated_ts = safe_ts(now_ts);
    write_health_telemetry(&cfg.health_file, health)?;
    report.health_written = true;

    Ok(report)
}

#[derive(Debug, Clone, PartialEq)]
pub struct DaemonOptions {
    pub initial_backoff_s: f64,
    pub max_backoff_s: f64,
    pub tick_interval_s: f64,
    pub io_timeout_secs: u64,
    pub poll_slice_ms: u64,
    pub gateway_url_override: Option<String>,
}

impl DaemonOptions {
    pub fn production() -> Self {
        Self {
            initial_backoff_s: INITIAL_BACKOFF_S,
            max_backoff_s: MAX_BACKOFF_S,
            tick_interval_s: PERIODIC_TICK_INTERVAL_S,
            io_timeout_secs: DEFAULT_IO_TIMEOUT_SECS,
            poll_slice_ms: DEFAULT_POLL_SLICE_MS,
            gateway_url_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunReport {
    pub ok: bool,
    pub channel_configured: bool,
    pub token_configured: bool,
    pub acl_configured: bool,
    pub gateway_url: String,
    pub tls_ready: bool,
    pub fsm_report: ModelCheckReport,
}

impl DryRunReport {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"dry_run\":true,\"channel_configured\":");
        out.push_str(if self.channel_configured {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"token_configured\":");
        out.push_str(if self.token_configured {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"acl_configured\":");
        out.push_str(if self.acl_configured { "true" } else { "false" });
        out.push_str(",\"gateway_url\":");
        push_json_str(&mut out, &self.gateway_url);
        out.push_str(",\"tls_ready\":");
        out.push_str(if self.tls_ready { "true" } else { "false" });
        out.push_str(",\"fsm_verified\":{\"ok\":");
        out.push_str(if self.fsm_report.ok { "true" } else { "false" });
        out.push_str(",\"states\":");
        out.push_str(&self.fsm_report.states_checked.to_string());
        out.push_str(",\"edges\":");
        out.push_str(&self.fsm_report.edges_checked.to_string());
        out.push_str(",\"interleavings\":");
        out.push_str(&self.fsm_report.interleavings_checked.to_string());
        out.push_str("}}");
        out
    }
}

/// Validates config, bot token presence (never printing it), FSM model check,
/// `openssl` TLS binary availability, and live `GET /gateway/bot` URL fetch without
/// opening a persistent Gateway connection or mutating any files on disk.
pub fn run_daemon_dry_run<T: HttpTransport>(
    cfg: &Config,
    transport: &T,
) -> Result<DryRunReport, DaemonError> {
    let _channel = validate_snowflake_id(&cfg.channel_id)
        .map_err(|_| DaemonError::Config("DISCORD_CHANNEL_ID not configured or invalid".into()))?;
    let token = load_bot_token(cfg)
        .ok_or_else(|| DaemonError::Config("DISCORD_BOT_TOKEN not configured".into()))?;
    let fsm_report = verify_model().map_err(|e| DaemonError::Fsm(e.to_string()))?;
    let _openssl_ver = check_openssl_available().map_err(|e| DaemonError::Gateway(e.to_string()))?;
    let gateway_url = fetch_gateway_url(transport, &token)
        .map_err(|e| DaemonError::Gateway(redact_secrets(&e.to_string())))?;
    let _parsed_gw = GatewayUrl::parse(&gateway_url)
        .map_err(|e| DaemonError::Gateway(redact_secrets(&e.to_string())))?;

    Ok(DryRunReport {
        ok: true,
        channel_configured: true,
        token_configured: true,
        acl_configured: cfg.has_acl(),
        gateway_url,
        tls_ready: true,
        fsm_report,
    })
}

fn mono_secs(origin: Instant) -> f64 {
    origin.elapsed().as_secs_f64()
}

fn sleep_interruptible(duration_s: f64, stop_flag: &AtomicBool) {
    let total = Duration::from_secs_f64(duration_s.max(0.0));
    let deadline = Instant::now() + total;
    while !stop_flag.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(100));
        std::thread::sleep(step);
    }
}

/// Runs the full live Discord Gateway v10 daemon loop until `stop_flag` is set (`Ok(0)`)
/// or Discord closes with a fatal non-resumable close code (`Ok(1)`).
pub fn run_daemon_loop<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    opts: &DaemonOptions,
    stop_flag: &AtomicBool,
) -> Result<u8, DaemonError> {
    let _channel = validate_snowflake_id(&cfg.channel_id)
        .map_err(|_| DaemonError::Config("DISCORD_CHANNEL_ID not configured or invalid".into()))?;
    verify_model().map_err(|e| DaemonError::Fsm(e.to_string()))?;

    let origin = Instant::now();
    let mut session = GatewaySession::with_backoff(opts.initial_backoff_s, opts.max_backoff_s);
    let mut hb = HeartbeatTracker::new(MAX_MISSED_HEARTBEAT_ACKS);
    let mut health = HealthTelemetry::new(now_unix_secs());
    let io_timeout = Duration::from_secs(opts.io_timeout_secs.max(1));
    let poll_slice = Duration::from_millis(opts.poll_slice_ms.max(10));
    let hot_transport = Arc::new(KeepAliveTransport::new());

    health.sync_from_runtime(&session, &hb, now_unix_secs());
    let _ = write_health_telemetry(&cfg.health_file, &health);

    let mut exit_code: u8 = 0;

    while !stop_flag.load(Ordering::SeqCst) {
        let default_base = match opts.gateway_url_override {
            Some(ref ov) => ov.clone(),
            None => fetch_gateway_url(transport, token)
                .unwrap_or_else(|_| DEFAULT_GATEWAY_BASE_URL.to_string()),
        };

        let target_url_str = match session.select_connect_url(&default_base) {
            Ok(u) => u,
            Err(err) => {
                health.state = "RECONNECTING".to_string();
                health.set_error(&err.to_string());
                let delay = session.next_backoff_s();
                health.sync_from_runtime(&session, &hb, now_unix_secs());
                let _ = write_health_telemetry(&cfg.health_file, &health);
                sleep_interruptible(delay, stop_flag);
                continue;
            }
        };

        let parsed_url = match GatewayUrl::parse(&target_url_str) {
            Ok(u) => u,
            Err(err) => {
                health.state = "RECONNECTING".to_string();
                health.set_error(&err.to_string());
                let delay = session.next_backoff_s();
                health.sync_from_runtime(&session, &hb, now_unix_secs());
                let _ = write_health_telemetry(&cfg.health_file, &health);
                sleep_interruptible(delay, stop_flag);
                continue;
            }
        };

        health.state = "CONNECTING".to_string();
        health.sync_from_runtime(&session, &hb, now_unix_secs());
        let _ = write_health_telemetry(&cfg.health_file, &health);

        let mut ws = match WsConnection::connect(&parsed_url, io_timeout) {
            Ok(conn) => conn,
            Err(err) => {
                health.state = "RECONNECTING".to_string();
                health.set_error(&err.to_string());
                let delay = session.next_backoff_s();
                health.sync_from_runtime(&session, &hb, now_unix_secs());
                let _ = write_health_telemetry(&cfg.health_file, &health);
                sleep_interruptible(delay, stop_flag);
                continue;
            }
        };

        hb.reset_connection(None);
        let mut next_hb_mono: Option<f64> = None;
        let mut next_tick_mono: Option<f64> = None;
        let mut tick_state = PeriodicTickState::default();
        let mut fatal_exit = false;

        while !stop_flag.load(Ordering::SeqCst) && !ws.is_closed() {
            let now_m = mono_secs(origin);

            // Periodic 30s maintenance tick while READY.
            if health.state == "READY"
                && let Some(due_m) = next_tick_mono
                && now_m >= due_m
            {
                next_tick_mono = Some(now_m + opts.tick_interval_s.max(0.05));
                health.sync_from_runtime(&session, &hb, now_unix_secs());
                if let Err(err) = run_periodic_tick(
                    cfg,
                    token,
                    transport,
                    now_unix_secs(),
                    &mut tick_state,
                    |op3| ws.send_text(op3),
                    &mut health,
                ) {
                    health.set_error(&err.to_string());
                    let _ = write_health_telemetry(&cfg.health_file, &health);
                    break;
                }
            }

            // Scheduled OP 1 Heartbeat + zombie detection.
            if let Some(hb_due) = next_hb_mono
                && now_m >= hb_due
            {
                let now_ts = now_unix_secs();
                if !hb.on_send(now_m, now_ts) {
                    health.set_error(&format!(
                        "heartbeat ACK timeout: {} consecutive missed ACKs (zombie connection)",
                        hb.missed_acks
                    ));
                    health.sync_from_runtime(&session, &hb, now_ts);
                    let _ = write_health_telemetry(&cfg.health_file, &health);
                    let _ = ws.send_close(Some(1000), "heartbeat timeout");
                    break;
                }
                let hb_json = build_heartbeat_payload(session.last_seq);
                if let Err(err) = ws.send_text(&hb_json) {
                    health.set_error(&err.to_string());
                    break;
                }
                next_hb_mono = Some(now_m + hb.interval_s);
                health.sync_from_runtime(&session, &hb, now_ts);
                let _ = write_health_telemetry(&cfg.health_file, &health);
            }

            // Bound poll slice to next heartbeat / tick deadline so signals & heartbeats stay responsive.
            let mut wait_s = poll_slice.as_secs_f64();
            let cur_m = mono_secs(origin);
            if let Some(hb_due) = next_hb_mono {
                wait_s = wait_s.min((hb_due - cur_m).max(0.01));
            }
            if health.state == "READY"
                && let Some(t_due) = next_tick_mono
            {
                wait_s = wait_s.min((t_due - cur_m).max(0.01));
            }

            match ws.poll_message(Duration::from_secs_f64(wait_s)) {
                Ok(WsEvent::Timeout) => continue,
                Ok(WsEvent::Closed(close_frame)) => {
                    let code = close_frame.as_ref().map(|c| c.code).or_else(|| ws.close_code());
                    match session.on_close(code) {
                        SessionDirective::FatalExit(fatal_code) => {
                            health.set_error(&format!("fatal gateway close {fatal_code}"));
                            fatal_exit = true;
                            exit_code = 1;
                            break;
                        }
                        SessionDirective::Reconnect => break,
                    }
                }
                Ok(WsEvent::Text(raw_json)) => {
                    let event = match parse_gateway_event(&raw_json) {
                        Ok(ev) => ev,
                        Err(err) => {
                            health.set_error(&err.to_string());
                            continue;
                        }
                    };
                    match event {
                        GatewayEvent::Hello {
                            heartbeat_interval_ms,
                        } => {
                            let iv_s = if heartbeat_interval_ms > 0 {
                                (heartbeat_interval_ms as f64 / 1000.0).max(0.05)
                            } else {
                                hb.interval_s
                            };
                            hb.reset_connection(Some(iv_s));
                            // Early initial heartbeat so RTT & last_ack_ts populate quickly.
                            next_hb_mono = Some(mono_secs(origin) + (iv_s * 0.08).min(2.0));
                            health.state = "IDENTIFYING".to_string();
                            health.sync_from_runtime(&session, &hb, now_unix_secs());
                            let _ = write_health_telemetry(&cfg.health_file, &health);

                            let init_pres = read_presence_or_default(&cfg.presence_file);
                            let (_mode, auth_payload) =
                                session.build_auth_payload(token, &init_pres);
                            if let Err(err) = ws.send_secret_payload(&auth_payload) {
                                health.set_error(&err.to_string());
                                break;
                            }
                            if matches!(_mode, AuthMode::Identify) {
                                tick_state.last_presence_sig = Some((
                                    init_pres.discord_status.clone(),
                                    init_pres.text.clone(),
                                ));
                            }
                        }
                        GatewayEvent::HeartbeatRequest => {
                            let m = mono_secs(origin);
                            let ts = now_unix_secs();
                            if !hb.on_send(m, ts) {
                                health.set_error("heartbeat ACK timeout on OP 1 request");
                                let _ = ws.send_close(Some(1000), "heartbeat timeout");
                                break;
                            }
                            let hb_json = build_heartbeat_payload(session.last_seq);
                            if let Err(err) = ws.send_text(&hb_json) {
                                health.set_error(&err.to_string());
                                break;
                            }
                            health.sync_from_runtime(&session, &hb, ts);
                            let _ = write_health_telemetry(&cfg.health_file, &health);
                        }
                        GatewayEvent::HeartbeatAck => {
                            let m = mono_secs(origin);
                            let ts = now_unix_secs();
                            hb.on_ack(m, ts);
                            health.last_event_ts = Some(safe_ts(ts));
                            health.sync_from_runtime(&session, &hb, ts);
                            let _ = write_health_telemetry(&cfg.health_file, &health);
                        }
                        GatewayEvent::Reconnect => {
                            let _ = session.on_reconnect();
                            let _ = ws.send_close(Some(1000), "reconnect requested");
                            break;
                        }
                        GatewayEvent::InvalidSession { resumable } => {
                            let _ = session.on_invalid_session(resumable);
                            let _ = ws.send_close(Some(1000), "invalid session");
                            break;
                        }
                        GatewayEvent::Dispatch {
                            event_name,
                            seq,
                            data,
                        } => {
                            session.update_seq(seq);
                            let ts = now_unix_secs();
                            health.last_event_ts = Some(safe_ts(ts));
                            match event_name.as_str() {
                                "READY" => {
                                    let d_obj = data.as_object();
                                    let sid = d_obj
                                        .and_then(|m| m.get("session_id"))
                                        .and_then(JsonValue::as_str)
                                        .map(str::to_string);
                                    let rurl = d_obj
                                        .and_then(|m| m.get("resume_gateway_url"))
                                        .and_then(JsonValue::as_str)
                                        .map(str::to_string);
                                    let user_obj = d_obj
                                        .and_then(|m| m.get("user"))
                                        .and_then(JsonValue::as_object);
                                    let bot_u = user_obj
                                        .and_then(|u| u.get("username"))
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("bot")
                                        .to_string();
                                    let bot_id = user_obj
                                        .and_then(|u| u.get("id"))
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_string();
                                    session.on_ready(sid, rurl, bot_u, bot_id);
                                    health.state = "READY".to_string();
                                    health.last_error.clear();
                                    health.sync_from_runtime(&session, &hb, ts);
                                    // Trigger an immediate maintenance tick on READY, then every tick_interval_s.
                                    next_tick_mono = Some(mono_secs(origin));
                                    let _ = write_health_telemetry(&cfg.health_file, &health);
                                }
                                "RESUMED" => {
                                    session.on_resumed();
                                    health.state = "READY".to_string();
                                    health.last_error.clear();
                                    health.sync_from_runtime(&session, &hb, ts);
                                    next_tick_mono = Some(mono_secs(origin));
                                    let _ = write_health_telemetry(&cfg.health_file, &health);
                                }
                                "MESSAGE_CREATE" => {
                                    match process_message_create(cfg, &data, &session.bot_user_id) {
                                        Ok(MessageAction::Enqueued(rec)) => {
                                            let is_test_gw = opts.gateway_url_override.is_some();
                                            let msg_gen = ACTIVE_MESSAGE_GEN
                                                .fetch_add(1, Ordering::SeqCst)
                                                .saturating_add(1);
                                            let arrival_ts = now_unix_secs();
                                            spawn_instant_auto_react(
                                                cfg,
                                                token,
                                                &hot_transport,
                                                &rec,
                                                is_test_gw,
                                                msg_gen,
                                            );
                                            spawn_typing_indicator(
                                                cfg,
                                                token,
                                                &hot_transport,
                                                &rec,
                                                is_test_gw,
                                                msg_gen,
                                                arrival_ts,
                                            );
                                            spawn_silence_guard(
                                                cfg,
                                                token,
                                                &hot_transport,
                                                &rec,
                                                is_test_gw,
                                                msg_gen,
                                                arrival_ts,
                                            );
                                            spawn_attachment_downloads(
                                                cfg,
                                                &data,
                                                &rec.id,
                                                is_test_gw,
                                            );
                                            health.messages_in =
                                                health.messages_in.saturating_add(1);
                                            health.sync_from_runtime(&session, &hb, ts);
                                            let _ =
                                                write_health_telemetry(&cfg.health_file, &health);
                                        }
                                        Ok(_) => {}
                                        Err(err) => {
                                            health.set_error(&err.to_string());
                                            health.sync_from_runtime(&session, &hb, ts);
                                            let _ =
                                                write_health_telemetry(&cfg.health_file, &health);
                                        }
                                    }
                                }
                                "INTERACTION_CREATE" => {
                                    match process_interaction_create(
                                        cfg,
                                        token,
                                        transport,
                                        &data,
                                        &session.bot_user_id,
                                    ) {
                                        Ok(InteractionAction::Enqueued(_)) => {
                                            health.messages_in =
                                                health.messages_in.saturating_add(1);
                                            health.sync_from_runtime(&session, &hb, ts);
                                            let _ =
                                                write_health_telemetry(&cfg.health_file, &health);
                                        }
                                        Ok(_) => {}
                                        Err(err) => {
                                            health.set_error(&err.to_string());
                                            health.sync_from_runtime(&session, &hb, ts);
                                            let _ =
                                                write_health_telemetry(&cfg.health_file, &health);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        GatewayEvent::Unknown { seq, .. } => {
                            session.update_seq(seq);
                        }
                    }
                }
                Err(err) => {
                    health.set_error(&err.to_string());
                    break;
                }
            }
        }

        if stop_flag.load(Ordering::SeqCst) && !ws.is_closed() {
            let _ = ws.send_close(Some(1000), "shutdown");
        }
        drop(ws);

        if fatal_exit || stop_flag.load(Ordering::SeqCst) {
            break;
        }

        let delay = session.next_backoff_s();
        health.state = "RECONNECTING".to_string();
        health.sync_from_runtime(&session, &hb, now_unix_secs());
        let _ = write_health_telemetry(&cfg.health_file, &health);
        sleep_interruptible(delay, stop_flag);
    }

    health.state = "STOPPED".to_string();
    health.sync_from_runtime(&session, &hb, now_unix_secs());
    let _ = write_health_telemetry(&cfg.health_file, &health);
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::compute_ws_accept;
    use crate::discord::{DiscordError, HttpMethod, HttpResponse};
    use crate::json;
    use crate::store::{apply_status_at, read_snapshot_or_default};
    use crate::ws::{WsError, WsFrame, WsOpcode, decode_frame, encode_server_frame};
    use pure_fsm::ChatState;
    use std::cell::RefCell;
    use std::io::Read as _;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    static DAEMON_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_cfg(label: &str, channel_id: &str, owner_id: &str) -> Config {
        let seq = DAEMON_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "pure-discord-daemon-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::with_channel_id(dir, channel_id.to_string());
        cfg.owner_user_id = owner_id.to_string();
        cfg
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

    fn assert_mode_0600(path: &Path) {
        #[cfg(unix)]
        {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}, got {mode:o}", path.display());
        }
    }

    struct MockHttp {
        calls: RefCell<Vec<(HttpMethod, String, Option<String>)>>,
        gw_url: String,
    }

    impl MockHttp {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                gw_url: "wss://gateway.discord.gg".to_string(),
            }
        }
    }

    impl HttpTransport for MockHttp {
        fn request(
            &self,
            method: HttpMethod,
            url: &str,
            _token: &SecretToken,
            json_body: Option<&str>,
            _timeout_secs: u64,
        ) -> Result<HttpResponse, DiscordError> {
            self.calls.borrow_mut().push((
                method,
                url.to_string(),
                json_body.map(str::to_string),
            ));
            if url.ends_with("/gateway/bot") {
                return Ok(HttpResponse::simple(
                    200,
                    format!("{{\"url\":\"{}\"}}", self.gw_url),
                ));
            }
            Ok(HttpResponse::simple(200, "{}"))
        }
    }

    fn server_accept_ws(stream: &mut TcpStream) -> String {
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "client disconnected before HTTP upgrade completed");
            req_buf.extend_from_slice(&tmp[..n]);
        };
        let req_str = String::from_utf8_lossy(&req_buf[..hdr_end]).into_owned();
        let ws_key = req_str
            .lines()
            .find_map(|ln| {
                let (k, v) = ln.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .expect("client missing Sec-WebSocket-Key");
        let accept = compute_ws_accept(&ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();
        stream.flush().unwrap();
        req_str
    }

    fn server_send_frame(stream: &mut TcpStream, frame: &WsFrame) {
        let wire = encode_server_frame(frame).unwrap();
        stream.write_all(&wire).unwrap();
        stream.flush().unwrap();
    }

    fn server_recv_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> WsFrame {
        let mut tmp = [0u8; 4096];
        loop {
            match decode_frame(buf, Some(true)) {
                Ok((frame, consumed)) => {
                    buf.drain(..consumed);
                    return frame;
                }
                Err(WsError::Incomplete { .. }) => {
                    let n = stream.read(&mut tmp).unwrap();
                    assert!(n > 0, "unexpected EOF waiting for client ws frame");
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => panic!("server decode client frame failed: {err:?}"),
            }
        }
    }

    #[test]
    fn message_create_filter_rejects_wrong_channel_bot_webhook_acl_and_enqueues_valid_0600() {
        let cfg = temp_cfg("msg-filter", "111222333", "777000111");

        // Negative 1: wrong channel rejected.
        let wrong_ch = json::parse(
            r#"{"id":"m1","channel_id":"999999999","author":{"id":"777000111","username":"syuan","bot":false},"content":"hello"}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg, &wrong_ch, "bot-99").unwrap(),
            MessageAction::IgnoredChannel
        );

        // Negative 2: bot flag rejected.
        let from_bot = json::parse(
            r#"{"id":"m2","channel_id":"111222333","author":{"id":"777000111","username":"chief","bot":true},"content":"bot reply"}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg, &from_bot, "bot-99").unwrap(),
            MessageAction::IgnoredBot
        );

        // Negative 3: self bot_user_id rejected even if bot flag omitted.
        let from_self = json::parse(
            r#"{"id":"m3","channel_id":"111222333","author":{"id":"bot-99","username":"chief"},"content":"self echo"}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg, &from_self, "bot-99").unwrap(),
            MessageAction::IgnoredBot
        );

        // Negative 4: webhook_id rejected.
        let from_webhook = json::parse(
            r#"{"id":"m4","channel_id":"111222333","webhook_id":"wh-123","author":{"id":"777000111","username":"hook"},"content":"hook msg"}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg, &from_webhook, "bot-99").unwrap(),
            MessageAction::IgnoredWebhook
        );

        // Negative 5: unauthorized user rejected.
        let unallowed = json::parse(
            r#"{"id":"m5","channel_id":"111222333","author":{"id":"888888","username":"stranger","bot":false},"content":"sneak"}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg, &unallowed, "bot-99").unwrap(),
            MessageAction::IgnoredUnallowedUser
        );

        // Negative 6: empty ACL fails closed.
        let cfg_no_acl = temp_cfg("no-acl", "111222333", "");
        let valid_payload = json::parse(
            r#"{"id":"m6","channel_id":"111222333","timestamp":"2026-12-22T16:00:00Z","author":{"id":"777000111","global_name":"syuan","username":"syuan_u","bot":false},"content":"全部改寫 Rust 🚀"}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg_no_acl, &valid_payload, "bot-99").unwrap(),
            MessageAction::IgnoredUnallowedUser
        );
        assert!(!cfg_no_acl.inbox_file.exists());

        // Negative 7: empty content with no attachments rejected.
        let empty_msg = json::parse(
            r#"{"id":"m7","channel_id":"111222333","author":{"id":"777000111","username":"syuan","bot":false},"content":"   "}"#,
        )
        .unwrap();
        assert_eq!(
            process_message_create(&cfg, &empty_msg, "bot-99").unwrap(),
            MessageAction::IgnoredEmpty
        );
        assert!(!cfg.inbox_file.exists());

        // Positive: valid authorized user message enqueued to inbox.jsonl (mode 0600).
        let res = process_message_create(&cfg, &valid_payload, "bot-99").unwrap();
        match res {
            MessageAction::Enqueued(rec) => {
                assert_eq!(rec.id, "m6");
                assert_eq!(rec.author, "syuan");
                assert_eq!(rec.content, "全部改寫 Rust 🚀");
                assert_eq!(rec.ts, "2026-12-22T16:00:00Z");
            }
            other => panic!("expected Enqueued, got {other:?}"),
        }
        assert_mode_0600(&cfg.inbox_file);

        let lines: Vec<String> = fs::read_to_string(&cfg.inbox_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 1);
        let parsed_line = json::parse(&lines[0]).unwrap();
        let obj = parsed_line.as_object().unwrap();
        assert_eq!(obj.get("id").and_then(JsonValue::as_str), Some("m6"));
        assert_eq!(
            obj.get("content").and_then(JsonValue::as_str),
            Some("全部改寫 Rust 🚀")
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
        let _ = fs::remove_dir_all(&cfg_no_acl.data_dir);
    }

    #[test]
    fn periodic_tick_runs_watchdog_reconciler_topic_op3_and_redacted_health_0600() {
        let cfg = temp_cfg("tick", "111222333", "777000111");
        let tok = fake_token();
        let http = MockHttp::new();

        // Put FSM into stale WORKING (>30m old) and tamper presence.json.
        apply_status_at(&cfg, "working", "stale deploy", 1000.0).unwrap();
        fs::write(&cfg.presence_file, b"{corrupt").unwrap();

        let mut tick_state = PeriodicTickState::default();
        let mut op3_sent: Vec<String> = Vec::new();
        let mut health = HealthTelemetry::new(1000.0);
        health.state = "READY".to_string();
        health.set_error(&format!("err with token {}", tok.expose()));

        let rep1 = run_periodic_tick(
            &cfg,
            &tok,
            &http,
            1000.0 + STUCK_WORKING_TIMEOUT_S + 5.0,
            &mut tick_state,
            |payload| {
                op3_sent.push(payload.to_string());
                Ok(())
            },
            &mut health,
        )
        .unwrap();

        assert!(rep1.watchdog_fired);
        assert!(rep1.topic_synced);
        assert!(rep1.presence_op3_sent);
        assert!(rep1.health_written);
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            ChatState::Warn
        );
        assert_eq!(op3_sent.len(), 1);
        assert!(op3_sent[0].contains("\"op\":3"));
        assert!(op3_sent[0].contains("\"status\":\"idle\""));

        // health.json must be mode 0600 and MUST redact any leaked token!
        assert_mode_0600(&cfg.health_file);
        let health_raw = fs::read_to_string(&cfg.health_file).unwrap();
        assert!(!health_raw.contains(tok.expose()), "health.json leaked token");
        assert!(health_raw.contains("[REDACTED_DISCORD_TOKEN]"));

        // Second tick immediately after: no watchdog, no presence change -> OP 3 NOT re-sent, topic skipped on cooldown.
        let rep2 = run_periodic_tick(
            &cfg,
            &tok,
            &http,
            1000.0 + STUCK_WORKING_TIMEOUT_S + 35.0,
            &mut tick_state,
            |payload| {
                op3_sent.push(payload.to_string());
                Ok(())
            },
            &mut health,
        )
        .unwrap();
        assert!(!rep2.watchdog_fired);
        assert!(!rep2.presence_healed);
        assert!(!rep2.topic_synced);
        assert!(!rep2.presence_op3_sent);
        assert!(rep2.health_written);
        assert_eq!(op3_sent.len(), 1);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn dry_run_validates_config_token_gateway_and_fsm_without_mutating_disk_or_leaking_secrets() {
        let cfg_dir = temp_cfg("dryrun", "111222333", "777000111");
        let tok = fake_token();
        let env_path = cfg_dir.data_dir.join("test.env");
        fs::write(&env_path, format!("DISCORD_BOT_TOKEN={}\n", tok.expose())).unwrap();
        let mut cfg = cfg_dir.clone();
        cfg.env_file = env_path;

        let http = MockHttp::new();
        let report = run_daemon_dry_run(&cfg, &http).unwrap();
        assert!(report.ok);
        assert!(report.channel_configured);
        assert!(report.token_configured);
        assert!(report.acl_configured);
        assert!(report.tls_ready);
        assert!(report.fsm_report.ok);
        assert_eq!(
            report.gateway_url,
            "wss://gateway.discord.gg/?v=10&encoding=json"
        );

        let json_out = report.to_json();
        assert!(!json_out.contains(tok.expose()), "dry-run output leaked token");
        assert!(!json_out.contains("111222333"), "dry-run output leaked channel_id");
        assert!(!json_out.contains("777000111"), "dry-run output leaked owner_id");
        assert!(!cfg.health_file.exists(), "dry-run must not write health.json");
        assert!(!cfg.inbox_file.exists(), "dry-run must not write inbox.jsonl");

        // Negative: missing channel_id rejected.
        let mut bad_cfg = cfg.clone();
        bad_cfg.channel_id.clear();
        assert!(run_daemon_dry_run(&bad_cfg, &http).is_err());

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn e2e_loopback_ws_hello_identify_ready_message_create_ping_pong_and_graceful_close() {
        let cfg = temp_cfg("e2e-main", "555666777", "999000111");
        let tok = fake_token();
        let http = MockHttp::new();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_server = Arc::clone(&stop_flag);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_tok = tok.expose().to_string();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let req = server_accept_ws(&mut stream);
            assert!(req.contains("Upgrade: websocket"));
            assert!(req.contains("Sec-WebSocket-Version: 13"));

            // 1. Send OP 10 HELLO (long heartbeat interval so we test explicit OP 1 / OP 11 cleanly).
            server_send_frame(
                &mut stream,
                &WsFrame::text(r#"{"op":10,"d":{"heartbeat_interval":60000}}"#),
            );

            // 2. Receive masked client OP 2 IDENTIFY.
            let mut sbuf = Vec::new();
            let id_frame = server_recv_frame(&mut stream, &mut sbuf);
            assert_eq!(id_frame.opcode, WsOpcode::Text);
            let id_json = json::parse(id_frame.as_text().unwrap()).unwrap();
            let id_obj = id_json.as_object().unwrap();
            assert_eq!(id_obj.get("op").and_then(JsonValue::as_u64_exact), Some(2));
            let d = id_obj.get("d").unwrap().as_object().unwrap();
            assert_eq!(
                d.get("token").and_then(JsonValue::as_str),
                Some(expected_tok.as_str())
            );

            // 3. Send OP 0 READY.
            server_send_frame(
                &mut stream,
                &WsFrame::text(
                    r#"{"op":0,"s":1,"t":"READY","d":{"session_id":"sess-e2e-1","resume_gateway_url":"ws://127.0.0.1:1","user":{"id":"bot-e2e","username":"chief-rust"}}}"#,
                ),
            );

            // 4. Send WS PING -> verify client immediately echoes masked PONG with same payload.
            server_send_frame(&mut stream, &WsFrame::ping(b"ping-42".to_vec()).unwrap());
            let mut got_pong = false;
            for _ in 0..4 {
                let f = server_recv_frame(&mut stream, &mut sbuf);
                if f.opcode == WsOpcode::Pong {
                    assert_eq!(f.payload, b"ping-42");
                    got_pong = true;
                    break;
                }
            }
            assert!(got_pong, "client did not reply with PONG");

            // 5. Send OP 1 heartbeat request -> receive OP 1 heartbeat -> reply OP 11 ACK.
            server_send_frame(&mut stream, &WsFrame::text(r#"{"op":1,"d":null}"#));
            let hb_frame = server_recv_frame(&mut stream, &mut sbuf);
            let hb_json = json::parse(hb_frame.as_text().unwrap()).unwrap();
            assert_eq!(
                hb_json
                    .as_object()
                    .unwrap()
                    .get("op")
                    .and_then(JsonValue::as_u64_exact),
                Some(1)
            );
            server_send_frame(&mut stream, &WsFrame::text(r#"{"op":11,"d":null}"#));

            // 6. Send MESSAGE_CREATE batch: wrong channel, bot, webhook (all ignored) + valid user (enqueued!).
            server_send_frame(
                &mut stream,
                &WsFrame::text(
                    r#"{"op":0,"s":2,"t":"MESSAGE_CREATE","d":{"id":"bad-ch","channel_id":"111","author":{"id":"999000111","username":"syuan","bot":false},"content":"wrong"}}"#,
                ),
            );
            server_send_frame(
                &mut stream,
                &WsFrame::text(
                    r#"{"op":0,"s":3,"t":"MESSAGE_CREATE","d":{"id":"bad-bot","channel_id":"555666777","author":{"id":"bot-e2e","username":"chief-rust","bot":true},"content":"loop"}}"#,
                ),
            );
            server_send_frame(
                &mut stream,
                &WsFrame::text(
                    r#"{"op":0,"s":4,"t":"MESSAGE_CREATE","d":{"id":"bad-wh","channel_id":"555666777","webhook_id":"wh-1","author":{"id":"999000111","username":"wh"},"content":"wh"}}"#,
                ),
            );
            server_send_frame(
                &mut stream,
                &WsFrame::text(
                    r#"{"op":0,"s":5,"t":"MESSAGE_CREATE","d":{"id":"ok-100","channel_id":"555666777","timestamp":"2026-12-22T16:05:00Z","author":{"id":"999000111","global_name":"syuan","username":"syuan_u","bot":false},"content":"Slice 3 端到端測試通過"}}"#,
                ),
            );

            // Give client a short moment to flush inbox.jsonl, then trigger graceful shutdown.
            thread::sleep(Duration::from_millis(80));
            stop_server.store(true, Ordering::SeqCst);

            // 7. Expect client graceful CLOSE(1000) frame.
            let close_frame = server_recv_frame(&mut stream, &mut sbuf);
            assert_eq!(close_frame.opcode, WsOpcode::Close);
            let parsed_close = close_frame.parse_close().unwrap().unwrap();
            assert_eq!(parsed_close.code, 1000);
        });

        let opts = DaemonOptions {
            initial_backoff_s: 0.02,
            max_backoff_s: 0.1,
            tick_interval_s: 30.0,
            io_timeout_secs: 5,
            poll_slice_ms: 25,
            gateway_url_override: Some(format!("ws://127.0.0.1:{port}/?v=10&encoding=json")),
        };

        let rc = run_daemon_loop(&cfg, &tok, &http, &opts, &stop_flag).unwrap();
        server.join().unwrap();
        assert_eq!(rc, 0);

        // Verify inbox.jsonl (mode 0600) has ONLY the 1 valid user message.
        assert_mode_0600(&cfg.inbox_file);
        let inbox_raw = fs::read_to_string(&cfg.inbox_file).unwrap();
        let inbox_lines: Vec<&str> = inbox_raw.lines().collect();
        assert_eq!(inbox_lines.len(), 1, "inbox={inbox_raw}");
        let rec = json::parse(inbox_lines[0]).unwrap();
        let rec_obj = rec.as_object().unwrap();
        assert_eq!(rec_obj.get("id").and_then(JsonValue::as_str), Some("ok-100"));
        assert_eq!(
            rec_obj.get("content").and_then(JsonValue::as_str),
            Some("Slice 3 端到端測試通過")
        );

        // Verify health.json (mode 0600) recorded STOPPED, messages_in=1, last_ack_ts, seq=5, zero secrets.
        assert_mode_0600(&cfg.health_file);
        let health_raw = fs::read_to_string(&cfg.health_file).unwrap();
        assert!(!health_raw.contains(tok.expose()));
        let health_json = json::parse(&health_raw).unwrap();
        let hobj = health_json.as_object().unwrap();
        assert_eq!(hobj.get("state").and_then(JsonValue::as_str), Some("STOPPED"));
        assert_eq!(
            hobj.get("messages_in").and_then(JsonValue::as_u64_exact),
            Some(1)
        );
        assert_eq!(hobj.get("seq").and_then(JsonValue::as_u64_exact), Some(5));
        assert_eq!(
            hobj.get("session_active").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(hobj.get("last_ack_ts").and_then(JsonValue::as_f64).is_some());

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn e2e_loopback_ws_reconnect_sends_op6_resume_and_exits_fatally_on_close_4004() {
        let cfg = temp_cfg("e2e-resume", "555666777", "999000111");
        let tok = fake_token();
        let http = MockHttp::new();
        let stop_flag = Arc::new(AtomicBool::new(false));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let resume_url = format!("ws://127.0.0.1:{port}");

        let server = thread::spawn(move || {
            // Connection 1: HELLO -> expect OP 2 IDENTIFY -> send READY + seq 7 -> send OP 7 RECONNECT.
            {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let _ = server_accept_ws(&mut stream);
                server_send_frame(
                    &mut stream,
                    &WsFrame::text(r#"{"op":10,"d":{"heartbeat_interval":60000}}"#),
                );
                let mut sbuf = Vec::new();
                let id_frame = server_recv_frame(&mut stream, &mut sbuf);
                let id_json = json::parse(id_frame.as_text().unwrap()).unwrap();
                assert_eq!(
                    id_json
                        .as_object()
                        .unwrap()
                        .get("op")
                        .and_then(JsonValue::as_u64_exact),
                    Some(2)
                );

                let ready = format!(
                    r#"{{"op":0,"s":7,"t":"READY","d":{{"session_id":"sess-resume-7","resume_gateway_url":"{resume_url}","user":{{"id":"bot-1","username":"chief-rust"}}}}}}"#
                );
                server_send_frame(&mut stream, &WsFrame::text(ready));
                server_send_frame(&mut stream, &WsFrame::text(r#"{"op":7,"d":null}"#));
                let _ = server_recv_frame(&mut stream, &mut sbuf);
            }

            // Connection 2: HELLO -> MUST receive OP 6 RESUME with session_id="sess-resume-7" & seq=7 -> send CLOSE(4004).
            {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let _ = server_accept_ws(&mut stream);
                server_send_frame(
                    &mut stream,
                    &WsFrame::text(r#"{"op":10,"d":{"heartbeat_interval":60000}}"#),
                );
                let mut sbuf = Vec::new();
                let res_frame = server_recv_frame(&mut stream, &mut sbuf);
                let res_json = json::parse(res_frame.as_text().unwrap()).unwrap();
                let robj = res_json.as_object().unwrap();
                assert_eq!(robj.get("op").and_then(JsonValue::as_u64_exact), Some(6));
                let d = robj.get("d").unwrap().as_object().unwrap();
                assert_eq!(
                    d.get("session_id").and_then(JsonValue::as_str),
                    Some("sess-resume-7")
                );
                assert_eq!(d.get("seq").and_then(JsonValue::as_u64_exact), Some(7));

                // Fatal close 4004 -> daemon MUST stop and return exit code 1.
                server_send_frame(
                    &mut stream,
                    &WsFrame::close(Some(4004), "Authentication failed").unwrap(),
                );
            }
        });

        let opts = DaemonOptions {
            initial_backoff_s: 0.02,
            max_backoff_s: 0.1,
            tick_interval_s: 30.0,
            io_timeout_secs: 5,
            poll_slice_ms: 25,
            gateway_url_override: Some(format!("ws://127.0.0.1:{port}/?v=10&encoding=json")),
        };

        let rc = run_daemon_loop(&cfg, &tok, &http, &opts, &stop_flag).unwrap();
        server.join().unwrap();
        assert_eq!(rc, 1, "fatal close 4004 must exit with status 1");

        let health_raw = fs::read_to_string(&cfg.health_file).unwrap();
        assert!(health_raw.contains("\"state\":\"STOPPED\""));
        assert!(health_raw.contains("4004"));
        assert!(!health_raw.contains(tok.expose()));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[derive(Default)]
    struct MockInteractionHttp {
        calls: std::sync::Mutex<Vec<(HttpMethod, String, Option<String>)>>,
    }

    impl HttpTransport for MockInteractionHttp {
        fn request(
            &self,
            method: HttpMethod,
            url: &str,
            _token: &SecretToken,
            json_body: Option<&str>,
            _timeout_secs: u64,
        ) -> Result<HttpResponse, DiscordError> {
            self.calls
                .lock()
                .unwrap()
                .push((method, url.to_string(), json_body.map(str::to_string)));
            Ok(HttpResponse::simple(204, ""))
        }
    }

    #[test]
    fn process_interaction_create_button_select_and_acl() {
        let owner_id = "987654321098765432";
        let cfg = temp_cfg("ix-create", "123456789012345678", owner_id);
        let tok = SecretToken::new("fake_bot_token_12345").unwrap();
        let http = MockInteractionHttp::default();
        let secret_ix_token = "super_secret_ix_token_xyz";

        // 1. Wrong channel -> ignored without callback.
        let wrong_ch = json::parse(&format!(
            r#"{{"id":"111","token":"{secret_ix_token}","type":3,"channel_id":"999999","member":{{"user":{{"id":"{}"}}}},"data":{{"component_type":2,"custom_id":"approve"}}}}"#,
            owner_id
        ))
        .unwrap();
        assert_eq!(
            process_interaction_create(&cfg, &tok, &http, &wrong_ch, "bot999").unwrap(),
            InteractionAction::IgnoredChannel
        );

        // 2. Unauthorized user -> ignored without callback.
        let bad_user = json::parse(&format!(
            r#"{{"id":"112","token":"{secret_ix_token}","type":3,"channel_id":"{}","member":{{"user":{{"id":"777777777777777777"}}}},"data":{{"component_type":2,"custom_id":"approve"}}}}"#,
            cfg.channel_id
        ))
        .unwrap();
        assert_eq!(
            process_interaction_create(&cfg, &tok, &http, &bad_user, "bot999").unwrap(),
            InteractionAction::IgnoredUnallowedUser
        );

        // 3. Bot user -> ignored without callback.
        let bot_user = json::parse(&format!(
            r#"{{"id":"113","token":"{secret_ix_token}","type":3,"channel_id":"{}","member":{{"user":{{"id":"{}","bot":true}}}},"data":{{"component_type":2,"custom_id":"approve"}}}}"#,
            cfg.channel_id, owner_id
        ))
        .unwrap();
        assert_eq!(
            process_interaction_create(&cfg, &tok, &http, &bot_user, "bot999").unwrap(),
            InteractionAction::IgnoredBot
        );
        assert!(http.calls.lock().unwrap().is_empty());

        // 4. Button click (component_type=2) -> POST type=6 + enqueue [Button: ...].
        let btn = json::parse(&format!(
            r#"{{"id":"123456789012345678","token":"{secret_ix_token}","type":3,"channel_id":"{}","member":{{"nick":"syuan-nick","user":{{"id":"{}","username":"syuan"}}}},"data":{{"component_type":2,"custom_id":"deploy_now"}}}}"#,
            cfg.channel_id, owner_id
        ))
        .unwrap();
        let res = process_interaction_create(&cfg, &tok, &http, &btn, "bot999").unwrap();
        match res {
            InteractionAction::Enqueued(rec) => {
                assert_eq!(rec.id, "ix-123456789012345678");
                assert_eq!(rec.author, "syuan-nick");
                assert_eq!(rec.content, "[Button: deploy_now]");
            }
            other => panic!("expected Enqueued button, got {other:?}"),
        }

        // 5. Select menu (component_type=3) -> POST type=6 + enqueue [Select: ...] <values>.
        let sel = json::parse(&format!(
            r#"{{"id":"123456789012345679","token":"{secret_ix_token}","type":3,"channel_id":"{}","user":{{"id":"{}","global_name":"Syuan"}},"data":{{"component_type":3,"custom_id":"pick_model","values":["a","b"]}}}}"#,
            cfg.channel_id, owner_id
        ))
        .unwrap();
        let res2 = process_interaction_create(&cfg, &tok, &http, &sel, "bot999").unwrap();
        match res2 {
            InteractionAction::Enqueued(rec) => {
                assert_eq!(rec.id, "ix-123456789012345679");
                assert_eq!(rec.author, "Syuan");
                assert_eq!(rec.content, "[Select: pick_model] a, b");
            }
            other => panic!("expected Enqueued select, got {other:?}"),
        }

        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(
            calls[0].1,
            format!("{DISCORD_API_BASE}/interactions/123456789012345678/{secret_ix_token}/callback")
        );
        assert_eq!(calls[0].2.as_deref(), Some("{\"type\":6}"));
        assert_eq!(
            calls[1].1,
            format!("{DISCORD_API_BASE}/interactions/123456789012345679/{secret_ix_token}/callback")
        );
        assert_eq!(calls[1].2.as_deref(), Some("{\"type\":6}"));

        // Inbox must NEVER contain interaction token.
        let inbox_raw = fs::read_to_string(&cfg.inbox_file).unwrap();
        assert!(inbox_raw.contains("[Button: deploy_now]"));
        assert!(inbox_raw.contains("[Select: pick_model] a, b"));
        assert!(!inbox_raw.contains(secret_ix_token));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn instant_auto_react_mood_picker_and_gating() {
        let mk = |id: &str, content: &str, images: Vec<&str>, audio: Vec<&str>, files: Vec<&str>| {
            InboxRecord {
                id: id.to_string(),
                ts: "2026-12-27T00:00:00Z".to_string(),
                author: "syuan".to_string(),
                content: content.to_string(),
                images: images.into_iter().map(str::to_string).collect(),
                audio: audio.into_iter().map(str::to_string).collect(),
                files: files.into_iter().map(str::to_string).collect(),
            }
        };

        // Semantic intake classifier: reserves 💭 strictly for thinking/analysis/questions.
        assert_eq!(select_seen_emoji(&mk("1", "聽一下", vec![], vec!["a.ogg"], vec![])), "🎧");
        assert_eq!(select_seen_emoji(&mk("2", "看這張", vec!["a.png"], vec![], vec![])), "🖼️");
        assert_eq!(select_seen_emoji(&mk("2b", "附檔", vec![], vec![], vec!["doc.pdf"])), "📎");
        assert_eq!(select_seen_emoji(&mk("3", "好", vec![], vec![], vec![])), "👌");
        assert_eq!(select_seen_emoji(&mk("4", "OK!", vec![], vec![], vec![])), "👌");
        assert_eq!(select_seen_emoji(&mk("5", "收到。", vec![], vec![], vec![])), "👌");
        assert_eq!(select_seen_emoji(&mk("6", "直播架構怎麼設計？", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("7", "好?", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("8", "這裡壞了卡住", vec![], vec![], vec![])), "🔧");
        assert_eq!(select_seen_emoji(&mk("9", "快去優化 Rust", vec![], vec![], vec![])), "⚡");
        assert_eq!(select_seen_emoji(&mk("10", "效果我很滿意太棒了", vec![], vec![], vec![])), "✨");
        assert_eq!(select_seen_emoji(&mk("11", "哈囉晚安", vec![], vec![], vec![])), "👀");

        // pending-seen.json persistence (0600, exact schema, dedup, TTL pruning, cap=12).
        let dir = temp_cfg("pending-seen", "1", "2").data_dir;
        let pfile = dir.join("pending-seen.json");
        save_pending_seen(&pfile, "9001", "💭", 1000.0).unwrap();
        assert_mode_0600(&pfile);
        // Stale entry older than 3600s is pruned on next save.
        save_pending_seen(&pfile, "9002", "🖼️", 5000.0).unwrap();
        let val = json::parse(&fs::read_to_string(&pfile).unwrap()).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj.get("message_id").and_then(JsonValue::as_str), Some("9002"));
        assert_eq!(obj.get("emoji").and_then(JsonValue::as_str), Some("🖼️"));
        let items = obj.get("items").and_then(JsonValue::as_array).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].as_object().unwrap().get("id").and_then(JsonValue::as_str), Some("9002"));
        // Cap at 12 items.
        for i in 1..=15 {
            save_pending_seen(&pfile, &format!("80{i:02}"), "💭", 5000.0 + i as f64).unwrap();
        }
        let val2 = json::parse(&fs::read_to_string(&pfile).unwrap()).unwrap();
        assert_eq!(val2.as_object().unwrap().get("items").and_then(JsonValue::as_array).unwrap().len(), 12);
        let _ = fs::remove_dir_all(&dir);

        // Gating: enabled by default in prod, disabled in test gateway unless overridden.
        assert!(should_auto_react(false, None));
        assert!(!should_auto_react(true, None));
        assert!(!should_auto_react(false, Some("0")));
        assert!(!should_auto_react(false, Some("off")));
        assert!(should_auto_react(true, Some("1")));
    }

    #[test]
    fn attachment_url_allowlist_filename_sanitize_and_extraction() {
        // Positive URL checks.
        assert!(is_allowed_discord_media_url(
            "https://cdn.discordapp.com/attachments/1/2/a.png?ex=1"
        ));
        assert!(is_allowed_discord_media_url(
            "https://media.discordapp.net/attachments/1/2/b.jpg"
        ));
        // Negative URL checks.
        assert!(!is_allowed_discord_media_url("http://cdn.discordapp.com/a.png"));
        assert!(!is_allowed_discord_media_url("https://cdn.discordapp.com.evil.com/a.png"));
        assert!(!is_allowed_discord_media_url("https://evil@cdn.discordapp.com/a.png"));
        assert!(!is_allowed_discord_media_url("https://example.com/a.png"));
        assert!(!is_allowed_discord_media_url("https://cdn.discordapp.com/a.png\r\n"));

        // Sanitize checks.
        assert_eq!(sanitize_attachment_filename("../../etc/passwd.png"), "passwd.png");
        assert_eq!(sanitize_attachment_filename("weird name (1).jpg"), "weird_name__1_.jpg");
        assert_eq!(sanitize_attachment_filename("..."), "attachment.bin");
        assert_eq!(sanitize_attachment_filename("a\\b\\shot.webp"), "shot.webp");

        // Extraction skips invalid hosts and preserves {msg_id}_{idx}_{safe_name}.
        let payload = json::parse(
            r#"{"attachments":[
                {"url":"https://cdn.discordapp.com/attachments/1/2/img.png","filename":"../img.png"},
                {"url":"https://evil.example/x.png","filename":"x.png"},
                {"url":"https://media.discordapp.net/attachments/1/3/shot.jpg","filename":"shot.jpg"}
            ]}"#,
        )
        .unwrap();
        let items = extract_pending_attachments(&payload, "1586708911262670948");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].saved_name, "1586708911262670948_0_img.png");
        assert_eq!(items[1].saved_name, "1586708911262670948_2_shot.jpg");

        // Download gating: enabled by default in prod, disabled on test gateway override.
        assert!(should_auto_download(false, None));
        assert!(!should_auto_download(true, None));
        assert!(!should_auto_download(false, Some("0")));
        assert!(should_auto_download(true, Some("1")));

        // Audio extension helper for background whisper sidecar transcription.
        assert!(is_audio_attachment_name("123_0_voice.ogg"));
        assert!(is_audio_attachment_name("123_0_CLIP.OPUS"));
        assert!(is_audio_attachment_name("a.mp3"));
        assert!(is_audio_attachment_name("a.m4a"));
        assert!(!is_audio_attachment_name("a.png"));
        assert!(!is_audio_attachment_name("notes.txt"));
        assert!(!is_audio_attachment_name(""));
    }

    #[test]
    fn status_reaction_transitions_stale_reconcile_and_typing_guards() {
        let cfg = temp_cfg("status-lifecycle", "555666", "111222");
        let tok = SecretToken::new("mock-bot-token-lifecycle").unwrap();
        let http = MockHttp::new();
        let pfile = cfg.data_dir.join("pending-seen.json");

        // 1. Seed 💭 (status) + 🖼️ (non-status). Transition working -> preserves 🖼️, swaps 💭 -> ⚙️.
        save_pending_seen(&pfile, "91001", "💭", 1000.0).unwrap();
        save_pending_seen(&pfile, "91002", "🖼️", 1000.0).unwrap();
        let n_work = update_pending_seen_status(&cfg, &tok, &http, "working", 1010.0).unwrap();
        assert_eq!(n_work, 1);
        let calls_w: Vec<(HttpMethod, String)> = http
            .calls
            .borrow()
            .iter()
            .map(|c| (c.0, c.1.split("/reactions/").nth(1).unwrap_or("").to_string()))
            .collect();
        assert_eq!(
            calls_w,
            vec![
                (HttpMethod::Delete, "%F0%9F%92%AD/@me".to_string()),
                (HttpMethod::Put, "%E2%9A%99%EF%B8%8F/@me".to_string()),
            ]
        );
        let items_after_work = read_pending_seen_items(&pfile, 1010.0);
        assert_eq!(items_after_work.len(), 2);
        assert_eq!(items_after_work[0].2, "⚙️");
        assert_eq!(items_after_work[1].2, "🖼️");

        // 2. Transition warn -> swaps ⚙️ -> ⚠️ (🖼️ still preserved).
        http.calls.borrow_mut().clear();
        let n_warn = update_pending_seen_status(&cfg, &tok, &http, "warn", 1020.0).unwrap();
        assert_eq!(n_warn, 1);
        assert_eq!(read_pending_seen_items(&pfile, 1020.0)[0].2, "⚠️");

        // 3. Transition done -> clears transient ⚠️ ONLY; preserves 🖼️ receipt without stamping 👌, removes pending-seen.json, writes typing-stop.ts.
        http.calls.borrow_mut().clear();
        let n_done = update_pending_seen_status(&cfg, &tok, &http, "done", 1030.0).unwrap();
        assert_eq!(n_done, 1);
        assert!(!pfile.exists());
        assert!(read_typing_stop_signal(&cfg.data_dir) >= 1030.0);
        let done_calls: Vec<(HttpMethod, String)> = http
            .calls
            .borrow()
            .iter()
            .map(|c| (c.0, c.1.split("/reactions/").nth(1).unwrap_or("").to_string()))
            .collect();
        assert_eq!(
            done_calls,
            vec![(HttpMethod::Delete, "%E2%9A%A0%EF%B8%8F/@me".to_string())]
        );

        // 3b. Explicit react clears only the targeted message's 💭 and leaves others intact.
        save_pending_seen(&pfile, "91501", "💭", 1040.0).unwrap();
        save_pending_seen(&pfile, "91502", "💭", 1041.0).unwrap();
        http.calls.borrow_mut().clear();
        assert!(!clear_pending_seen_for_message(&cfg, &tok, &http, "99999", 1042.0).unwrap());
        assert!(http.calls.borrow().is_empty());
        assert_eq!(read_pending_seen_items(&pfile, 1042.0).len(), 2);
        assert!(clear_pending_seen_for_message(&cfg, &tok, &http, "91501", 1043.0).unwrap());
        let clear_calls: Vec<(HttpMethod, String)> = http
            .calls
            .borrow()
            .iter()
            .map(|c| (c.0, c.1.split("/reactions/").nth(1).unwrap_or("").to_string()))
            .collect();
        assert_eq!(
            clear_calls,
            vec![(HttpMethod::Delete, "%F0%9F%92%AD/@me".to_string())]
        );
        let rem = read_pending_seen_items(&pfile, 1043.0);
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].0, "91502");
        let _ = fs::remove_file(&pfile);

        // 3c. Semantic intake rotation never repeats the same emoji back-to-back across categories.
        let mk_txt = |c: &str| InboxRecord {
            id: "1".to_string(),
            ts: "0".to_string(),
            author: "syuan".to_string(),
            content: c.to_string(),
            images: vec![],
            audio: vec![],
            files: vec![],
        };
        let r1 = pick_intake_emoji(&mk_txt("好"), &cfg.data_dir, 0);
        let r2 = pick_intake_emoji(&mk_txt("ok"), &cfg.data_dir, 0);
        let r3 = pick_intake_emoji(&mk_txt("收到"), &cfg.data_dir, 0);
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        let b1 = pick_intake_emoji(&mk_txt("壞了"), &cfg.data_dir, 0);
        let b2 = pick_intake_emoji(&mk_txt("bug 卡住"), &cfg.data_dir, 0);
        assert_ne!(b1, b2);
        assert!(!INTAKE_CASUAL_POOL.contains(&"👂"));
        assert!(!INTAKE_CASUAL_POOL.contains(&"😼"));
        assert_eq!(classify_intake_kind(&mk_txt("恩我喜歡")), IntakeKind::Praise);
        assert!(INTAKE_PRAISE_POOL.contains(&pick_intake_emoji(&mk_txt("恩我喜歡"), &cfg.data_dir, 0)));

        // 3d. Self-healing 7s typing loop: fires immediately, refreshes every 7s, stops on signal or max cap.
        let mut fires_cap = 0usize;
        let total_cap = run_typing_loop(
            Duration::from_secs(7),
            Duration::from_secs(21),
            Duration::from_secs(1),
            || fires_cap += 1,
            || false,
            |_| {},
        );
        assert_eq!(fires_cap, 4); // t=0, 7, 14, 21
        assert_eq!(total_cap, 4);
        let mut polls = 0usize;
        let stopped_early = run_typing_loop(
            Duration::from_secs(7),
            Duration::from_secs(90),
            Duration::from_secs(1),
            || {},
            || {
                polls += 1;
                polls >= 3
            },
            |_| {},
        );
        assert_eq!(stopped_early, 1);

        // 3e. Silence-guard env parsing, natural Chinese composition, cooldown, and idle-skip.
        assert_eq!(parse_silence_guard_secs(false, None), Some(12));
        assert_eq!(parse_silence_guard_secs(true, None), None);
        assert_eq!(parse_silence_guard_secs(false, Some("0")), None);
        assert_eq!(parse_silence_guard_secs(true, Some("15")), Some(15));
        let mut snap = pure_fsm::ChatSnapshot::default();
        assert_eq!(compose_silence_nudge(&snap), None, "idle without reason must skip filler");
        snap.state = ChatState::Working;
        snap.reason = "status:working".to_string();
        assert_eq!(compose_silence_nudge(&snap), None, "generic reason must skip filler");
        snap.reason = "編譯 pure-discord".to_string();
        let nudge = evaluate_silence_nudge(&snap, 100.0, 90.0, 0.0, 115.0, 60.0).unwrap();
        assert!(nudge.contains("編譯 pure-discord"));
        assert!(!nudge.contains("收到正在處理中"));
        // Answered (typing_stop_ts >= arrival_ts) -> suppressed.
        assert_eq!(evaluate_silence_nudge(&snap, 100.0, 105.0, 0.0, 115.0, 60.0), None);
        // Inside 60s cooldown -> suppressed.
        assert_eq!(evaluate_silence_nudge(&snap, 100.0, 90.0, 80.0, 115.0, 60.0), None);
        // Past 60s cooldown -> fires.
        assert!(evaluate_silence_nudge(&snap, 100.0, 90.0, 50.0, 115.0, 60.0).is_some());

        // 4. Stale 💭 reconciliation: skip when Working, skip when fresh, heal when Idle & >=90s.
        save_pending_seen(&pfile, "92001", "💭", 2000.0).unwrap();
        http.calls.borrow_mut().clear();
        assert!(!reconcile_stale_thinking_reaction(&cfg, &tok, &http, ChatState::Working, 2500.0, 90.0));
        assert!(!reconcile_stale_thinking_reaction(&cfg, &tok, &http, ChatState::Idle, 2050.0, 90.0));
        assert!(http.calls.borrow().is_empty());
        assert!(reconcile_stale_thinking_reaction(&cfg, &tok, &http, ChatState::Idle, 2100.0, 90.0));
        assert!(!pfile.exists());

        // Only 🖼️ does not trigger stale 💭 reconciliation.
        save_pending_seen(&pfile, "92002", "🖼️", 2000.0).unwrap();
        http.calls.borrow_mut().clear();
        assert!(!reconcile_stale_thinking_reaction(&cfg, &tok, &http, ChatState::Idle, 2500.0, 90.0));
        assert!(http.calls.borrow().is_empty());

        // 5. Typing guards & signal permissions.
        let mk = |c: &str, files: Vec<&str>| InboxRecord {
            id: "1".to_string(),
            ts: "0".to_string(),
            author: "syuan".to_string(),
            content: c.to_string(),
            images: vec![],
            audio: vec![],
            files: files.into_iter().map(str::to_string).collect(),
        };
        assert!(!should_auto_typing(&mk("好", vec![]), false, None));
        assert!(!should_auto_typing(&mk("OK!", vec![]), false, None));
        assert!(should_auto_typing(&mk("幫我查一下", vec![]), false, None));
        assert!(!should_auto_typing(&mk("幫我查一下", vec![]), true, None));
        assert!(should_auto_typing(&mk("幫我查一下", vec![]), true, Some("1")));
        assert!(!should_auto_typing(&mk("幫我查一下", vec![]), false, Some("0")));
        write_typing_stop_signal(&cfg.data_dir, 4242.5);
        assert_mode_0600(&cfg.data_dir.join("typing-stop.ts"));
        assert!((read_typing_stop_signal(&cfg.data_dir) - 4242.5).abs() < 0.001);

        // 6. Media retention pruning removes only stale non-hidden regular files.
        let mdir = cfg.data_dir.join("media");
        fs::create_dir_all(&mdir).unwrap();
        let fresh = mdir.join("fresh.png");
        let hidden = mdir.join(".keep.part");
        fs::write(&fresh, b"fresh").unwrap();
        fs::write(&hidden, b"hidden").unwrap();
        let now_s = now_unix_secs();
        assert_eq!(prune_stale_media_files(&mdir, now_s, DEFAULT_MEDIA_MAX_AGE_S), 0);
        // Simulate 31-day-old file by advancing now_ts past max_age_s.
        assert_eq!(prune_stale_media_files(&mdir, now_s + DEFAULT_MEDIA_MAX_AGE_S + 10.0, DEFAULT_MEDIA_MAX_AGE_S), 1);
        assert!(!fresh.exists());
        assert!(hidden.exists());

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn health_evaluation_and_iso8601_parity() {
        // Known RFC3339 timestamp check.
        let ep = parse_iso8601_to_epoch("2026-12-27T15:00:00.500000+00:00").unwrap();
        assert!((ep - 1_798_383_600.5).abs() < 0.01);
        let ep_tz = parse_iso8601_to_epoch("2026-12-27T23:00:00+08:00").unwrap();
        assert!((ep_tz - 1_798_383_600.0).abs() < 0.01);
        assert!(parse_iso8601_to_epoch("not-a-timestamp").is_none());

        let cfg = temp_cfg("health-eval", "555666", "111222");
        let now = 2_000_000.0;
        // Missing health.json + inactive service -> FAIL.
        let r_bad = evaluate_health(&cfg, now, Some("inactive"), false);
        assert!(!r_bad.ok);
        assert!(r_bad.reasons.iter().any(|r| r.contains("service=inactive")));
        assert!(r_bad.reasons.iter().any(|r| r.contains("health.json missing")));

        // Healthy READY telemetry + caught-up cursor -> PASS.
        let mut h = HealthTelemetry::new(now - 60.0);
        h.state = "READY".to_string();
        h.last_ack_ts = Some(now - 10.0);
        h.heartbeat_ms = Some(123);
        h.session_active = true;
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let r_ok = evaluate_health(&cfg, now, Some("active"), true);
        assert!(r_ok.ok, "reasons={:?}", r_ok.reasons);
        assert!(r_ok.to_json().contains("\"status\":\"PASS\""));

        // Stale heartbeat ACK -> FAIL.
        h.last_ack_ts = Some(now - 120.0);
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let r_stale = evaluate_health(&cfg, now, Some("active"), false);
        assert!(!r_stale.ok);
        assert!(r_stale.reasons.iter().any(|r| r.contains("stale heartbeat ACK")));

        // Unread inbox lag > 180s -> FAIL.
        h.last_ack_ts = Some(now - 5.0);
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let rec = InboxRecord {
            id: "1".to_string(),
            ts: format!("{}", now - 300.0),
            author: "syuan".to_string(),
            content: "hello".to_string(),
            images: vec![],
            audio: vec![],
            files: vec![],
        };
        append_inbox_record(&cfg.inbox_file, &rec).unwrap();
        let r_lag = evaluate_health(&cfg, now, Some("active"), false);
        assert!(!r_lag.ok);
        assert!(r_lag.reasons.iter().any(|r| r.contains("unread inbox lag")));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }
}
