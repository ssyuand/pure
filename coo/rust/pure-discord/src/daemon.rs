//! Live Discord Gateway v10 daemon loop, graceful `SIGTERM`/`SIGINT` shutdown,
//! `MESSAGE_CREATE` dispatch filter -> `inbox.jsonl` (`0600` + `FileLock`),
//! 30-second periodic maintenance tick (watchdog + reconciler + topic sync + `OP 3` presence),
//! atomic `health.json` (`0600`) telemetry, and `--dry-run` preflight.

use crate::config::Config;
use crate::crypto::sha1_hex;
use crate::discord::{
    CHANNEL_TOPIC_MIN_INTERVAL_S, DISCORD_API_BASE, HttpTransport, KeepAliveTransport,
    SecretToken, build_send_payload, delete_reaction, discord_post, fetch_gateway_url,
    load_bot_token, pick_from_pool_persisted, runtime_entropy_seed, send_message_chunks_opts,
    send_reactions, sync_channel_topic_if_due, trigger_typing_once, validate_snowflake_id,
};
use crate::gateway::{
    AuthMode, DEFAULT_GATEWAY_BASE_URL, GatewayError, GatewayEvent, GatewaySession, GatewayUrl,
    HeartbeatTracker, INITIAL_BACKOFF_S, MAX_BACKOFF_S, MAX_MISSED_HEARTBEAT_ACKS,
    SessionDirective, WsConnection, WsEvent, check_openssl_available, parse_gateway_event,
};
use crate::json::{JsonValue, push_json_f64, push_json_str, safe_ts};
use crate::lock::FileLock;
use crate::store::{
    HistoryRecord, PresenceState, STUCK_WORKING_TIMEOUT_S, check_stale_working_state,
    extract_embeds_summary, now_unix_secs, read_presence_or_default, read_snapshot_or_default,
    reconcile_presence, record_history_best_effort,
};
use crate::ws::{build_heartbeat_payload, build_presence_payload};
use pure_fsm::{ChatState, ModelCheckReport, redact_secrets, verify_model, write_atomic_private};
use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const PERIODIC_TICK_INTERVAL_S: f64 = 30.0;
pub const LIVENESS_CHECK_INTERVAL_S: f64 = 5.0;
pub const DEAF_UNREAD_ALERT_SECS: f64 = 25.0;
pub const DEAF_IDLE_PRESENCE_SECS: f64 = 60.0;
pub const STALLED_UNREAD_ALERT_SECS: f64 = 120.0;
pub const DEAF_ALERT_COOLDOWN_S: f64 = 300.0;
pub const DEAF_ALERT_RETRY_BACKOFF_S: f64 = 30.0;
const WAIT_EVENT_PATTERNS: [&str; 2] = ["pure-watch wait-event", "tmux-ai-engine.py wait-event"];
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
    QuickCmd(crate::quick_cmd::QuickCmd, InboxRecord),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReactionAction {
    IgnoredChannel,
    IgnoredBot,
    IgnoredUnallowedUser,
    Enqueued(InboxRecord),
}

fn extract_interaction_author(
    member_obj: Option<&BTreeMapRef<'_>>,
    user_obj: Option<&BTreeMapRef<'_>>,
) -> String {
    member_obj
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
        .to_string()
}

fn extract_modal_fields(ix_data: Option<&BTreeMapRef<'_>>) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let Some(rows) = ix_data
        .and_then(|d| d.get("components"))
        .and_then(JsonValue::as_array)
    else {
        return fields;
    };
    for row in rows {
        let Some(comps) = row
            .as_object()
            .and_then(|r| r.get("components"))
            .and_then(JsonValue::as_array)
        else {
            continue;
        };
        for comp in comps {
            let Some(c_obj) = comp.as_object() else {
                continue;
            };
            let fid = c_obj
                .get("custom_id")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !fid.is_empty() {
                let raw_val = c_obj
                    .get("value")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                fields.push((fid.to_string(), redact_secrets(raw_val)));
            }
        }
    }
    fields
}

/// Processes a Discord Gateway `INTERACTION_CREATE` dispatch payload:
/// - Type 3 (`MESSAGE_COMPONENT`): buttons (`component_type=2`) & select menus (`component_type=3`),
///   ACKed with `{"type":6}` (`DEFERRED_UPDATE_MESSAGE`).
/// - Type 5 (`MODAL_SUBMIT`): extracts `data.components[*].components[*]`, secret-redacts values,
///   ACKed with an ephemeral type 4 reply so Discord closes the modal cleanly.
///
/// Enforces strict channel, bot/self, and fail-closed owner/allowlist ACL.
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

    // 4. Handle interaction type 3 (MESSAGE_COMPONENT) and type 5 (MODAL_SUBMIT).
    let ix_type = obj.get("type").and_then(JsonValue::as_u64_exact).unwrap_or(0);
    if ix_type != 3 && ix_type != 5 {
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
    let custom_id = ix_data
        .and_then(|d| d.get("custom_id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if custom_id.is_empty() {
        return Ok(InteractionAction::IgnoredUnsupported);
    }

    let author = extract_interaction_author(member_obj, user_obj);
    let now_ts = now_unix_secs();
    let ts = format!("{:.3}", now_ts);
    let hist_ts = pure_common::time::utc_now_iso(now_ts);
    let cb_url = format!("{DISCORD_API_BASE}/interactions/{ix_id}/{ix_token}/callback");

    if ix_type == 5 {
        let fields = extract_modal_fields(ix_data);
        let summary_parts: Vec<String> = fields
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| {
                let short: String = v.chars().take(80).collect();
                format!("{k}={short}")
            })
            .collect();
        let summary_str = if summary_parts.is_empty() {
            "(empty)".to_string()
        } else {
            summary_parts.join(" | ")
        };
        let content = format!("[Modal {custom_id}] {summary_str}");

        let cb_payload = "{\"type\":4,\"data\":{\"content\":\"已收到表單，轉交大總管處理中\",\"flags\":64}}";
        if let Err(err) = discord_post(transport, &cb_url, bot_token, cb_payload) {
            let safe_err = err.to_string().replace(ix_token, "[REDACTED]");
            return Err(DaemonError::Gateway(format!(
                "interaction modal callback failed: {}",
                redact_secrets(&safe_err)
            )));
        }

        let record = InboxRecord {
            id: format!("ix-{ix_id}"),
            ts,
            author,
            content,
            images: Vec::new(),
            audio: Vec::new(),
            files: Vec::new(),
        };
        let mut line = String::with_capacity(record.content.len() + 256);
        line.push_str("{\"id\":");
        push_json_str(&mut line, &record.id);
        line.push_str(",\"ts\":");
        push_json_str(&mut line, &record.ts);
        line.push_str(",\"author\":");
        push_json_str(&mut line, &record.author);
        line.push_str(",\"content\":");
        push_json_str(&mut line, &record.content);
        line.push_str(",\"images\":[],\"audio\":[],\"files\":[],\"event_type\":\"modal_submit\",\"custom_id\":");
        push_json_str(&mut line, custom_id);
        line.push_str(",\"fields\":{");
        for (idx, (k, v)) in fields.iter().enumerate() {
            if idx > 0 {
                line.push(',');
            }
            push_json_str(&mut line, k);
            line.push(':');
            push_json_str(&mut line, v);
        }
        line.push_str("}}");
        append_inbox_json_line(&cfg.inbox_file, &line)?;
        record_history_best_effort(
            &cfg.history_file,
            &HistoryRecord {
                id: record.id.clone(),
                ts: hist_ts,
                author: record.author.clone(),
                author_id: user_id.to_string(),
                is_bot: false,
                is_webhook: false,
                channel_id: ev_ch.to_string(),
                content: record.content.clone(),
                images: Vec::new(),
                audio: Vec::new(),
                files: Vec::new(),
                source: "interaction".to_string(),
                embeds_text: String::new(),
            },
        );
        return Ok(InteractionAction::Enqueued(record));
    }

    let component_type = ix_data
        .and_then(|d| d.get("component_type"))
        .and_then(JsonValue::as_u64_exact)
        .unwrap_or(2);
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
    if let Err(err) = discord_post(transport, &cb_url, bot_token, "{\"type\":6}") {
        let safe_err = err.to_string().replace(ix_token, "[REDACTED]");
        return Err(DaemonError::Gateway(format!(
            "interaction callback failed: {}",
            redact_secrets(&safe_err)
        )));
    }

    // 6. Enqueue to inbox.jsonl (0600 + FileLock).
    let record = InboxRecord {
        id: format!("ix-{ix_id}"),
        ts,
        author,
        content,
        images: Vec::new(),
        audio: Vec::new(),
        files: Vec::new(),
    };
    append_inbox_record(&cfg.inbox_file, &record)?;
    record_history_best_effort(
        &cfg.history_file,
        &HistoryRecord {
            id: record.id.clone(),
            ts: hist_ts,
            author: record.author.clone(),
            author_id: user_id.to_string(),
            is_bot: false,
            is_webhook: false,
            channel_id: ev_ch.to_string(),
            content: record.content.clone(),
            images: Vec::new(),
            audio: Vec::new(),
            files: Vec::new(),
            source: "interaction".to_string(),
            embeds_text: String::new(),
        },
    );
    Ok(InteractionAction::Enqueued(record))
}

fn lookup_history_preview(history_file: &Path, target_mid: &str, max_lines: usize, max_chars: usize) -> String {
    let target = target_mid.trim();
    if target.is_empty() {
        return String::new();
    }
    let Ok(raw) = fs::read_to_string(history_file) else {
        return String::new();
    };
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    for line in lines.iter().rev().take(max_lines) {
        let Ok(val) = crate::json::parse(line) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let id = obj.get("id").and_then(JsonValue::as_str).map(str::trim).unwrap_or("");
        if id != target {
            continue;
        }
        let text = obj
            .get("content")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("embeds_text")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");
        if text.is_empty() {
            return String::new();
        }
        let single_line: String = text
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .take(max_chars)
            .collect();
        return redact_secrets(single_line.trim());
    }
    String::new()
}

/// Processes a Discord Gateway `MESSAGE_REACTION_ADD` dispatch payload with strict
/// channel filter, bot/self guard, and fail-closed owner/allowlist ACL, appending a
/// compact reaction event matching `chief-discord.py`'s shape to `cfg.inbox_file`.
pub fn process_reaction_add(
    cfg: &Config,
    data: &JsonValue,
    bot_user_id: &str,
) -> Result<ReactionAction, DaemonError> {
    let Some(obj) = data.as_object() else {
        return Ok(ReactionAction::IgnoredChannel);
    };

    // 1. Strict channel filter.
    let expected_ch = cfg.channel_id.trim();
    let ev_ch = obj
        .get("channel_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if expected_ch.is_empty() || ev_ch != expected_ch {
        return Ok(ReactionAction::IgnoredChannel);
    }

    // 2. Anti-loop bot & self guard.
    let user_id = obj
        .get("user_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    let member_obj = obj.get("member").and_then(JsonValue::as_object);
    let user_obj = member_obj
        .and_then(|m| m.get("user"))
        .and_then(JsonValue::as_object);
    let is_bot = user_obj
        .and_then(|u| u.get("bot"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if user_id.is_empty()
        || is_bot
        || (!bot_user_id.trim().is_empty() && user_id == bot_user_id.trim())
    {
        return Ok(ReactionAction::IgnoredBot);
    }

    // 3. Fail-closed authorization guard.
    if !cfg.is_authorized_user(user_id) {
        return Ok(ReactionAction::IgnoredUnallowedUser);
    }

    // 4. Extract emoji and author.
    let emoji_obj = obj.get("emoji").and_then(JsonValue::as_object);
    let emoji_name = emoji_obj
        .and_then(|e| e.get("name"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    let emoji_id = emoji_obj
        .and_then(|e| e.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    let emoji = if !emoji_id.is_empty() && !emoji_name.is_empty() {
        format!(":{emoji_name}:")
    } else if !emoji_name.is_empty() {
        emoji_name.to_string()
    } else {
        "reaction".to_string()
    };

    let author = extract_interaction_author(member_obj, user_obj);
    let target_mid = obj
        .get("message_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let target_preview = lookup_history_preview(&cfg.history_file, &target_mid, 100, 80);
    let content = if !target_preview.is_empty() {
        format!("[Reaction {emoji} on: {target_preview}]")
    } else {
        format!("[Reaction {emoji} on msg {target_mid}]")
    };

    let now_s = now_unix_secs();
    let now_ms = (now_s * 1000.0).max(0.0) as u64;
    let hash6: String = sha1_hex(emoji.as_bytes()).chars().take(6).collect();
    let rid = format!("react_{target_mid}_{user_id}_{hash6}_{now_ms}");
    let ts = format!("{now_s:.3}");

    let record = InboxRecord {
        id: rid,
        ts,
        author,
        content,
        images: Vec::new(),
        audio: Vec::new(),
        files: Vec::new(),
    };

    let mut line = String::with_capacity(record.content.len() + 256);
    line.push_str("{\"id\":");
    push_json_str(&mut line, &record.id);
    line.push_str(",\"ts\":");
    push_json_str(&mut line, &record.ts);
    line.push_str(",\"author\":");
    push_json_str(&mut line, &record.author);
    line.push_str(",\"author_id\":");
    push_json_str(&mut line, user_id);
    line.push_str(",\"content\":");
    push_json_str(&mut line, &record.content);
    line.push_str(",\"images\":[],\"audio\":[],\"files\":[],\"kind\":\"reaction\",\"emoji\":");
    push_json_str(&mut line, &emoji);
    line.push_str(",\"target_message_id\":");
    push_json_str(&mut line, &target_mid);
    line.push_str(",\"target_preview\":");
    push_json_str(&mut line, &target_preview);
    line.push('}');
    append_inbox_json_line(&cfg.inbox_file, &line)?;
    Ok(ReactionAction::Enqueued(record))
}

/// Returns true when a `MESSAGE_CREATE` payload was authored by this bot itself
/// (non-webhook) inside the configured target channel.
pub fn is_own_bot_channel_message(cfg: &Config, data: &JsonValue, bot_user_id: &str) -> bool {
    let bot_uid = bot_user_id.trim();
    let expected_ch = cfg.channel_id.trim();
    if bot_uid.is_empty() || expected_ch.is_empty() {
        return false;
    }
    let Some(obj) = data.as_object() else {
        return false;
    };
    let msg_ch = obj
        .get("channel_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if msg_ch != expected_ch {
        return false;
    }
    if let Some(wh) = obj.get("webhook_id") {
        let is_webhook = match wh {
            JsonValue::Null => false,
            JsonValue::String(s) => !s.trim().is_empty(),
            _ => true,
        };
        if is_webhook {
            return false;
        }
    }
    let author_id = obj
        .get("author")
        .and_then(JsonValue::as_object)
        .and_then(|a| a.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    author_id == bot_uid
}

/// Auto-clears typing and pending transient status reactions (`💭`/`⚙️`/`⚠️`) when
/// the bot's own message appears in the target channel, unless `no-settle-guard.json`
/// is active within TTL. Leaves semantic/explicit reactions untouched.
pub fn handle_own_bot_message_create<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    data: &JsonValue,
    bot_user_id: &str,
    now_ts: f64,
) -> bool {
    if !is_own_bot_channel_message(cfg, data, bot_user_id) {
        return false;
    }
    if is_no_settle_active(&cfg.data_dir, now_ts) {
        return false;
    }
    write_typing_stop_signal(&cfg.data_dir, now_ts);
    let _ = update_pending_seen_status(cfg, token, transport, "done", now_ts);
    true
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
    append_inbox_json_line(path, &record.to_json())
}

fn append_inbox_json_line(path: &Path, json_line: &str) -> Result<(), DaemonError> {
    let _lock = FileLock::acquire(path)
        .map_err(|e| DaemonError::Storage(format!("inbox lock failed: {e}")))?;
    ensure_private_parent(path)?;
    let mut line = String::with_capacity(json_line.len() + 1);
    line.push_str(json_line);
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    let mut file = opts
        .open(path)
        .map_err(|e| DaemonError::Storage(format!("open inbox failed: {e}")))?;
    #[cfg(unix)]
    {
        let meta = file
            .metadata()
            .map_err(|e| DaemonError::Storage(format!("fstat inbox failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(DaemonError::Storage("refusing non-regular inbox file".to_string()));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| DaemonError::Storage(format!("chmod inbox 0600 failed: {e}")))?;
    }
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

    // 2. Classify webhook / bot / self before ACL so #chief bot/webhook traffic
    // is still recorded in history.jsonl (while never enqueuing to inbox.jsonl).
    let is_webhook = obj.get("webhook_id").is_some_and(|wh| match wh {
        JsonValue::Null => false,
        JsonValue::String(s) => !s.trim().is_empty(),
        _ => true,
    });
    let author_obj = obj.get("author").and_then(JsonValue::as_object);
    let author_id = author_obj
        .and_then(|a| a.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    let is_bot = author_obj
        .and_then(|a| a.get("bot"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
        || (!bot_user_id.trim().is_empty() && author_id == bot_user_id.trim());

    // 3. Fail-closed authorization guard for non-bot, non-webhook users (matches chief-discord.py).
    if !is_webhook && !is_bot && !cfg.is_authorized_user(author_id) {
        return Ok(MessageAction::IgnoredUnallowedUser);
    }

    // 4. Extract fields & attachments.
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
        .unwrap_or_else(|| pure_common::time::utc_now_iso(now_unix_secs()));
    let default_author = if is_bot || is_webhook {
        "unknown"
    } else {
        "syuan"
    };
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
        .unwrap_or(default_author)
        .to_string();
    let content = obj
        .get("content")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let embeds_text = extract_embeds_summary(obj.get("embeds"));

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

    let has_body = !content.trim().is_empty()
        || !embeds_text.is_empty()
        || !images.is_empty()
        || !audio.is_empty()
        || !files.is_empty();
    if has_body {
        record_history_best_effort(
            &cfg.history_file,
            &HistoryRecord {
                id: id.clone(),
                ts: ts.clone(),
                author: author.clone(),
                author_id: author_id.to_string(),
                is_bot,
                is_webhook,
                channel_id: msg_ch.to_string(),
                content: content.clone(),
                images: images.clone(),
                audio: audio.clone(),
                files: files.clone(),
                source: "gateway".to_string(),
                embeds_text,
            },
        );
    }

    // 5. Anti-loop webhook & bot guards (recorded above, NEVER enqueued to inbox.jsonl).
    if is_webhook {
        return Ok(MessageAction::IgnoredWebhook);
    }
    if is_bot {
        return Ok(MessageAction::IgnoredBot);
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
    if record.images.is_empty()
        && record.audio.is_empty()
        && record.files.is_empty()
        && let Some(cmd) = crate::quick_cmd::parse_quick_cmd(&record.content)
    {
        return Ok(MessageAction::QuickCmd(cmd, record));
    }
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
pub const DEFAULT_NO_SETTLE_GUARD_SECS: f64 = 10.0;
pub const TYPING_REFRESH_INTERVAL_SECS: u64 = 7;
pub const TYPING_MAX_DURATION_SECS: u64 = 90;
pub const DEFAULT_SILENCE_GUARD_SECS: u64 = 0;
pub const SILENCE_NUDGE_COOLDOWN_S: f64 = 60.0;

static ACTIVE_MESSAGE_GEN: AtomicU64 = AtomicU64::new(0);

fn strip_vs16(s: &str) -> String {
    s.trim().replace('\u{FE0F}', "")
}

fn is_status_emoji(emoji: &str) -> bool {
    matches!(
        strip_vs16(emoji).as_str(),
        "💭" | "\u{2699}" | "\u{26A0}"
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

/// Writes Unix epoch stop timestamp to `<data_dir>/typing-stop.ts` (`0600`)
/// so any active typing indicator exits cleanly without ghost typing.
/// Note: Rust `pure-discord` uses Unix epoch seconds consistently across write/read/compare;
/// legacy Python `chief-discord.py` writes `time.monotonic()` to the same file.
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

/// Records a short TTL window in `<data_dir>/no-settle-guard.json` (`0600`) so the
/// daemon's own `MESSAGE_CREATE` echo handler skips clearing pending status emojis
/// for `--no-settle` sends.
pub fn mark_no_settle_window(data_dir: &Path, duration_s: f64, now_ts: f64) {
    let path = data_dir.join("no-settle-guard.json");
    let until = safe_ts(now_ts + duration_s.max(1.0));
    let mut out = String::with_capacity(48);
    out.push_str("{\"until\":");
    push_json_f64(&mut out, until);
    out.push_str("}\n");
    let _ = write_atomic_private(&path, out.as_bytes());
}

/// Clears `<data_dir>/no-settle-guard.json` immediately so a normal settling `send`
/// or `status done` within the 10s guard window is never suppressed by a stale guard.
pub fn clear_no_settle_window(data_dir: &Path) {
    let path = data_dir.join("no-settle-guard.json");
    let _ = fs::remove_file(path);
}

/// Returns `true` when `<data_dir>/no-settle-guard.json` is active at `now_ts`.
pub fn is_no_settle_active(data_dir: &Path, now_ts: f64) -> bool {
    let path = data_dir.join("no-settle-guard.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = crate::json::parse(&raw) else {
        return false;
    };
    val.as_object()
        .and_then(|o| o.get("until"))
        .and_then(JsonValue::as_f64)
        .is_some_and(|until| until >= safe_ts(now_ts))
}

/// Reads up to the last `max_bytes` of `path`, returning `(bytes, start_offset)`.
fn read_tail_bytes(path: &Path, max_bytes: u64) -> Option<(Vec<u8>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start)).ok()?;
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).ok()?;
    Some((buf, start))
}

/// Returns the most recent valid Discord snowflake ID from `inbox.jsonl`, or `None`.
/// Reads tail windows starting at 64 KiB (avoiding full-file reads on steady state).
pub fn latest_inbox_message_id(inbox_file: &Path) -> Option<String> {
    let mut window: u64 = 64 * 1024;
    loop {
        let (bytes, start) = read_tail_bytes(inbox_file, window)?;
        let raw = String::from_utf8_lossy(&bytes);
        let mut lines = raw.lines();
        if start > 0 {
            // Skip potentially truncated first line when starting mid-file.
            let _ = lines.next();
        }
        for line in lines.rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = crate::json::parse(trimmed) else {
                continue;
            };
            let Some(id) = val
                .as_object()
                .and_then(|o| o.get("id"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
            else {
                continue;
            };
            if let Ok(valid) = validate_snowflake_id(id) {
                return Some(valid);
            }
        }
        if start == 0 {
            return None;
        }
        window = window.saturating_mul(4);
    }
}

/// Reads the last `limit` valid JSON records from `history.jsonl` (clamped to `1..=500`).
/// Reads tail windows starting at 256 KiB and widens only if fewer than `limit` records exist.
pub fn read_history_tail(history_file: &Path, limit: usize) -> Vec<JsonValue> {
    let cap = limit.clamp(1, 500);
    let mut window: u64 = 256 * 1024;
    loop {
        let Some((bytes, start)) = read_tail_bytes(history_file, window) else {
            return Vec::new();
        };
        let raw = String::from_utf8_lossy(&bytes);
        let mut lines = raw.lines();
        if start > 0 {
            // Skip potentially truncated first line when starting mid-file.
            let _ = lines.next();
        }
        let mut records = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = crate::json::parse(trimmed)
                && val.as_object().is_some()
            {
                records.push(val);
            }
        }
        if records.len() >= cap || start == 0 {
            let skip = records.len().saturating_sub(cap);
            return records.into_iter().skip(skip).collect();
        }
        window = window.saturating_mul(4);
    }
}

/// Formats `history.jsonl` tail as compact JSON array.
pub fn format_history_json(records: &[JsonValue]) -> String {
    let mut out = String::with_capacity(records.len() * 160 + 2);
    out.push('[');
    for (idx, val) in records.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        crate::json::push_json_value(&mut out, val);
    }
    out.push(']');
    out
}

/// Formats `history.jsonl` tail in human-readable form matching `chief-discord.py`.
pub fn format_history_human(records: &[JsonValue]) -> String {
    if records.is_empty() {
        return "(no #chief Discord history recorded yet)\n".to_string();
    }
    let mut out = String::with_capacity(records.len() * 120);
    for r in records {
        let Some(obj) = r.as_object() else {
            continue;
        };
        let raw_ts = obj.get("ts").and_then(JsonValue::as_str).unwrap_or("");
        let ts: String = raw_ts.chars().take(19).collect::<String>().replace('T', " ");
        let is_webhook = obj
            .get("is_webhook")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let is_bot = obj
            .get("is_bot")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let role = if is_webhook {
            "webhook"
        } else if is_bot {
            "bot"
        } else {
            "human"
        };
        let author = obj
            .get("author")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let content = obj
            .get("content")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        if content.is_empty() {
            out.push_str(&format!("[{ts}] ({role}) {author}:\n"));
        } else {
            out.push_str(&format!("[{ts}] ({role}) {author}: {content}\n"));
        }
    }
    out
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

/// Maximum concurrent detached `MESSAGE_CREATE` side-effect worker threads.
pub const MAX_SIDE_WORKERS: usize = 16;
/// Separate cap for slow Whisper STT workers so they never starve fast reactions/replies.
pub const MAX_STT_WORKERS: usize = 2;

static ACTIVE_SIDE_WORKERS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_STT_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// Non-blocking RAII concurrency permit backed by an `AtomicUsize` CAS loop.
pub struct WorkerPermit {
    counter: &'static AtomicUsize,
}

impl WorkerPermit {
    /// Attempts to acquire one slot against `counter` without blocking.
    /// Returns `None` if `counter` is already at or above `max`.
    pub fn try_acquire(counter: &'static AtomicUsize, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self { counter }),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Acquires a non-blocking permit for general `MESSAGE_CREATE` side-effect workers.
pub fn try_acquire_side_worker() -> Option<WorkerPermit> {
    WorkerPermit::try_acquire(&ACTIVE_SIDE_WORKERS, MAX_SIDE_WORKERS)
}

/// Acquires a non-blocking permit for slow audio STT sidecar workers.
pub fn try_acquire_stt_worker() -> Option<WorkerPermit> {
    WorkerPermit::try_acquire(&ACTIVE_STT_WORKERS, MAX_STT_WORKERS)
}

fn spawn_with_permit<F>(name: &str, permit: WorkerPermit, f: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    match std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let _permit = permit;
            f();
        }) {
        Ok(_) => true,
        Err(err) => {
            eprintln!("[pure-discord] failed spawning {name} thread: {err}");
            false
        }
    }
}

fn spawn_side_worker<F>(name: &str, f: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    let Some(permit) = try_acquire_side_worker() else {
        eprintln!(
            "[pure-discord] side-worker pool saturated ({MAX_SIDE_WORKERS}); skipping {name}"
        );
        return false;
    };
    spawn_with_permit(name, permit, f)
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
    spawn_side_worker("pure-typing", move || {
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

/// Parses `PURE_DISCORD_SILENCE_GUARD_SECS` (default `0` = disabled; opt-in via env > 0).
pub fn parse_silence_guard_secs(_is_test_gateway: bool, env_val: Option<&str>) -> Option<u64> {
    match env_val.map(str::trim) {
        Some("0") | Some("false") | Some("FALSE") | Some("off") | Some("OFF") => None,
        Some(raw) if !raw.is_empty() => raw.parse::<u64>().ok().and_then(|v| {
            if v == 0 { None } else { Some(v.clamp(1, 300)) }
        }),
        _ => {
            if DEFAULT_SILENCE_GUARD_SECS == 0 {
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

const MAX_NON_SETTLING_ECHO_IDS: usize = 64;
static NON_SETTLING_ECHO_IDS: std::sync::Mutex<VecDeque<String>> =
    std::sync::Mutex::new(VecDeque::new());

/// Records a daemon-originated non-settling message or reference ID (e.g., silence guard
/// or deaf alert) so its own `MESSAGE_CREATE` echo never settles FSM state, clears `💭`,
/// or pollutes reply-lag telemetry.
pub fn record_non_settling_echo(id: &str) {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut guard = NON_SETTLING_ECHO_IDS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.iter().any(|existing| existing == trimmed) {
        return;
    }
    while guard.len() >= MAX_NON_SETTLING_ECHO_IDS {
        guard.pop_front();
    }
    guard.push_back(trimmed.to_string());
}

/// Consumes a tracked daemon-originated non-settling echo ID once.
pub fn take_non_settling_echo(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut guard = NON_SETTLING_ECHO_IDS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = guard.iter().position(|existing| existing == trimmed) {
        guard.remove(pos);
        true
    } else {
        false
    }
}

/// Returns `true` when an own-bot `MESSAGE_CREATE` echo belongs to a daemon-originated
/// non-settling reply/alert (`quick_cmd`, silence guard, or deaf alert) and consumes it.
pub fn consume_non_settling_bot_echo(bot_msg_id: Option<&str>, ref_id: Option<&str>) -> bool {
    if ref_id.is_some_and(crate::quick_cmd::take_quick_cmd_echo) {
        return true;
    }
    if bot_msg_id.is_some_and(take_non_settling_echo) {
        return true;
    }
    if ref_id.is_some_and(take_non_settling_echo) {
        return true;
    }
    false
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
                | "inbox"
                | "processing"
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
    spawn_side_worker("pure-silence-guard", move || {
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
            // Pre-record ref_id so the echo never settles state, clears `💭`, or pollutes reply lag.
            record_non_settling_echo(&msg_id);
            // Persist cooldown only on success so transient failures can retry next message.
            if discord_post(&tr_clone, &url, &tok_clone, &payload).is_ok() {
                write_last_silence_nudge_ts(&cfg_clone.data_dir, now_ts);
            } else {
                take_non_settling_echo(&msg_id);
            }
        });
}

/// Swaps active 3-stage status reactions (`💭`, `⚙️`, `⚠️`) in `pending-seen.json`
/// natively in Rust (`working` -> `⚙️`, `warn` -> `⚠️`, `done` -> clears transient status).
pub fn update_pending_seen_status<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    status: &str,
    now_ts: f64,
) -> Result<usize, DaemonError> {
    update_pending_seen_status_inner(cfg, token, transport, status, now_ts, None, false)
}

/// Like [`update_pending_seen_status`], with optional explicit `--msg ID` target and
/// fallback to the latest valid Discord snowflake in `inbox.jsonl` when `pending-seen.json`
/// has no active status emoji.
pub fn update_pending_seen_status_with_target<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    status: &str,
    now_ts: f64,
    target_msg: Option<&str>,
) -> Result<usize, DaemonError> {
    update_pending_seen_status_inner(cfg, token, transport, status, now_ts, target_msg, true)
}

fn update_pending_seen_status_inner<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    status: &str,
    now_ts: f64,
    target_msg: Option<&str>,
    fallback_to_latest_inbox: bool,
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
    let now_s = safe_ts(now_ts);
    let path = cfg.data_dir.join("pending-seen.json");

    // Explicit --msg target path.
    if let Some(raw_mid) = target_msg {
        let mid = validate_snowflake_id(raw_mid)
            .map_err(|_| DaemonError::Config(format!("invalid --msg id '{raw_mid}'")))?;
        if is_done {
            let cleared = clear_pending_seen_for_message(cfg, token, transport, &mid, now_s)?;
            if !cleared {
                for em in [SEEN_EMOJI_THINKING, SEEN_EMOJI_WORKING, SEEN_EMOJI_WARN] {
                    let _ = delete_reaction(cfg, token, transport, &mid, em);
                }
            }
            return Ok(1);
        }
        let _lock = FileLock::acquire(&path)
            .map_err(|e| DaemonError::Storage(format!("pending-seen lock failed: {e}")))?;
        let mut items = read_pending_seen_items(&path, now_s);
        let mut found = false;
        for (item_id, item_ts, old_em) in &mut items {
            if item_id == &mid {
                found = true;
                if is_status_emoji(old_em) && old_em != target_em {
                    let _ = delete_reaction(cfg, token, transport, &mid, old_em);
                }
                if old_em != target_em {
                    let _ = send_reactions(
                        cfg,
                        token,
                        transport,
                        &mid,
                        &[target_em.to_string()],
                        0,
                    );
                    *old_em = target_em.to_string();
                    *item_ts = now_s;
                }
            }
        }
        if !found {
            for em in [SEEN_EMOJI_THINKING, SEEN_EMOJI_WORKING, SEEN_EMOJI_WARN] {
                if em != target_em {
                    let _ = delete_reaction(cfg, token, transport, &mid, em);
                }
            }
            let _ = send_reactions(cfg, token, transport, &mid, &[target_em.to_string()], 0);
            items.push((mid, now_s, target_em.to_string()));
            if items.len() > PENDING_SEEN_MAX_ITEMS {
                let drop_n = items.len() - PENDING_SEEN_MAX_ITEMS;
                items.drain(0..drop_n);
            }
        }
        write_pending_seen_items(&path, &items, now_s)?;
        return Ok(1);
    }

    let mut updated = 0usize;
    if path.exists() {
        let _lock = FileLock::acquire(&path)
            .map_err(|e| DaemonError::Storage(format!("pending-seen lock failed: {e}")))?;
        let mut items = read_pending_seen_items(&path, now_s);
        if items.is_empty() {
            let _ = fs::remove_file(&path);
        } else if is_done {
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
    }

    // Fallback to latest valid user message in inbox.jsonl when pending-seen.json has no status emoji.
    if fallback_to_latest_inbox
        && !is_done
        && updated == 0
        && let Some(latest_mid) = latest_inbox_message_id(&cfg.inbox_file)
    {
        let _lock = FileLock::acquire(&path)
            .map_err(|e| DaemonError::Storage(format!("pending-seen lock failed: {e}")))?;
        let mut items = read_pending_seen_items(&path, now_s);
        let already_target = items
            .iter()
            .any(|(id, _, em)| id == &latest_mid && em == target_em);
        if !already_target {
            for em in [SEEN_EMOJI_THINKING, SEEN_EMOJI_WORKING, SEEN_EMOJI_WARN] {
                if em != target_em {
                    let _ = delete_reaction(cfg, token, transport, &latest_mid, em);
                }
            }
            let _ = send_reactions(
                cfg,
                token,
                transport,
                &latest_mid,
                &[target_em.to_string()],
                0,
            );
            items.retain(|(id, _, _)| id != &latest_mid);
            items.push((latest_mid, now_s, target_em.to_string()));
            if items.len() > PENDING_SEEN_MAX_ITEMS {
                let drop_n = items.len() - PENDING_SEEN_MAX_ITEMS;
                items.drain(0..drop_n);
            }
            write_pending_seen_items(&path, &items, now_s)?;
            updated = 1;
        }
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

/// Clears ONLY `💭` (thinking) on a specific replied message while preserving `⚙️`
/// working gear, `⚠️` warn, media receipts, and all other pending messages.
/// Used by `--no-settle --reply-to <id>` so immediate acks drop hanging `💭` without
/// disturbing active `WORKING` status reactions.
pub fn clear_thinking_seen_for_message<T: HttpTransport>(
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

    let mut cleared = false;
    let mut kept = Vec::with_capacity(items.len());
    for item in items {
        if item.0 == target && item.2 == SEEN_EMOJI_THINKING {
            let _ = delete_reaction(cfg, token, transport, &item.0, SEEN_EMOJI_THINKING);
            cleared = true;
        } else {
            kept.push(item);
        }
    }
    if !cleared {
        return Ok(false);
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

/// Returns `true` when `content` is a pure short closing/goodnight acknowledgement
/// (after trimming whitespace and trailing ASCII/CJK punctuation). Used to skip `💭`
/// intake reactions on text-only closing messages.
pub fn is_closing_ack(content: &str) -> bool {
    const CLOSING_ACKS: &[&str] = &[
        "晚安",
        "灣安",
        "晚安啦",
        "晚安喔",
        "早點睡",
        "掰",
        "掰掰",
        "goodnight",
        "gn",
        "bye",
        "byebye",
    ];
    let trimmed = content.trim().trim_end_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '!' | '！' | '。' | '.' | '~' | '～' | '?' | '？' | '…'
            )
    });
    if trimmed.is_empty() {
        return false;
    }
    CLOSING_ACKS.contains(&trimmed.to_ascii_lowercase().as_str())
}

/// Returns `true` when the `💭` intake reaction should be skipped because the message
/// is a pure closing ack with no attached images, audio, or files.
pub fn should_skip_closing_ack_react(record: &InboxRecord) -> bool {
    record.images.is_empty()
        && record.audio.is_empty()
        && record.files.is_empty()
        && is_closing_ack(&record.content)
}

/// Default burst-dedup window (seconds) so rapid follow-up text lines do not each get stamped with `💭`.
pub const DEFAULT_THINKING_BURST_DEDUP_SECS: f64 = 10.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntakeKind {
    Audio,
    Image,
    File,
    QuietAck,
    Thinking,
}

/// Clean intake classifier: media receipts for attachments, quiet ack for wrap-ups,
/// and `💭` for all other active text messages (expressive moods are chosen by Chief).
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
    if is_quiet_wrapup_message(record.content.trim()) {
        return IntakeKind::QuietAck;
    }
    IntakeKind::Thinking
}

/// Deterministic primary receipt emoji for each intake category.
pub fn select_seen_emoji(record: &InboxRecord) -> &'static str {
    match classify_intake_kind(record) {
        IntakeKind::Audio => SEEN_EMOJI_AUDIO,
        IntakeKind::Image => SEEN_EMOJI_IMAGE,
        IntakeKind::File => SEEN_EMOJI_FILE,
        IntakeKind::QuietAck => INTAKE_QUIET_POOL[0],
        IntakeKind::Thinking => SEEN_EMOJI_THINKING,
    }
}

/// Returns true when `pending-seen.json` already holds an active `💭` recorded within `window_s`.
pub fn has_recent_pending_thinking(path: &Path, now_ts: f64, window_s: f64) -> bool {
    if window_s <= 0.0 || !path.is_file() {
        return false;
    }
    let now_s = safe_ts(now_ts);
    read_pending_seen_items(path, now_s)
        .iter()
        .any(|(_, ts, em)| em == SEEN_EMOJI_THINKING && (now_s - *ts) < window_s)
}

/// Selects the intake receipt emoji: exact media icon, non-repeating quiet ack, or `💭`.
pub fn pick_intake_emoji(record: &InboxRecord, data_dir: &Path, seed: usize) -> String {
    match classify_intake_kind(record) {
        IntakeKind::Audio => SEEN_EMOJI_AUDIO.to_string(),
        IntakeKind::Image => SEEN_EMOJI_IMAGE.to_string(),
        IntakeKind::File => SEEN_EMOJI_FILE.to_string(),
        IntakeKind::QuietAck => {
            let mixed = runtime_entropy_seed(&record.id, seed);
            pick_from_pool_persisted(data_dir, "_intake_quiet", INTAKE_QUIET_POOL, mixed).to_string()
        }
        IntakeKind::Thinking => SEEN_EMOJI_THINKING.to_string(),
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

const STT_TIMEOUT_SECS: u64 = 120;
const SYSTEMCTL_TIMEOUT_SECS: u64 = 3;

fn run_cmd_bounded(mut cmd: std::process::Command, timeout: Duration) -> Option<(i32, Vec<u8>)> {
    use std::io::Read as _;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let out_h = child.stdout.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let err_h = child.stderr.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break None,
        }
    };
    let out = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let _ = err_h.and_then(|h| h.join().ok());
    Some((status.and_then(|s| s.code()).unwrap_or(-1), out))
}

fn spawn_audio_sidecar_stt(audio_path: std::path::PathBuf) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let py_bin = std::path::PathBuf::from(home).join(".local/share/whisper-venv/bin/python");
    if !py_bin.is_file() {
        return;
    }
    let Some(permit) = try_acquire_stt_worker() else {
        eprintln!(
            "[pure-discord] stt-worker pool saturated ({MAX_STT_WORKERS}); skipping pure-voice-stt"
        );
        return;
    };
    spawn_with_permit("pure-voice-stt", permit, move || {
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
            let mut cmd = std::process::Command::new(&py_bin);
            cmd.args(["-c", script]).arg(&audio_path);
            let Some((rc, stdout)) = run_cmd_bounded(cmd, Duration::from_secs(STT_TIMEOUT_SECS))
            else {
                return;
            };
            if rc != 0 {
                return;
            }
            let text = String::from_utf8_lossy(&stdout).trim().to_string();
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
    spawn_side_worker("pure-media-dl", move || {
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
                    .stdin(std::process::Stdio::null())
                    .args([
                        "-q",
                        "-fsSL",
                        "--proto",
                        "=https",
                        "--proto-redir",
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

const MAX_AUTO_INTAKE_REACTIONS: usize = 64;
static AUTO_INTAKE_REACTIONS: std::sync::Mutex<VecDeque<(String, String)>> =
    std::sync::Mutex::new(VecDeque::new());

fn is_media_receipt_emoji(emoji: &str) -> bool {
    matches!(strip_vs16(emoji).as_str(), "\u{1F5BC}" | "🎧" | "📎")
}

/// Records a daemon-generated auto-intake reaction `(msg_id, emoji)` (VS16-normalized)
/// so its own `MESSAGE_REACTION_ADD` echo is never mistaken for an explicit Chief reply/ack.
pub fn record_auto_intake_reaction(msg_id: &str, emoji: &str) {
    let mid = msg_id.trim();
    let em = strip_vs16(emoji);
    if mid.is_empty() || em.is_empty() {
        return;
    }
    if let Ok(mut q) = AUTO_INTAKE_REACTIONS.lock() {
        q.push_back((mid.to_string(), em));
        while q.len() > MAX_AUTO_INTAKE_REACTIONS {
            q.pop_front();
        }
    }
}

/// Consumes a recorded auto-intake reaction `(msg_id, emoji)` (VS16-normalized) once.
pub fn take_auto_intake_reaction(msg_id: &str, emoji: &str) -> bool {
    let mid = msg_id.trim();
    let em = strip_vs16(emoji);
    if mid.is_empty() || em.is_empty() {
        return false;
    }
    if let Ok(mut q) = AUTO_INTAKE_REACTIONS.lock()
        && let Some(pos) = q.iter().position(|(m, e)| m == mid && e == &em)
    {
        q.remove(pos);
        return true;
    }
    false
}

/// Extracts `(message_id, emoji_name)` when a `MESSAGE_REACTION_ADD` payload was
/// authored by this bot inside the configured target channel.
pub fn extract_own_bot_channel_reaction<'a>(
    cfg: &Config,
    data: &'a JsonValue,
    bot_user_id: &str,
) -> Option<(&'a str, &'a str)> {
    let bot_uid = bot_user_id.trim();
    let expected_ch = cfg.channel_id.trim();
    if bot_uid.is_empty() || expected_ch.is_empty() {
        return None;
    }
    let obj = data.as_object()?;
    let ev_ch = obj
        .get("channel_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if ev_ch != expected_ch {
        return None;
    }
    let user_id = obj
        .get("user_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if user_id != bot_uid {
        return None;
    }
    let mid = obj
        .get("message_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let emoji = obj
        .get("emoji")
        .and_then(JsonValue::as_object)
        .and_then(|e| e.get("name"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some((mid, emoji))
}

/// Persists `pending-seen.json` and emits the intake reaction ONLY if `typing-stop.ts`
/// is NOT strictly newer than `arrival_ts` (for `💭`), ensuring skipped late `💭`
/// reactions never leave a ghost entry poisoning 10s burst-dedup.
pub fn execute_instant_auto_react_at<T: HttpTransport>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    msg_id: &str,
    emoji: &str,
    arrival_ts: f64,
) -> bool {
    let mid = msg_id.trim();
    let em = emoji.trim();
    if mid.is_empty() || em.is_empty() {
        return false;
    }
    let clean_arrival = safe_ts(arrival_ts);
    if strip_vs16(em) == strip_vs16(SEEN_EMOJI_THINKING)
        && read_typing_stop_signal(&cfg.data_dir) > clean_arrival
    {
        return false;
    }
    let pending_path = cfg.data_dir.join("pending-seen.json");
    let _ = save_pending_seen(&pending_path, mid, em, clean_arrival);
    if !is_status_emoji(em) && !is_media_receipt_emoji(em) {
        record_auto_intake_reaction(mid, em);
    }
    let _ = send_reactions(cfg, token, transport, mid, &[em.to_string()], 0);
    true
}

fn spawn_instant_auto_react(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    record: &InboxRecord,
    is_test_gateway: bool,
    msg_gen: u64,
    arrival_ts: f64,
) {
    let env_val = std::env::var("PURE_DISCORD_AUTO_REACT").ok();
    if !should_auto_react(is_test_gateway, env_val.as_deref()) {
        return;
    }
    let msg_id = record.id.trim().to_string();
    if msg_id.is_empty() || should_skip_closing_ack_react(record) {
        return;
    }
    let clean_arrival = safe_ts(arrival_ts);
    let kind = classify_intake_kind(record);
    let pending_path = cfg.data_dir.join("pending-seen.json");
    if kind == IntakeKind::Thinking {
        if read_typing_stop_signal(&cfg.data_dir) > clean_arrival {
            return;
        }
        if has_recent_pending_thinking(&pending_path, clean_arrival, DEFAULT_THINKING_BURST_DEDUP_SECS)
        {
            return;
        }
    }

    let Some(permit) = try_acquire_side_worker() else {
        eprintln!(
            "[pure-discord] side-worker pool saturated ({MAX_SIDE_WORKERS}); skipping pure-seen-put"
        );
        return;
    };
    let emoji = pick_intake_emoji(record, &cfg.data_dir, msg_gen as usize);
    let cfg_clone = cfg.clone();
    let tok_clone = token.clone();
    let tr_clone = Arc::clone(transport);
    spawn_with_permit("pure-seen-put", permit, move || {
        let _ = execute_instant_auto_react_at(
            &cfg_clone,
            &tok_clone,
            &tr_clone,
            &msg_id,
            &emoji,
            clean_arrival,
        );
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
    pub last_reply_lag_s: Option<f64>,
    pub reply_lag_samples: Vec<f64>,
    pub last_work_turn_s: Option<f64>,
    pub work_turn_samples: Vec<f64>,
    pub last_hb_sent_ts: Option<f64>,
    pub last_ack_ts: Option<f64>,
    pub missed_acks: u32,
    pub reconnects: u64,
    pub messages_in: u64,
    pub last_event_ts: Option<f64>,
    pub last_error: String,
    pub listener_alive: bool,
    pub listener_missing_s: f64,
    pub deaf: bool,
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
            last_reply_lag_s: None,
            reply_lag_samples: Vec::new(),
            last_work_turn_s: None,
            work_turn_samples: Vec::new(),
            last_hb_sent_ts: None,
            last_ack_ts: None,
            missed_acks: 0,
            reconnects: 0,
            messages_in: 0,
            last_event_ts: None,
            last_error: String::new(),
            listener_alive: true,
            listener_missing_s: 0.0,
            deaf: false,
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

    pub fn record_reply_lag(&mut self, lag_s: f64) {
        if !lag_s.is_finite() || lag_s < 0.0 {
            return;
        }
        let rounded = (lag_s * 1000.0).round() / 1000.0;
        self.last_reply_lag_s = Some(rounded);
        self.reply_lag_samples.push(rounded);
        if self.reply_lag_samples.len() > REPLY_LAG_WINDOW_CAP {
            let excess = self.reply_lag_samples.len() - REPLY_LAG_WINDOW_CAP;
            self.reply_lag_samples.drain(0..excess);
        }
    }

    pub fn record_work_turn(&mut self, duration_s: f64) {
        if !duration_s.is_finite() || duration_s < 0.0 {
            return;
        }
        let rounded = (duration_s * 1000.0).round() / 1000.0;
        self.last_work_turn_s = Some(rounded);
        self.work_turn_samples.push(rounded);
        if self.work_turn_samples.len() > WORK_TURN_WINDOW_CAP {
            let excess = self.work_turn_samples.len() - WORK_TURN_WINDOW_CAP;
            self.work_turn_samples.drain(0..excess);
        }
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
        out.push_str(",\"last_reply_lag_s\":");
        match self.last_reply_lag_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        let (lag_count, lag_p50, lag_p95) = reply_lag_percentiles(&self.reply_lag_samples);
        out.push_str(",\"reply_lag_samples\":[");
        for (i, v) in self.reply_lag_samples.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_f64(&mut out, (v * 1000.0).round() / 1000.0);
        }
        out.push_str("],\"reply_lag_count\":");
        out.push_str(&lag_count.to_string());
        out.push_str(",\"reply_lag_p50_s\":");
        match lag_p50 {
            Some(v) => push_json_f64(&mut out, v),
            None => out.push_str("null"),
        }
        out.push_str(",\"reply_lag_p95_s\":");
        match lag_p95 {
            Some(v) => push_json_f64(&mut out, v),
            None => out.push_str("null"),
        }
        out.push_str(",\"last_work_turn_s\":");
        match self.last_work_turn_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        let (wt_count, wt_p50, wt_p95) = reply_lag_percentiles(&self.work_turn_samples);
        out.push_str(",\"work_turn_samples\":[");
        for (i, v) in self.work_turn_samples.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_f64(&mut out, (v * 1000.0).round() / 1000.0);
        }
        out.push_str("],\"work_turn_count\":");
        out.push_str(&wt_count.to_string());
        out.push_str(",\"work_turn_p50_s\":");
        match wt_p50 {
            Some(v) => push_json_f64(&mut out, v),
            None => out.push_str("null"),
        }
        out.push_str(",\"work_turn_p95_s\":");
        match wt_p95 {
            Some(v) => push_json_f64(&mut out, v),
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
        out.push_str(",\"listener_alive\":");
        out.push_str(if self.listener_alive { "true" } else { "false" });
        out.push_str(",\"listener_missing_s\":");
        push_json_f64(&mut out, (self.listener_missing_s.max(0.0) * 10.0).round() / 10.0);
        out.push_str(",\"deaf\":");
        out.push_str(if self.deaf { "true" } else { "false" });
        out.push('}');
        out
    }
}

/// Checks whether a `pure-watch wait-event` (or legacy `tmux-ai-engine.py wait-event`)
/// listener process owned by the current user is running under `proc_root`.
/// Skips this process and `bash/sh/zsh -c` wrappers so shell commands never spoof liveness.
pub fn is_wait_event_running(proc_root: &Path) -> bool {
    let self_pid = std::process::id();
    #[cfg(unix)]
    let self_uid: Option<u32> = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self").ok().map(|m| m.uid())
    };
    let Ok(rd) = fs::read_dir(proc_root) else {
        return false;
    };
    for entry in rd.filter_map(Result::ok) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        #[cfg(unix)]
        if let Some(want_uid) = self_uid {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            if meta.uid() != want_uid {
                continue;
            }
        }
        let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let argv: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if argv.is_empty() {
            continue;
        }
        let base0 = Path::new(&argv[0])
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if matches!(base0, "bash" | "sh" | "zsh") && argv.iter().any(|a| a == "-c") {
            continue;
        }
        let joined = argv.join(" ");
        if WAIT_EVENT_PATTERNS.iter().any(|p| joined.contains(p)) {
            return true;
        }
    }
    false
}

/// Parses `PURE_DISCORD_DEAF_ALERT` (enabled by default in prod, disabled on test gateways).
pub fn parse_deaf_alert_enabled(is_test_gateway: bool, env_val: Option<&str>) -> bool {
    match env_val.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1") | Some("true") | Some("yes") | Some("on") => true,
        Some("0") | Some("false") | Some("no") | Some("off") => false,
        _ => !is_test_gateway,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivenessAlertKind {
    Deaf,
    Stalled,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LivenessState {
    pub listener_missing_since: Option<f64>,
    pub last_alert_ts: Option<f64>,
    pub alert_kind: Option<LivenessAlertKind>,
    pub alert_started_ts: Option<f64>,
    pub retry_after_ts: Option<f64>,
    pub listener_alive: bool,
    pub listener_missing_s: f64,
    pub deaf: bool,
}

impl Default for LivenessState {
    fn default() -> Self {
        Self {
            listener_missing_since: None,
            last_alert_ts: None,
            alert_kind: None,
            alert_started_ts: None,
            retry_after_ts: None,
            listener_alive: true,
            listener_missing_s: 0.0,
            deaf: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LivenessDecision {
    pub effective_presence: PresenceState,
    pub alert_message: Option<String>,
    pub is_recovery: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct AlertRestoreSnapshot {
    alert_kind: Option<LivenessAlertKind>,
    alert_started_ts: Option<f64>,
}

impl LivenessState {
    fn alert_snapshot(&self) -> AlertRestoreSnapshot {
        AlertRestoreSnapshot {
            alert_kind: self.alert_kind,
            alert_started_ts: self.alert_started_ts,
        }
    }

    /// Reverts alert commitment after a failed HTTP send so retries fire in
    /// `DEAF_ALERT_RETRY_BACKOFF_S` (30s) instead of being silenced for 300s,
    /// and recovery notices are not permanently dropped.
    fn revert_failed_alert(&mut self, prev: AlertRestoreSnapshot, now_ts: f64) {
        let now = safe_ts(now_ts);
        self.alert_kind = prev.alert_kind;
        self.alert_started_ts = prev.alert_started_ts;
        let retry_at = now + DEAF_ALERT_RETRY_BACKOFF_S;
        self.retry_after_ts = Some(retry_at);
        self.last_alert_ts = Some(now - DEAF_ALERT_COOLDOWN_S + DEAF_ALERT_RETRY_BACKOFF_S);
    }

    /// Evaluates one liveness tick purely from `(base_presence, listener_alive, unread_count, oldest_unread_age_s, now_ts)`.
    /// Prevents false-positive spam during normal brief turns (0–25s) and enforces cooldown/recovery dedup.
    pub fn evaluate(
        &mut self,
        base_presence: &PresenceState,
        listener_alive: bool,
        unread_count: u64,
        oldest_unread_age_s: f64,
        now_ts: f64,
    ) -> LivenessDecision {
        let now = safe_ts(now_ts);
        let prev_missing_since = self.listener_missing_since;
        self.listener_alive = listener_alive;

        if listener_alive {
            self.listener_missing_since = None;
            self.listener_missing_s = 0.0;
        } else {
            let since = *self.listener_missing_since.get_or_insert(now);
            self.listener_missing_s = (now - since).max(0.0);
        }

        let missing_s = self.listener_missing_s;
        let age_s = oldest_unread_age_s.max(0.0);
        let is_deaf =
            !listener_alive && missing_s >= DEAF_UNREAD_ALERT_SECS && unread_count > 0 && age_s >= DEAF_UNREAD_ALERT_SECS;
        let is_stalled = listener_alive && unread_count > 0 && age_s >= STALLED_UNREAD_ALERT_SECS;
        let is_idle_deaf = !listener_alive && missing_s >= DEAF_IDLE_PRESENCE_SECS && unread_count == 0;

        self.deaf = is_deaf || is_stalled;

        let effective_presence = if is_deaf {
            PresenceState {
                state: "warn".to_string(),
                discord_status: "dnd".to_string(),
                text: format!("監聽中斷｜未讀 {unread_count} 則（{}s）", age_s.round() as u64),
                ts: now,
            }
        } else if is_stalled {
            PresenceState {
                state: "warn".to_string(),
                discord_status: "idle".to_string(),
                text: format!("處理塞車｜未讀 {unread_count} 則（{}s）", age_s.round() as u64),
                ts: now,
            }
        } else if is_idle_deaf {
            PresenceState {
                state: "warn".to_string(),
                discord_status: "idle".to_string(),
                text: "監聽未掛｜目前可能漏聽".to_string(),
                ts: now,
            }
        } else {
            base_presence.clone()
        };

        let mut alert_message: Option<String> = None;
        let mut is_recovery = false;

        let recovered_deaf = self.alert_kind == Some(LivenessAlertKind::Deaf) && listener_alive;
        let recovered_stalled = self.alert_kind == Some(LivenessAlertKind::Stalled) && unread_count == 0;
        let retry_ready = self.retry_after_ts.is_none_or(|at| now >= at);
        if (recovered_deaf || recovered_stalled) && retry_ready {
            let msg = if recovered_deaf {
                let dur = self
                    .alert_started_ts
                    .or(prev_missing_since)
                    .map_or(0u64, |t| (now - t).max(0.0).round() as u64);
                format!("已恢復監聽（pure-watch 上線，中斷約 {dur}s）。")
            } else {
                "已恢復讀取訊息（先前排隊已消化）。".to_string()
            };
            self.alert_kind = None;
            self.alert_started_ts = None;
            self.last_alert_ts = None;
            self.retry_after_ts = None;
            alert_message = Some(msg);
            is_recovery = true;
        } else if is_deaf || is_stalled {
            let cooldown_ok = self
                .last_alert_ts
                .is_none_or(|prev| (now - prev) >= DEAF_ALERT_COOLDOWN_S);
            if cooldown_ok && retry_ready {
                self.retry_after_ts = None;
                let msg = if is_deaf {
                    format!(
                        "大總管現在沒在聽（pure-watch 未啟動，未讀 {unread_count} 則，最舊 {}s）。已切紅燈提醒；自動重掛未完成前請在終端看一下。",
                        age_s.round() as u64
                    )
                } else {
                    format!(
                        "訊息已排隊 {}s 未讀取（{unread_count} 則，pure-watch 在線但游標沒動，可能卡在上一輪）。已切黃燈提醒，請稍候或看一下終端。",
                        age_s.round() as u64
                    )
                };
                self.alert_kind = Some(if is_deaf {
                    LivenessAlertKind::Deaf
                } else {
                    LivenessAlertKind::Stalled
                });
                if self.alert_started_ts.is_none() {
                    self.alert_started_ts = prev_missing_since.or(Some(now));
                }
                self.last_alert_ts = Some(now);
                alert_message = Some(msg);
            }
        }

        LivenessDecision {
            effective_presence,
            alert_message,
            is_recovery,
        }
    }
}

type AlertSendResultSlot = Arc<std::sync::Mutex<Option<(AlertRestoreSnapshot, Result<(), String>)>>>;

// Intentionally bypasses `spawn_side_worker`: tick-driven, already gated by liveness
// state and backoff, so MESSAGE_CREATE bursts must never starve critical deaf alerts.
fn spawn_deaf_alert(
    cfg: &Config,
    token: &SecretToken,
    transport: &Arc<KeepAliveTransport>,
    message: String,
    now_ts: f64,
    prev_snapshot: AlertRestoreSnapshot,
    result_slot: AlertSendResultSlot,
) {
    let cfg_c = cfg.clone();
    let tok_c = token.clone();
    let tr_c = Arc::clone(transport);
    let slot_bg = Arc::clone(&result_slot);
    match std::thread::Builder::new()
        .name("pure-deaf-alert".to_string())
        .spawn(move || {
            let outcome = send_message_chunks_opts(&cfg_c, &tok_c, &tr_c, &message, None, now_ts, false)
                .map(|res| {
                    for mid in &res.message_ids {
                        record_non_settling_echo(mid);
                    }
                })
                .map_err(|e| e.to_string());
            if let Err(ref err) = outcome {
                eprintln!("[pure-discord] deaf-alert send failed (will retry in {}s): {err}", DEAF_ALERT_RETRY_BACKOFF_S as u64);
            }
            if let Ok(mut slot) = slot_bg.lock() {
                *slot = Some((prev_snapshot, outcome));
            }
        }) {
        Ok(_) => {}
        Err(err) => {
            eprintln!("[pure-discord] failed spawning deaf-alert thread: {err}");
            if let Ok(mut slot) = result_slot.lock() {
                *slot = Some((prev_snapshot, Err(err.to_string())));
            }
        }
    }
}

pub const HEALTH_ACK_MAX_AGE_S: f64 = 90.0;
pub const HEALTH_INBOX_MAX_LAG_S: f64 = 180.0;
pub const HEALTH_HEARTBEAT_SLOW_MS: u64 = 1000;
pub const HEALTH_REPLY_LAG_SLOW_S: f64 = 12.0;
pub const HEALTH_REPLY_LAG_P50_SLOW_S: f64 = 8.0;
pub const HEALTH_REPLY_LAG_MIN_SAMPLES: usize = 3;
pub const REPLY_LAG_WINDOW_CAP: usize = 20;
pub const HEALTH_REPLY_LAG_MAX_PAIR_S: f64 = 300.0;
pub const HEALTH_REPLY_LAG_BURST_GAP_S: f64 = 15.0;
pub const HEALTH_WORK_TURN_MAX_S: f64 = 7200.0;
pub const WORK_TURN_WINDOW_CAP: usize = 20;
pub const COMPACT_FLAG_COOLDOWN_S: f64 = 300.0;
pub const COMPACT_NEEDED_FLAG_FILE: &str = "compact-needed.flag";

/// Computes `(count, p50_s, p95_s)` over finite non-negative reply-lag samples
/// using nearest-rank percentiles.
pub fn reply_lag_percentiles(samples: &[f64]) -> (usize, Option<f64>, Option<f64>) {
    let mut valid: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    let n = valid.len();
    if n == 0 {
        return (0, None, None);
    }
    valid.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: usize| -> f64 {
        let rank = (p * n).div_ceil(100).clamp(1, n);
        (valid[rank - 1] * 1000.0).round() / 1000.0
    };
    (n, Some(pct(50)), Some(pct(95)))
}

/// Returns `true` only when there are at least `HEALTH_REPLY_LAG_MIN_SAMPLES` samples
/// and either `p95_s > HEALTH_REPLY_LAG_SLOW_S` or `p50_s > HEALTH_REPLY_LAG_P50_SLOW_S`.
pub fn reply_lag_is_slow(count: usize, p50_s: Option<f64>, p95_s: Option<f64>) -> bool {
    if count < HEALTH_REPLY_LAG_MIN_SAMPLES {
        return false;
    }
    p95_s.is_some_and(|v| v > HEALTH_REPLY_LAG_SLOW_S)
        || p50_s.is_some_and(|v| v > HEALTH_REPLY_LAG_P50_SLOW_S)
}

pub const PENDING_USER_MSGS_CAP: usize = 32;

/// Records a queued user message `(msg_id, arrival_ts)` for reply-lag attribution.
/// Deduplicates by ID (keeping original `arrival_ts`), evicts entries older than
/// `HEALTH_REPLY_LAG_MAX_PAIR_S` (300s), and caps queue length at [`PENDING_USER_MSGS_CAP`].
pub fn record_user_msg(pending: &mut VecDeque<(String, f64)>, msg_id: &str, ts: f64) {
    if !ts.is_finite() || ts <= 0.0 {
        return;
    }
    pending.retain(|(_, entry_ts)| {
        entry_ts.is_finite() && (ts - *entry_ts) <= HEALTH_REPLY_LAG_MAX_PAIR_S
    });
    if !msg_id.is_empty() && pending.iter().any(|(id, _)| id == msg_id) {
        return;
    }
    pending.push_back((msg_id.to_string(), ts));
    while pending.len() > PENDING_USER_MSGS_CAP {
        pending.pop_front();
    }
}

/// Extracts `data.message_reference.message_id` from a Discord `MESSAGE_CREATE` payload.
pub fn extract_message_reference_id(data: &JsonValue) -> Option<&str> {
    data.as_object()?
        .get("message_reference")?
        .as_object()?
        .get("message_id")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Pairs an own-bot `MESSAGE_CREATE` echo against queued user messages.
/// Evicts stale entries (> 300s). If `reply_to_msg_id` is `Some`, finds and removes
/// that exact ID (returning `None` without stealing another message if not found).
/// If `reply_to_msg_id` is `None`, pops the oldest non-stale entry FIFO.
/// Returns `Some(lag_s)` when `0.0 <= lag_s <= HEALTH_REPLY_LAG_MAX_PAIR_S`.
pub fn consume_reply_lag(
    pending: &mut VecDeque<(String, f64)>,
    reply_to_msg_id: Option<&str>,
    bot_ts: f64,
) -> Option<f64> {
    if !bot_ts.is_finite() {
        return None;
    }
    pending.retain(|(_, user_ts)| {
        user_ts.is_finite() && (bot_ts - *user_ts) <= HEALTH_REPLY_LAG_MAX_PAIR_S
    });
    let user_ts = if let Some(ref_id) = reply_to_msg_id.map(str::trim).filter(|s| !s.is_empty()) {
        let idx = pending.iter().position(|(id, _)| id == ref_id)?;
        pending.remove(idx)?.1
    } else {
        pending.pop_front()?.1
    };
    let lag = bot_ts - user_ts;
    if (0.0..=HEALTH_REPLY_LAG_MAX_PAIR_S).contains(&lag) {
        Some((lag * 1000.0).round() / 1000.0)
    } else {
        None
    }
}

/// Unacked inbound user message awaiting its FIRST bot response.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingUserMsg {
    pub id: String,
    pub arrival_ts: f64,
}

/// Already-acked owner turn currently executing background work (`--no-settle` ack
/// sent, awaiting final settling completion report).
#[derive(Debug, Clone, PartialEq)]
pub struct AckedWorkTurn {
    pub id: String,
    pub burst_ids: Vec<String>,
    pub arrival_ts: f64,
    pub acked_ts: f64,
}

/// Separated latency measurement produced when an own-bot message echoes on Gateway:
/// - `reply_lag_s`: interactive first-response lag (`inbound msg -> FIRST bot reply/ack`).
/// - `work_turn_s`: total background work-turn duration (`inbound msg -> final settling report`
///   for an already-acked turn), tracked separately so long multi-minute tasks never poison
///   interactive `slow_reply_lag` health alerts.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LagObservation {
    pub reply_lag_s: Option<f64>,
    pub work_turn_s: Option<f64>,
}

/// Separates interactive first-ack lag from background work-turn completion time
/// and coalesces multi-message human typing bursts (`<= HEALTH_REPLY_LAG_BURST_GAP_S`)
/// so unanswered burst bubbles never cascade into 150s+ phantom lag.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplyLagTracker {
    pub pending_unacked: VecDeque<PendingUserMsg>,
    pub active_work_turns: VecDeque<AckedWorkTurn>,
}

impl ReplyLagTracker {
    fn evict_stale(&mut self, now_ts: f64) {
        if !now_ts.is_finite() {
            return;
        }
        self.pending_unacked.retain(|m| {
            m.arrival_ts.is_finite() && (now_ts - m.arrival_ts) <= HEALTH_REPLY_LAG_MAX_PAIR_S
        });
        self.active_work_turns.retain(|t| {
            t.arrival_ts.is_finite() && (now_ts - t.arrival_ts) <= HEALTH_WORK_TURN_MAX_S
        });
    }

    fn push_work_turn(&mut self, anchor_id: String, burst_ids: Vec<String>, arrival_ts: f64, acked_ts: f64) {
        if !anchor_id.is_empty() {
            self.active_work_turns.retain(|t| t.id != anchor_id);
        }
        self.active_work_turns.push_back(AckedWorkTurn {
            id: anchor_id,
            burst_ids,
            arrival_ts,
            acked_ts,
        });
        while self.active_work_turns.len() > PENDING_USER_MSGS_CAP {
            self.active_work_turns.pop_front();
        }
    }

    pub fn on_user_msg(&mut self, msg_id: &str, ts: f64) {
        if !ts.is_finite() || ts <= 0.0 {
            return;
        }
        self.evict_stale(ts);
        if !msg_id.is_empty() && self.pending_unacked.iter().any(|m| m.id == msg_id) {
            return;
        }
        self.pending_unacked.push_back(PendingUserMsg {
            id: msg_id.to_string(),
            arrival_ts: ts,
        });
        while self.pending_unacked.len() > PENDING_USER_MSGS_CAP {
            self.pending_unacked.pop_front();
        }
    }

    /// Observes an own-bot channel reply echo (`is_no_settle = true` when
    /// `no-settle-guard.json` is active).
    /// - First reply to an unacked inbound message ALWAYS records `reply_lag_s`
    ///   (even for `--no-settle` immediate acks), keeping `slow_reply_lag` strictly
    ///   fail-closed on genuinely slow first responses.
    /// - If `is_no_settle` is true, moves the acked turn into `active_work_turns`
    ///   so later progress updates do not re-record `reply_lag_s` and the final
    ///   settling completion report records `work_turn_s` instead.
    pub fn on_bot_reply(
        &mut self,
        reply_to_msg_id: Option<&str>,
        is_no_settle: bool,
        bot_ts: f64,
    ) -> LagObservation {
        if !bot_ts.is_finite() {
            return LagObservation::default();
        }
        self.evict_stale(bot_ts);
        let ref_id = reply_to_msg_id.map(str::trim).filter(|s| !s.is_empty());

        // Step 1: Match against unacked inbound user messages (interactive first-ack lag).
        if let Some(rid) = ref_id {
            if let Some(idx) = self.pending_unacked.iter().position(|m| m.id == rid) {
                let anchor = self.pending_unacked[idx].clone();
                // Absorb contiguous preceding burst bubbles (<= BURST_GAP) so replying
                // to the last bubble of a human multi-message burst leaves 0 orphans.
                let mut burst_start = idx;
                while burst_start > 0
                    && (self.pending_unacked[burst_start].arrival_ts
                        - self.pending_unacked[burst_start - 1].arrival_ts)
                        <= HEALTH_REPLY_LAG_BURST_GAP_S
                {
                    burst_start -= 1;
                }
                let mut burst_ids = Vec::with_capacity(idx - burst_start + 1);
                for removed in self.pending_unacked.drain(burst_start..=idx) {
                    if !removed.id.is_empty() {
                        burst_ids.push(removed.id);
                    }
                }
                let lag = bot_ts - anchor.arrival_ts;
                let reply_lag_s = if (0.0..=HEALTH_REPLY_LAG_MAX_PAIR_S).contains(&lag) {
                    Some((lag * 1000.0).round() / 1000.0)
                } else {
                    None
                };
                if is_no_settle {
                    self.push_work_turn(anchor.id, burst_ids, anchor.arrival_ts, bot_ts);
                }
                return LagObservation {
                    reply_lag_s,
                    work_turn_s: None,
                };
            }
            // Referenced ID is not in pending_unacked (already acked or unknown):
            // do NOT steal another pending message; fall through to work-turn completion.
        } else if !self.pending_unacked.is_empty() {
            // Unreferenced reply covers all pending unacked messages up to bot_ts.
            // Measure from the end of the first contiguous typing burst so fast bursts
            // aren't penalized while an impatient user nudge after long silence (> BURST_GAP)
            // cannot mask genuine slowness.
            let mut burst_end = 0usize;
            while burst_end + 1 < self.pending_unacked.len()
                && (self.pending_unacked[burst_end + 1].arrival_ts
                    - self.pending_unacked[burst_end].arrival_ts)
                    <= HEALTH_REPLY_LAG_BURST_GAP_S
            {
                burst_end += 1;
            }
            let anchor = self.pending_unacked[burst_end].clone();
            let burst_ids: Vec<String> = self
                .pending_unacked
                .drain(..)
                .filter_map(|m| (!m.id.is_empty()).then_some(m.id))
                .collect();
            let lag = bot_ts - anchor.arrival_ts;
            let reply_lag_s = if (0.0..=HEALTH_REPLY_LAG_MAX_PAIR_S).contains(&lag) {
                Some((lag * 1000.0).round() / 1000.0)
            } else {
                None
            };
            if is_no_settle {
                self.push_work_turn(anchor.id, burst_ids, anchor.arrival_ts, bot_ts);
            }
            return LagObservation {
                reply_lag_s,
                work_turn_s: None,
            };
        }

        // Step 2: Background work-turn completion (only on settling reports for already-acked turns).
        if is_no_settle {
            return LagObservation::default();
        }
        let turn_arrival = if let Some(rid) = ref_id {
            let pos = self
                .active_work_turns
                .iter()
                .position(|t| t.id == rid || t.burst_ids.iter().any(|b| b == rid));
            pos.and_then(|idx| self.active_work_turns.remove(idx))
                .map(|t| t.arrival_ts)
        } else {
            let oldest = self.active_work_turns.front().map(|t| t.arrival_ts);
            self.active_work_turns.clear();
            oldest
        };
        let work_turn_s = turn_arrival.and_then(|arrival| {
            let dur = bot_ts - arrival;
            if (0.0..=HEALTH_WORK_TURN_MAX_S).contains(&dur) {
                Some((dur * 1000.0).round() / 1000.0)
            } else {
                None
            }
        });
        LagObservation {
            reply_lag_s: None,
            work_turn_s,
        }
    }

    /// Observes an explicit Chief reaction (`pure-discord react <MID> <EMOJI>`),
    /// rejecting transient status emojis (`💭`/`⚙️`/`⚠️`) and media receipts (`🖼️`/`🎧`/`📎`)
    /// so daemon auto-reactions never spoof fast reply lag.
    pub fn on_bot_explicit_reaction(
        &mut self,
        target_msg_id: &str,
        emoji: &str,
        now_ts: f64,
    ) -> Option<f64> {
        let mid = target_msg_id.trim();
        let em = emoji.trim();
        if mid.is_empty()
            || em.is_empty()
            || !now_ts.is_finite()
            || is_status_emoji(em)
            || is_media_receipt_emoji(em)
        {
            return None;
        }
        self.evict_stale(now_ts);
        let idx = self.pending_unacked.iter().position(|m| m.id == mid)?;
        let anchor = self.pending_unacked[idx].clone();
        let mut burst_start = idx;
        while burst_start > 0
            && (self.pending_unacked[burst_start].arrival_ts
                - self.pending_unacked[burst_start - 1].arrival_ts)
                <= HEALTH_REPLY_LAG_BURST_GAP_S
        {
            burst_start -= 1;
        }
        self.pending_unacked.drain(burst_start..=idx);
        let lag = now_ts - anchor.arrival_ts;
        if (0.0..=HEALTH_REPLY_LAG_MAX_PAIR_S).contains(&lag) {
            Some((lag * 1000.0).round() / 1000.0)
        } else {
            None
        }
    }
}

/// Atomically writes `<data_dir>/compact-needed.flag` (mode `0600`) when
/// the rolling reply-lag window breaches P50/P95 thresholds (`count >= 3` and
/// `p95 > 12.0s` or `p50 > 8.0s`) and outside the 5-minute cooldown.
/// Returns `Ok(true)` if the flag was written, `Ok(false)` if skipped.
pub fn maybe_write_compact_needed_flag(
    data_dir: &Path,
    now_ts: f64,
    reply_lag_samples: &[f64],
    heartbeat_ms: Option<u64>,
    last_written_ts: &mut Option<f64>,
) -> Result<bool, DaemonError> {
    let (count, p50_s, p95_s) = reply_lag_percentiles(reply_lag_samples);
    if !reply_lag_is_slow(count, p50_s, p95_s) {
        return Ok(false);
    }
    if let Some(prev) = *last_written_ts
        && now_ts - prev < COMPACT_FLAG_COOLDOWN_S
    {
        return Ok(false);
    }
    let last_lag = reply_lag_samples
        .iter()
        .rev()
        .copied()
        .find(|v| v.is_finite() && *v >= 0.0);
    let flag_path = data_dir.join(COMPACT_NEEDED_FLAG_FILE);
    let mut out = String::with_capacity(192);
    out.push_str("{\"ts\":");
    push_json_f64(&mut out, safe_ts(now_ts));
    out.push_str(",\"last_reply_lag_s\":");
    match last_lag {
        Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
        None => out.push_str("null"),
    }
    out.push_str(",\"reply_lag_count\":");
    out.push_str(&count.to_string());
    out.push_str(",\"reply_lag_p50_s\":");
    match p50_s {
        Some(v) => push_json_f64(&mut out, v),
        None => out.push_str("null"),
    }
    out.push_str(",\"reply_lag_p95_s\":");
    match p95_s {
        Some(v) => push_json_f64(&mut out, v),
        None => out.push_str("null"),
    }
    out.push_str(",\"heartbeat_ms\":");
    match heartbeat_ms {
        Some(ms) => out.push_str(&ms.to_string()),
        None => out.push_str("null"),
    }
    out.push_str("}\n");
    write_atomic_private(&flag_path, out.as_bytes())
        .map_err(|e| DaemonError::Storage(format!("write {COMPACT_NEEDED_FLAG_FILE} failed: {e}")))?;
    *last_written_ts = Some(safe_ts(now_ts));
    Ok(true)
}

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
    pub last_reply_lag_s: Option<f64>,
    pub reply_lag_count: usize,
    pub reply_lag_p50_s: Option<f64>,
    pub reply_lag_p95_s: Option<f64>,
    pub last_work_turn_s: Option<f64>,
    pub work_turn_count: usize,
    pub work_turn_p50_s: Option<f64>,
    pub work_turn_p95_s: Option<f64>,
    pub ack_age_s: Option<f64>,
    pub missed_acks: u32,
    pub reconnects: u64,
    pub seq: Option<u64>,
    pub session_active: bool,
    pub listener_alive: bool,
    pub listener_missing_s: f64,
    pub deaf: bool,
    pub inbox: InboxStats,
    pub health_file: String,
}

impl HealthReport {
    pub fn to_json(&self) -> String {
        let status = if !self.ok {
            "FAIL"
        } else if !self.reasons.is_empty() {
            "WARN"
        } else {
            "PASS"
        };
        let mut out = String::with_capacity(512);
        out.push_str("{\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"status\":");
        push_json_str(&mut out, status);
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
        out.push_str(",\"last_reply_lag_s\":");
        match self.last_reply_lag_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        out.push_str(",\"reply_lag_count\":");
        out.push_str(&self.reply_lag_count.to_string());
        out.push_str(",\"reply_lag_p50_s\":");
        match self.reply_lag_p50_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        out.push_str(",\"reply_lag_p95_s\":");
        match self.reply_lag_p95_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        out.push_str(",\"last_work_turn_s\":");
        match self.last_work_turn_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        out.push_str(",\"work_turn_count\":");
        out.push_str(&self.work_turn_count.to_string());
        out.push_str(",\"work_turn_p50_s\":");
        match self.work_turn_p50_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
            None => out.push_str("null"),
        }
        out.push_str(",\"work_turn_p95_s\":");
        match self.work_turn_p95_s {
            Some(v) => push_json_f64(&mut out, (v * 1000.0).round() / 1000.0),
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
        out.push_str(",\"listener_alive\":");
        out.push_str(if self.listener_alive { "true" } else { "false" });
        out.push_str(",\"listener_missing_s\":");
        push_json_f64(&mut out, (self.listener_missing_s.max(0.0) * 10.0).round() / 10.0);
        out.push_str(",\"deaf\":");
        out.push_str(if self.deaf { "true" } else { "false" });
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
        let status = if !self.ok {
            "FAIL"
        } else if !self.reasons.is_empty() {
            "WARN"
        } else {
            "PASS"
        };
        let pid_s = self.pid.map_or_else(|| "None".to_string(), |p| p.to_string());
        let hb_s = self
            .heartbeat_ms
            .map_or_else(|| "n/a".to_string(), |v| format!("{v}ms"));
        let rlag_s = self
            .last_reply_lag_s
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.1}s"));
        let wt_part = match self.last_work_turn_s {
            Some(v) => format!(" work_turn={v:.1}s"),
            None => String::new(),
        };
        let ack_s = self
            .ack_age_s
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.0}s"));
        let up_s = self
            .uptime_s
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.0}s"));
        let listener_s = if self.deaf {
            "DEAF"
        } else if self.listener_alive {
            "up"
        } else {
            "DOWN"
        };
        let mut out = format!(
            "[{status}] service={} state={} pid={pid_s} uptime={up_s} hb={hb_s} reply_lag={rlag_s}{wt_part} ack_age={ack_s} missed={} reconnects={} listener={listener_s} unread={} (lag={:.0}s)\n",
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
    pure_common::time::parse_iso_epoch(s)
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
    let mut cmd = std::process::Command::new("systemctl");
    cmd.args(["--user", "is-active", "chief-discord.service"]);
    let Some((rc, stdout)) = run_cmd_bounded(cmd, Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS))
    else {
        return "timeout".to_string();
    };
    let s = String::from_utf8_lossy(&stdout).trim().to_string();
    if s.is_empty() {
        format!("rc={rc}")
    } else {
        s
    }
}

static INBOX_PREFIX_LINE_CACHE: std::sync::Mutex<Option<(u64, u64, u64)>> =
    std::sync::Mutex::new(None);

fn count_non_empty_lines_prefix(inbox_file: &Path, inode: Option<u64>, end_offset: u64) -> u64 {
    use std::io::{BufRead, BufReader};
    if end_offset == 0 {
        return 0;
    }
    if let Some(ino) = inode
        && let Ok(guard) = INBOX_PREFIX_LINE_CACHE.lock()
        && let Some((c_ino, c_off, c_lines)) = *guard
        && c_ino == ino
        && c_off == end_offset
    {
        return c_lines;
    }
    let Ok(file) = fs::File::open(inbox_file) else {
        return 0;
    };
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut line_buf = Vec::new();
    let mut pos: u64 = 0;
    let mut lines: u64 = 0;
    while pos < end_offset {
        line_buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let line_end = pos.saturating_add(n as u64);
        if line_end > end_offset {
            break;
        }
        if line_buf.iter().any(|b| !b.is_ascii_whitespace()) {
            lines = lines.saturating_add(1);
        }
        pos = line_end;
    }
    if let Some(ino) = inode
        && let Ok(mut guard) = INBOX_PREFIX_LINE_CACHE.lock()
    {
        *guard = Some((ino, pos, lines));
    }
    lines
}

pub fn get_inbox_stats(inbox_file: &Path, cursor_file: &Path, now_ts: f64) -> InboxStats {
    use std::io::{Read, Seek, SeekFrom};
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
    let prefix_lines = count_non_empty_lines_prefix(inbox_file, file_inode, start_offset);
    stats.total_lines = prefix_lines;

    if start_offset == meta.len() {
        return stats;
    }

    let Ok(mut file) = fs::File::open(inbox_file) else {
        return stats;
    };
    if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
        return stats;
    }
    let mut bytes = Vec::with_capacity((meta.len() - start_offset) as usize);
    if file.read_to_end(&mut bytes).is_err() {
        return stats;
    }
    let mtime_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(now_ts, |d| d.as_secs_f64());

    let mut oldest_ts: Option<f64> = None;
    for raw_ln in bytes.split_inclusive(|b| *b == b'\n') {
        let s = String::from_utf8_lossy(raw_ln);
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.total_lines = stats.total_lines.saturating_add(1);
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
    if let Some(ots) = oldest_ts {
        stats.oldest_unread_age_s = ((now_ts - ots).max(0.0) * 10.0).round() / 10.0;
    }
    stats
}

pub fn resolve_inbox_cursor_path(cfg: &Config) -> std::path::PathBuf {
    std::env::var("CHIEF_DISCORD_INBOX_CURSOR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| cfg.data_dir.join("inbox.cursor"))
}

/// Evaluates `chief-discord` daemon, listener (`pure-watch`), & inbox health.
pub fn evaluate_health(
    cfg: &Config,
    now_ts: f64,
    service_state: Option<&str>,
    check_pid: bool,
) -> HealthReport {
    evaluate_health_with_listener(cfg, now_ts, service_state, check_pid, None)
}

/// Like [`evaluate_health`], allowing deterministic tests to override `listener_alive`.
pub fn evaluate_health_with_listener(
    cfg: &Config,
    now_ts: f64,
    service_state: Option<&str>,
    check_pid: bool,
    listener_alive_override: Option<bool>,
) -> HealthReport {
    let svc = service_state
        .map(str::to_string)
        .unwrap_or_else(query_service_active);
    let cursor_path = resolve_inbox_cursor_path(cfg);
    let inbox = get_inbox_stats(&cfg.inbox_file, &cursor_path, now_ts);
    let listener_alive = listener_alive_override
        .unwrap_or_else(|| is_wait_event_running(Path::new("/proc")));

    let mut reasons: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if svc != "active" {
        reasons.push(format!("service={svc}"));
    }

    let mut pid: Option<u32> = None;
    let mut pid_alive = false;
    let mut state = "MISSING".to_string();
    let mut uptime_s: Option<f64> = None;
    let mut heartbeat_ms: Option<u64> = None;
    let mut last_reply_lag_s: Option<f64> = None;
    let mut reply_lag_count: usize = 0;
    let mut reply_lag_p50_s: Option<f64> = None;
    let mut reply_lag_p95_s: Option<f64> = None;
    let mut last_work_turn_s: Option<f64> = None;
    let mut work_turn_count: usize = 0;
    let mut work_turn_p50_s: Option<f64> = None;
    let mut work_turn_p95_s: Option<f64> = None;
    let mut ack_age_s: Option<f64> = None;
    let mut missed_acks: u32 = 0;
    let mut reconnects: u64 = 0;
    let mut seq: Option<u64> = None;
    let mut session_active = false;
    let mut listener_missing_s: f64 = 0.0;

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
            if let Some(hb) = heartbeat_ms
                && hb > HEALTH_HEARTBEAT_SLOW_MS
            {
                warnings.push(format!(
                    "slow_heartbeat ({hb}ms > {HEALTH_HEARTBEAT_SLOW_MS}ms)"
                ));
            }
            last_reply_lag_s = obj
                .get("last_reply_lag_s")
                .and_then(JsonValue::as_f64)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| (v * 1000.0).round() / 1000.0);
            let mut lag_samples: Vec<f64> = obj
                .get("reply_lag_samples")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_f64)
                        .filter(|v| v.is_finite() && *v >= 0.0)
                        .collect()
                })
                .unwrap_or_default();
            if lag_samples.len() > REPLY_LAG_WINDOW_CAP {
                let excess = lag_samples.len() - REPLY_LAG_WINDOW_CAP;
                lag_samples.drain(0..excess);
            }
            let (cnt, p50, p95) = reply_lag_percentiles(&lag_samples);
            reply_lag_count = cnt;
            reply_lag_p50_s = p50;
            reply_lag_p95_s = p95;
            if reply_lag_is_slow(reply_lag_count, reply_lag_p50_s, reply_lag_p95_s) {
                let p50_val = reply_lag_p50_s.unwrap_or(0.0);
                let p95_val = reply_lag_p95_s.unwrap_or(0.0);
                warnings.push(format!(
                    "slow_reply_lag (n={reply_lag_count} p50={p50_val:.1}s p95={p95_val:.1}s; thr p50>{HEALTH_REPLY_LAG_P50_SLOW_S:.0}s or p95>{HEALTH_REPLY_LAG_SLOW_S:.0}s)"
                ));
            }
            last_work_turn_s = obj
                .get("last_work_turn_s")
                .and_then(JsonValue::as_f64)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| (v * 1000.0).round() / 1000.0);
            let mut work_samples: Vec<f64> = obj
                .get("work_turn_samples")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_f64)
                        .filter(|v| v.is_finite() && *v >= 0.0)
                        .collect()
                })
                .unwrap_or_default();
            if work_samples.len() > WORK_TURN_WINDOW_CAP {
                let excess = work_samples.len() - WORK_TURN_WINDOW_CAP;
                work_samples.drain(0..excess);
            }
            let (wt_cnt, wt_p50, wt_p95) = reply_lag_percentiles(&work_samples);
            work_turn_count = wt_cnt;
            work_turn_p50_s = wt_p50;
            work_turn_p95_s = wt_p95;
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
            if !listener_alive {
                listener_missing_s = obj
                    .get("listener_missing_s")
                    .and_then(JsonValue::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(0.0);
            }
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

    let mut deaf = false;
    if !listener_alive {
        if inbox.unread_count > 0 && inbox.oldest_unread_age_s >= DEAF_UNREAD_ALERT_SECS {
            deaf = true;
            reasons.push(format!(
                "listener_missing (pure-watch not running; {} unread, oldest {:.0}s)",
                inbox.unread_count, inbox.oldest_unread_age_s
            ));
        } else {
            warnings.push("listener_missing (pure-watch not running)".to_string());
        }
    } else if inbox.unread_count > 0 && inbox.oldest_unread_age_s >= STALLED_UNREAD_ALERT_SECS {
        deaf = true;
        reasons.push(format!(
            "listener_stalled (pure-watch running but cursor stuck; {} unread, oldest {:.0}s)",
            inbox.unread_count, inbox.oldest_unread_age_s
        ));
    }

    if inbox.unread_count > 0 && inbox.oldest_unread_age_s > HEALTH_INBOX_MAX_LAG_S {
        reasons.push(format!(
            "unread inbox lag ({} msg, oldest {:.0}s > {}s)",
            inbox.unread_count, inbox.oldest_unread_age_s, HEALTH_INBOX_MAX_LAG_S as u64
        ));
    }

    let ok = reasons.is_empty();
    reasons.extend(warnings);

    HealthReport {
        ok,
        reasons,
        service: svc,
        state,
        pid,
        pid_alive,
        uptime_s,
        heartbeat_ms,
        last_reply_lag_s,
        reply_lag_count,
        reply_lag_p50_s,
        reply_lag_p95_s,
        last_work_turn_s,
        work_turn_count,
        work_turn_p50_s,
        work_turn_p95_s,
        ack_age_s,
        missed_acks,
        reconnects,
        seq,
        session_active,
        listener_alive,
        listener_missing_s,
        deaf,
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
/// 4. `OP 3` presence sync on change (preserving any active liveness override)
/// 5. Atomic `health.json` (`0600`) telemetry write
pub fn run_periodic_tick<T, F>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    now_ts: f64,
    tick_state: &mut PeriodicTickState,
    send_presence_op3: F,
    health: &mut HealthTelemetry,
) -> Result<PeriodicTickReport, DaemonError>
where
    T: HttpTransport,
    F: FnMut(&str) -> Result<(), GatewayError>,
{
    run_periodic_tick_with_presence_override(
        cfg,
        token,
        transport,
        now_ts,
        tick_state,
        None,
        send_presence_op3,
        health,
    )
}

/// Like [`run_periodic_tick`], applying an optional `OP 3` presence override so the
/// 30s maintenance tick never reverts `dnd`/`idle` back to misleading `online` while deaf.
#[allow(clippy::too_many_arguments)]
pub fn run_periodic_tick_with_presence_override<T, F>(
    cfg: &Config,
    token: &SecretToken,
    transport: &T,
    now_ts: f64,
    tick_state: &mut PeriodicTickState,
    presence_override: Option<&PresenceState>,
    send_presence_op3: F,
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

    // 4. OP 3 Presence Update on change (respect active deaf/stalled override).
    report.presence_op3_sent = sync_presence_op3_if_changed(
        cfg,
        presence_override,
        &mut tick_state.last_presence_sig,
        send_presence_op3,
    )?;

    // 5. Atomic health.json telemetry write (0600).
    health.updated_ts = safe_ts(now_ts);
    write_health_telemetry(&cfg.health_file, health)?;
    report.health_written = true;

    Ok(report)
}

/// Sends a Discord Gateway `OP 3` presence update immediately if the effective
/// presence signature changed (respecting any active `deaf`/`stalled` override).
pub fn sync_presence_op3_if_changed<F>(
    cfg: &Config,
    presence_override: Option<&PresenceState>,
    last_presence_sig: &mut Option<(String, String)>,
    mut send_presence_op3: F,
) -> Result<bool, DaemonError>
where
    F: FnMut(&str) -> Result<(), GatewayError>,
{
    let base_pres = read_presence_or_default(&cfg.presence_file);
    let pres = presence_override.unwrap_or(&base_pres);
    let sig = (pres.discord_status.clone(), pres.text.clone());
    if last_presence_sig.as_ref() == Some(&sig) {
        return Ok(false);
    }
    let op3_payload = build_presence_payload(pres);
    send_presence_op3(&op3_payload)
        .map_err(|e| DaemonError::Gateway(redact_secrets(&e.to_string())))?;
    *last_presence_sig = Some(sig);
    Ok(true)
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
    let mut reply_lag_tracker = ReplyLagTracker::default();
    let mut last_compact_flag_ts: Option<f64> = None;
    let mut liveness_state = LivenessState::default();
    let deaf_alert_enabled = parse_deaf_alert_enabled(
        opts.gateway_url_override.is_some(),
        std::env::var("PURE_DISCORD_DEAF_ALERT").ok().as_deref(),
    );
    let io_timeout = Duration::from_secs(opts.io_timeout_secs.max(1));
    let poll_slice = Duration::from_millis(opts.poll_slice_ms.max(10));
    let hot_transport = Arc::new(KeepAliveTransport::new());
    let alert_result_slot: AlertSendResultSlot = Arc::new(std::sync::Mutex::new(None));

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
        let mut next_liveness_mono: Option<f64> = None;
        let mut deaf_override: Option<PresenceState> = None;
        let mut tick_state = PeriodicTickState::default();
        let mut fatal_exit = false;

        while !stop_flag.load(Ordering::SeqCst) && !ws.is_closed() {
            let now_m = mono_secs(origin);

            // Lightweight 5s FSM promotion (RECEIVED -> WORKING) + liveness check (listener alive + unread age -> OP 3 + out-of-band alert).
            if health.state == "READY" && next_liveness_mono.is_none_or(|due| now_m >= due) {
                next_liveness_mono = Some(now_m + LIVENESS_CHECK_INTERVAL_S);
                let now_ts = now_unix_secs();
                let cursor_path = resolve_inbox_cursor_path(cfg);
                let inbox = get_inbox_stats(&cfg.inbox_file, &cursor_path, now_ts);
                if let Err(err) =
                    crate::store::promote_received_to_working_at(cfg, inbox.unread_count, now_ts)
                {
                    health.set_error(&format!("fsm work transition failed: {err}"));
                    health.sync_from_runtime(&session, &hb, now_ts);
                    let _ = write_health_telemetry(&cfg.health_file, &health);
                }
                if deaf_alert_enabled {
                    if let Ok(mut slot) = alert_result_slot.lock()
                        && let Some((prev_snap, outcome)) = slot.take()
                        && outcome.is_err()
                    {
                        liveness_state.revert_failed_alert(prev_snap, now_ts);
                    }
                    let listener_alive = is_wait_event_running(Path::new("/proc"));
                    let base_pres = read_presence_or_default(&cfg.presence_file);
                    let prev_alert_snap = liveness_state.alert_snapshot();
                    let decision = liveness_state.evaluate(
                        &base_pres,
                        listener_alive,
                        inbox.unread_count,
                        inbox.oldest_unread_age_s,
                        now_ts,
                    );
                    let health_changed = health.listener_alive != liveness_state.listener_alive
                        || health.deaf != liveness_state.deaf
                        || (health.listener_missing_s - liveness_state.listener_missing_s).abs()
                            >= 1.0;
                    health.listener_alive = liveness_state.listener_alive;
                    health.listener_missing_s = liveness_state.listener_missing_s;
                    health.deaf = liveness_state.deaf;
                    deaf_override = if decision.effective_presence != base_pres {
                        Some(decision.effective_presence.clone())
                    } else {
                        None
                    };
                    if let Err(err) = sync_presence_op3_if_changed(
                        cfg,
                        deaf_override.as_ref(),
                        &mut tick_state.last_presence_sig,
                        |op3| ws.send_text(op3),
                    ) {
                        health.set_error(&err.to_string());
                        break;
                    }
                    if let Some(alert_msg) = decision.alert_message {
                        spawn_deaf_alert(
                            cfg,
                            token,
                            &hot_transport,
                            alert_msg,
                            now_ts,
                            prev_alert_snap,
                            Arc::clone(&alert_result_slot),
                        );
                    }
                    if health_changed {
                        health.sync_from_runtime(&session, &hb, now_ts);
                        let _ = write_health_telemetry(&cfg.health_file, &health);
                    }
                } else if let Err(err) = sync_presence_op3_if_changed(
                    cfg,
                    None,
                    &mut tick_state.last_presence_sig,
                    |op3| ws.send_text(op3),
                ) {
                    health.set_error(&err.to_string());
                    break;
                }
            }

            // Periodic 30s maintenance tick while READY.
            if health.state == "READY"
                && let Some(due_m) = next_tick_mono
                && now_m >= due_m
            {
                next_tick_mono = Some(now_m + opts.tick_interval_s.max(0.05));
                transport.reap_if_stale();
                hot_transport.reap_if_stale();
                health.sync_from_runtime(&session, &hb, now_unix_secs());
                if let Err(err) = run_periodic_tick_with_presence_override(
                    cfg,
                    token,
                    transport,
                    now_unix_secs(),
                    &mut tick_state,
                    deaf_override.as_ref(),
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
            if health.state == "READY"
                && let Some(l_due) = next_liveness_mono
            {
                wait_s = wait_s.min((l_due - cur_m).max(0.01));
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
                                        Ok(MessageAction::QuickCmd(cmd, rec)) => {
                                            crate::quick_cmd::spawn_reply(
                                                cfg,
                                                token,
                                                &hot_transport,
                                                cmd,
                                                &health,
                                                &rec.id,
                                                opts.gateway_url_override.is_some(),
                                            );
                                        }
                                        Ok(MessageAction::Enqueued(rec)) => {
                                            let is_test_gw = opts.gateway_url_override.is_some();
                                            let msg_gen = ACTIVE_MESSAGE_GEN
                                                .fetch_add(1, Ordering::SeqCst)
                                                .saturating_add(1);
                                            let arrival_ts = now_unix_secs();
                                            let mut ws_broken = false;
                                            match crate::store::mark_message_received_at(
                                                cfg, &rec.id, arrival_ts,
                                            ) {
                                                Ok(true) => {
                                                    if let Err(err) = sync_presence_op3_if_changed(
                                                        cfg,
                                                        deaf_override.as_ref(),
                                                        &mut tick_state.last_presence_sig,
                                                        |op3| ws.send_text(op3),
                                                    ) {
                                                        health.set_error(&err.to_string());
                                                        ws_broken = true;
                                                    }
                                                }
                                                Ok(false) => {}
                                                Err(err) => {
                                                    health.set_error(&format!(
                                                        "fsm recv transition failed: {err}"
                                                    ));
                                                }
                                            }
                                            spawn_instant_auto_react(
                                                cfg,
                                                token,
                                                &hot_transport,
                                                &rec,
                                                is_test_gw,
                                                msg_gen,
                                                arrival_ts,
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
                                            reply_lag_tracker.on_user_msg(&rec.id, arrival_ts);
                                            health.sync_from_runtime(&session, &hb, ts);
                                            let _ =
                                                write_health_telemetry(&cfg.health_file, &health);
                                            if ws_broken {
                                                break;
                                            }
                                        }
                                        Ok(MessageAction::IgnoredBot) => {
                                            let ref_id = extract_message_reference_id(&data);
                                            let bot_msg_id = data
                                                .as_object()
                                                .and_then(|o| o.get("id"))
                                                .and_then(JsonValue::as_str)
                                                .map(str::trim)
                                                .filter(|s| !s.is_empty());
                                            if is_own_bot_channel_message(
                                                cfg,
                                                &data,
                                                &session.bot_user_id,
                                            ) && !consume_non_settling_bot_echo(
                                                bot_msg_id,
                                                ref_id,
                                            ) {
                                                let no_settle_active =
                                                    is_no_settle_active(&cfg.data_dir, ts);
                                                let obs = reply_lag_tracker.on_bot_reply(
                                                    ref_id,
                                                    no_settle_active,
                                                    ts,
                                                );
                                                let mut health_dirty = false;
                                                if let Some(lag) = obs.reply_lag_s {
                                                    health.record_reply_lag(lag);
                                                    let _ = maybe_write_compact_needed_flag(
                                                        &cfg.data_dir,
                                                        ts,
                                                        &health.reply_lag_samples,
                                                        health.heartbeat_ms,
                                                        &mut last_compact_flag_ts,
                                                    );
                                                    health_dirty = true;
                                                }
                                                if let Some(work_s) = obs.work_turn_s {
                                                    health.record_work_turn(work_s);
                                                    health_dirty = true;
                                                }
                                                if health_dirty {
                                                    health.sync_from_runtime(&session, &hb, ts);
                                                    let _ = write_health_telemetry(
                                                        &cfg.health_file,
                                                        &health,
                                                    );
                                                }
                                                if !no_settle_active {
                                                    let mut ws_broken = false;
                                                    let mut skip_echo_clear = false;
                                                    let cursor_path = resolve_inbox_cursor_path(cfg);
                                                    let unread_count = get_inbox_stats(
                                                        &cfg.inbox_file,
                                                        &cursor_path,
                                                        ts,
                                                    )
                                                    .unread_count;
                                                    match crate::store::settle_state_for_bot_echo_at(
                                                        cfg,
                                                        ref_id,
                                                        unread_count,
                                                        ts,
                                                    ) {
                                                        Ok(outcome) => {
                                                            // Preserve typing and pending 💭 when a newer unread user message arrived.
                                                            if outcome
                                                                == crate::store::SettleOutcome::Preserved(
                                                                    ChatState::Received,
                                                                )
                                                            {
                                                                skip_echo_clear = true;
                                                            }
                                                            // Always sync OP 3 on change (even if CLI `send` settled state first).
                                                            if let Err(err) =
                                                                sync_presence_op3_if_changed(
                                                                    cfg,
                                                                    deaf_override.as_ref(),
                                                                    &mut tick_state
                                                                        .last_presence_sig,
                                                                    |op3| ws.send_text(op3),
                                                                )
                                                            {
                                                                health.set_error(&err.to_string());
                                                                ws_broken = true;
                                                            }
                                                        }
                                                        Err(err) => {
                                                            health.set_error(&format!(
                                                                "fsm settle transition failed: {err}"
                                                            ));
                                                            health.sync_from_runtime(
                                                                &session, &hb, ts,
                                                            );
                                                            let _ = write_health_telemetry(
                                                                &cfg.health_file,
                                                                &health,
                                                            );
                                                        }
                                                    }
                                                    if !skip_echo_clear {
                                                        write_typing_stop_signal(&cfg.data_dir, ts);
                                                        let cfg_c = cfg.clone();
                                                        let tok_c = token.clone();
                                                        let tr_c = Arc::clone(&hot_transport);
                                                        spawn_side_worker(
                                                            "pure-bot-echo-clear",
                                                            move || {
                                                                let _ = update_pending_seen_status(
                                                                    &cfg_c, &tok_c, &tr_c, "done",
                                                                    ts,
                                                                );
                                                            },
                                                        );
                                                    }
                                                    if ws_broken {
                                                        health.sync_from_runtime(&session, &hb, ts);
                                                        let _ = write_health_telemetry(
                                                            &cfg.health_file,
                                                            &health,
                                                        );
                                                        break;
                                                    }
                                                }
                                            }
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
                                "MESSAGE_REACTION_ADD" => {
                                    match process_reaction_add(cfg, &data, &session.bot_user_id) {
                                        Ok(ReactionAction::Enqueued(_)) => {
                                            health.messages_in =
                                                health.messages_in.saturating_add(1);
                                            health.sync_from_runtime(&session, &hb, ts);
                                            let _ =
                                                write_health_telemetry(&cfg.health_file, &health);
                                        }
                                        Ok(ReactionAction::IgnoredBot) => {
                                            if let Some((target_mid, emoji)) =
                                                extract_own_bot_channel_reaction(
                                                    cfg,
                                                    &data,
                                                    &session.bot_user_id,
                                                )
                                                && !take_auto_intake_reaction(target_mid, emoji)
                                                && let Some(lag) = reply_lag_tracker
                                                    .on_bot_explicit_reaction(
                                                        target_mid, emoji, ts,
                                                    )
                                            {
                                                health.record_reply_lag(lag);
                                                let _ = maybe_write_compact_needed_flag(
                                                    &cfg.data_dir,
                                                    ts,
                                                    &health.reply_lag_samples,
                                                    health.heartbeat_ms,
                                                    &mut last_compact_flag_ts,
                                                );
                                                health.sync_from_runtime(&session, &hb, ts);
                                                let _ = write_health_telemetry(
                                                    &cfg.health_file,
                                                    &health,
                                                );
                                            }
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
        let inbox_wait_path = cfg.inbox_file.clone();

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

            // Wait deterministically for client to flush ok-100 to inbox.jsonl (up to 3s), then trigger graceful shutdown.
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(raw) = fs::read_to_string(&inbox_wait_path)
                    && raw.contains("ok-100")
                {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            stop_server.store(true, Ordering::SeqCst);

            // 7. Drain any immediate OP 3 presence / OP 1 heartbeat frames (capped), then expect graceful CLOSE(1000).
            let mut close_frame = server_recv_frame(&mut stream, &mut sbuf);
            for _ in 0..8 {
                if close_frame.opcode != WsOpcode::Text {
                    break;
                }
                let frame_json = json::parse(close_frame.as_text().unwrap()).unwrap();
                let op = frame_json
                    .as_object()
                    .unwrap()
                    .get("op")
                    .and_then(JsonValue::as_u64_exact);
                if op == Some(1) {
                    close_frame = server_recv_frame(&mut stream, &mut sbuf);
                    continue;
                }
                assert_eq!(
                    frame_json
                        .as_object()
                        .unwrap()
                        .get("op")
                        .and_then(JsonValue::as_u64_exact),
                    Some(3)
                );
                close_frame = server_recv_frame(&mut stream, &mut sbuf);
            }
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

        // Clean intake classifier: media receipts, quiet acks, and 💭 for all other active text.
        assert_eq!(select_seen_emoji(&mk("1", "聽一下", vec![], vec!["a.ogg"], vec![])), "🎧");
        assert_eq!(select_seen_emoji(&mk("2", "看這張", vec!["a.png"], vec![], vec![])), "🖼️");
        assert_eq!(select_seen_emoji(&mk("2b", "附檔", vec![], vec![], vec!["doc.pdf"])), "📎");
        assert_eq!(select_seen_emoji(&mk("3", "好", vec![], vec![], vec![])), "👌");
        assert_eq!(select_seen_emoji(&mk("4", "OK!", vec![], vec![], vec![])), "👌");
        assert_eq!(select_seen_emoji(&mk("5", "收到。", vec![], vec![], vec![])), "👌");
        assert_eq!(select_seen_emoji(&mk("6", "直播架構怎麼設計？", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("7", "好?", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("8", "這裡壞了卡住", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("9", "快去優化 Rust", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("10", "效果我很滿意太棒了", vec![], vec![], vec![])), "💭");
        assert_eq!(select_seen_emoji(&mk("11", "哈囉晚安", vec![], vec![], vec![])), "💭");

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
        assert!(INTAKE_QUIET_POOL.contains(&r1.as_str()));
        assert!(!INTAKE_QUIET_POOL.contains(&"👂"));
        assert!(!INTAKE_QUIET_POOL.contains(&"😼"));

        // Active text messages always get 💭 (no dumb keyword/random emoji stamping).
        assert_eq!(classify_intake_kind(&mk_txt("恩我喜歡")), IntakeKind::Thinking);
        assert_eq!(pick_intake_emoji(&mk_txt("壞了"), &cfg.data_dir, 0), SEEN_EMOJI_THINKING);
        assert_eq!(pick_intake_emoji(&mk_txt("隨便聊聊"), &cfg.data_dir, 0), SEEN_EMOJI_THINKING);

        // Burst-dedup: active 💭 within 10s suppresses duplicate 💭 on rapid follow-up lines.
        let pseen = cfg.data_dir.join("pending-seen-burst.json");
        assert!(!has_recent_pending_thinking(&pseen, 100.0, DEFAULT_THINKING_BURST_DEDUP_SECS));
        save_pending_seen(&pseen, "1001", SEEN_EMOJI_THINKING, 100.0).unwrap();
        assert!(has_recent_pending_thinking(&pseen, 105.0, DEFAULT_THINKING_BURST_DEDUP_SECS));
        assert!(!has_recent_pending_thinking(&pseen, 111.0, DEFAULT_THINKING_BURST_DEDUP_SECS));
        let _ = fs::remove_file(&pseen);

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
        assert_eq!(parse_silence_guard_secs(false, None), None);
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
        let ep_nocolon = parse_iso8601_to_epoch("2026-12-27T23:00:00+0800").unwrap();
        assert!((ep_nocolon - 1_798_383_600.0).abs() < 0.01, "must not treat +0800 as 800h");
        let ep_neg = parse_iso8601_to_epoch("2026-12-27T09:30:00-0530").unwrap();
        assert!((ep_neg - 1_798_383_600.0).abs() < 0.01);
        assert!(parse_iso8601_to_epoch("2026-99-99T99:99:99+99:99").is_none());
        assert!(parse_iso8601_to_epoch("中a-12-31T00:00:00Z").is_none());
        assert!(parse_iso8601_to_epoch("not-a-timestamp").is_none());

        let cfg = temp_cfg("health-eval", "555666", "111222");
        let now = 2_000_000.0;
        // Missing health.json + inactive service -> FAIL.
        let r_bad = evaluate_health_with_listener(&cfg, now, Some("inactive"), false, Some(true));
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
        let r_ok = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
        assert!(r_ok.ok, "reasons={:?}", r_ok.reasons);
        assert!(r_ok.to_json().contains("\"status\":\"PASS\""));

        // Stale heartbeat ACK -> FAIL.
        h.last_ack_ts = Some(now - 120.0);
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let r_stale = evaluate_health_with_listener(&cfg, now, Some("active"), false, Some(true));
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
        let r_lag = evaluate_health_with_listener(&cfg, now, Some("active"), false, Some(true));
        assert!(!r_lag.ok);
        assert!(r_lag.reasons.iter().any(|r| r.contains("unread inbox lag")));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn health_latency_thresholds_and_compact_flag() {
        let cfg = temp_cfg("health-latency", "555666", "111222");
        let now = 2_000_000.0;

        // 1. Single 18.0s outlier spike -> NO slow_reply_lag WARN, NO compact flag.
        let mut pending: VecDeque<(String, f64)> = VecDeque::new();
        let mut last_flag = None;
        record_user_msg(&mut pending, "u1", 100.0);
        let lag_spike = consume_reply_lag(&mut pending, Some("u1"), 118.0);
        assert_eq!(lag_spike, Some(18.0));
        assert!(pending.is_empty(), "pending must remove paired entry");

        let mut h = HealthTelemetry::new(now - 60.0);
        h.state = "READY".to_string();
        h.last_ack_ts = Some(now - 10.0);
        h.heartbeat_ms = Some(220);
        h.record_reply_lag(lag_spike.unwrap());
        h.session_active = true;
        write_health_telemetry(&cfg.health_file, &h).unwrap();

        let wrote_single = maybe_write_compact_needed_flag(
            &cfg.data_dir,
            118.0,
            &h.reply_lag_samples,
            h.heartbeat_ms,
            &mut last_flag,
        )
        .unwrap();
        assert!(!wrote_single, "single outlier spike must not write flag");
        assert!(!cfg.data_dir.join(COMPACT_NEEDED_FLAG_FILE).exists());

        let r_single = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
        assert!(r_single.ok);
        assert!(r_single.reasons.is_empty(), "single spike reasons={:?}", r_single.reasons);
        assert_eq!(r_single.last_reply_lag_s, Some(18.0));
        assert_eq!(r_single.reply_lag_count, 1);
        assert_eq!(r_single.reply_lag_p50_s, Some(18.0));
        assert_eq!(r_single.reply_lag_p95_s, Some(18.0));
        assert!(r_single.to_json().contains("\"status\":\"PASS\""));

        // 2. 3 samples [2.0, 3.0, 18.0] (P50=3.0, P95=18.0) -> triggers slow_reply_lag WARN + flag!
        h.reply_lag_samples.clear();
        for s in [2.0, 3.0, 18.0] {
            h.record_reply_lag(s);
        }
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let r_slow_lag = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
        assert!(r_slow_lag.ok, "slow latency should keep ok=true");
        assert_eq!(r_slow_lag.reply_lag_count, 3);
        assert_eq!(r_slow_lag.reply_lag_p50_s, Some(3.0));
        assert_eq!(r_slow_lag.reply_lag_p95_s, Some(18.0));
        assert!(
            r_slow_lag
                .reasons
                .iter()
                .any(|r| r.contains("slow_reply_lag")),
            "reasons={:?}",
            r_slow_lag.reasons
        );
        assert!(r_slow_lag.to_json().contains("\"status\":\"WARN\""));

        let wrote_flag = maybe_write_compact_needed_flag(
            &cfg.data_dir,
            200.0,
            &h.reply_lag_samples,
            h.heartbeat_ms,
            &mut last_flag,
        )
        .unwrap();
        assert!(wrote_flag);
        let flag_path = cfg.data_dir.join(COMPACT_NEEDED_FLAG_FILE);
        assert!(flag_path.exists());
        let flag_raw = fs::read_to_string(&flag_path).unwrap();
        assert!(flag_raw.contains("\"reply_lag_count\":3"), "flag={flag_raw}");
        assert!(flag_raw.contains("\"reply_lag_p50_s\":3"), "flag={flag_raw}");
        assert!(flag_raw.contains("\"reply_lag_p95_s\":18"), "flag={flag_raw}");
        assert!(flag_raw.contains("\"heartbeat_ms\":220"), "flag={flag_raw}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&flag_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "compact-needed.flag must be 0600");
        }

        // Within 5-minute cooldown -> must NOT rewrite flag.
        let wrote_cooldown = maybe_write_compact_needed_flag(
            &cfg.data_dir,
            200.0 + 120.0,
            &[2.0, 3.0, 25.0],
            h.heartbeat_ms,
            &mut last_flag,
        )
        .unwrap();
        assert!(!wrote_cooldown);

        // After 5-minute cooldown -> writes again.
        let wrote_after = maybe_write_compact_needed_flag(
            &cfg.data_dir,
            200.0 + COMPACT_FLAG_COOLDOWN_S,
            &[2.0, 3.0, 25.0],
            h.heartbeat_ms,
            &mut last_flag,
        )
        .unwrap();
        assert!(wrote_after);

        // 3. 5 healthy samples [2.0, 2.5, 3.0, 3.2, 4.0] -> PASS, NO flag.
        h.reply_lag_samples.clear();
        for s in [2.0, 2.5, 3.0, 3.2, 4.0] {
            h.record_reply_lag(s);
        }
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let wrote_healthy = maybe_write_compact_needed_flag(
            &cfg.data_dir,
            600.0,
            &h.reply_lag_samples,
            h.heartbeat_ms,
            &mut last_flag,
        )
        .unwrap();
        assert!(!wrote_healthy);
        let r_ok = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
        assert!(r_ok.ok);
        assert!(r_ok.reasons.is_empty(), "reasons={:?}", r_ok.reasons);
        assert_eq!(r_ok.reply_lag_count, 5);
        assert_eq!(r_ok.reply_lag_p50_s, Some(3.0));
        assert_eq!(r_ok.reply_lag_p95_s, Some(4.0));
        assert!(r_ok.to_json().contains("\"status\":\"PASS\""));

        // 4. Stale > 300s user msg is ignored and evicted.
        record_user_msg(&mut pending, "u-stale", 100.0);
        assert_eq!(consume_reply_lag(&mut pending, Some("u-stale"), 450.0), None);
        assert!(pending.is_empty());

        // 5. Rolling window caps at REPLY_LAG_WINDOW_CAP (20).
        h.reply_lag_samples.clear();
        for i in 0..25 {
            h.record_reply_lag(i as f64);
        }
        assert_eq!(h.reply_lag_samples.len(), REPLY_LAG_WINDOW_CAP);
        assert_eq!(h.reply_lag_samples.first(), Some(&5.0));

        // 6. heartbeat_ms == 1500 -> slow_heartbeat WARN.
        h.reply_lag_samples.clear();
        h.last_reply_lag_s = Some(3.5);
        h.heartbeat_ms = Some(1500);
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        let r_slow_hb = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
        assert!(r_slow_hb.ok);
        assert!(
            r_slow_hb
                .reasons
                .iter()
                .any(|r| r.contains("slow_heartbeat")),
            "reasons={:?}",
            r_slow_hb.reasons
        );
        assert!(r_slow_hb.to_json().contains("\"status\":\"WARN\""));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn closing_ack_skips_thinking_and_normal_never_auto_promotes() {
        let cfg = temp_cfg("closing-ack", "555666", "111222");
        let tok = SecretToken::new("mock-bot-token-closing").unwrap();
        let http = MockHttp::new();
        let pfile = cfg.data_dir.join("pending-seen.json");

        let mk = |id: &str, content: &str, images: Vec<&str>| InboxRecord {
            id: id.to_string(),
            ts: "1000.0".to_string(),
            author: "syuan".to_string(),
            content: content.to_string(),
            images: images.into_iter().map(str::to_string).collect(),
            audio: vec![],
            files: vec![],
        };

        // (a) Positive: normal message gets 💭 and never auto-promotes to ⚙️ even after > 60s.
        let normal = mk("92001", "幫我查一下狀態", vec![]);
        assert!(!should_skip_closing_ack_react(&normal));
        assert_eq!(classify_intake_kind(&normal), IntakeKind::Thinking);
        assert_eq!(select_seen_emoji(&normal), SEEN_EMOJI_THINKING);
        save_pending_seen(&pfile, "92001", SEEN_EMOJI_THINKING, 1000.0).unwrap();
        // Stale-thinking sweep clears to done (never promotes to ⚙️).
        let _ = reconcile_stale_thinking_reaction(
            &cfg,
            &tok,
            &http,
            ChatState::Idle,
            1065.0,
            STALE_THINKING_REACTION_TIMEOUT_S,
        );
        let items = read_pending_seen_items(&pfile, 1065.0);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].2, SEEN_EMOJI_THINKING);
        assert!(http.calls.borrow().is_empty());

        // (b) Negative: pure closing acks return is_closing_ack == true and skip 💭.
        for ack in [
            "晚安",
            "灣安",
            "晚安啦!",
            "晚安喔～",
            "早點睡。",
            "掰",
            "掰掰！",
            "goodnight",
            "GN",
            "gn!",
            "bye...",
            "ByeBye?",
        ] {
            assert!(is_closing_ack(ack), "expected closing ack for {ack:?}");
            assert!(
                should_skip_closing_ack_react(&mk("92002", ack, vec![])),
                "expected skip for text-only {ack:?}"
            );
        }
        // Media-bearing closing ack must NOT skip its media receipt.
        assert!(!should_skip_closing_ack_react(&mk("92003", "晚安", vec!["pic.png"])));

        // (c) Negative: mixed/substantive message returns is_closing_ack == false.
        assert!(!is_closing_ack("晚安幫我查一下"));
        assert!(!should_skip_closing_ack_react(&mk("92004", "晚安幫我查一下", vec![])));
        assert!(!is_closing_ack(""));
        assert!(!is_closing_ack("..."));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn reply_lag_queue_attributes_by_message_reference_and_evicts_stale() {
        let mut q: VecDeque<(String, f64)> = VecDeque::new();

        // (a) M1@100, M2@107.5, bot replies referencing M1@108.3 -> 8.3s (not 0.8s), M2 kept.
        record_user_msg(&mut q, "M1", 100.0);
        record_user_msg(&mut q, "M2", 107.5);
        // Duplicate ID preserves original arrival_ts.
        record_user_msg(&mut q, "M1", 106.0);
        assert_eq!(q.len(), 2);
        let payload = json::parse(
            r#"{"id":"b1","message_reference":{"message_id":"M1"}}"#,
        )
        .unwrap();
        let ref_id = extract_message_reference_id(&payload);
        assert_eq!(ref_id, Some("M1"));
        assert_eq!(consume_reply_lag(&mut q, ref_id, 108.3), Some(8.3));
        assert_eq!(q.len(), 1);
        assert_eq!(q.front().map(|(id, _)| id.as_str()), Some("M2"));

        // (b) Replying to unknown/already-answered ID returns None without popping M2.
        assert_eq!(consume_reply_lag(&mut q, Some("M1"), 109.0), None);
        assert_eq!(consume_reply_lag(&mut q, Some("UNKNOWN"), 109.0), None);
        assert_eq!(q.len(), 1);
        assert_eq!(q.front().map(|(id, _)| id.as_str()), Some("M2"));

        // (c) Absent message_reference pops oldest non-stale FIFO.
        record_user_msg(&mut q, "M3", 110.0);
        assert_eq!(consume_reply_lag(&mut q, None, 112.5), Some(5.0));
        assert_eq!(q.len(), 1);
        assert_eq!(q.front().map(|(id, _)| id.as_str()), Some("M3"));

        // (d) Stale >300s entries are evicted.
        assert_eq!(consume_reply_lag(&mut q, None, 411.0), None);
        assert!(q.is_empty());
    }

    #[test]
    fn own_bot_message_create_auto_clears_unless_no_settle_guard() {
        let cfg = temp_cfg("bot-echo-clear", "555666", "111222");
        let tok = SecretToken::new("mock-bot-token-echo").unwrap();
        let http = MockHttp::new();
        let pfile = cfg.data_dir.join("pending-seen.json");
        let bot_uid = "999888777";

        let bot_msg = json::parse(&format!(
            r#"{{"id":"101","channel_id":"555666","author":{{"id":"{bot_uid}","bot":true}},"content":"done"}}"#
        ))
        .unwrap();
        let other_bot = json::parse(
            r#"{"id":"102","channel_id":"555666","author":{"id":"444444","bot":true},"content":"other"}"#,
        )
        .unwrap();
        let wrong_ch = json::parse(&format!(
            r#"{{"id":"103","channel_id":"999999","author":{{"id":"{bot_uid}","bot":true}},"content":"elsewhere"}}"#
        ))
        .unwrap();

        // Other bot / wrong channel -> ignored.
        save_pending_seen(&pfile, "93001", "⚙️", 2000.0).unwrap();
        assert!(!handle_own_bot_message_create(&cfg, &tok, &http, &other_bot, bot_uid, 2005.0));
        assert!(!handle_own_bot_message_create(&cfg, &tok, &http, &wrong_ch, bot_uid, 2005.0));
        assert!(pfile.exists());

        // Active no-settle guard -> skips clearing.
        mark_no_settle_window(&cfg.data_dir, 10.0, 2005.0);
        assert!(is_no_settle_active(&cfg.data_dir, 2010.0));
        assert!(!handle_own_bot_message_create(&cfg, &tok, &http, &bot_msg, bot_uid, 2010.0));
        assert!(pfile.exists());

        // After guard expires -> stops typing & clears transient status emoji, keeps 🖼️.
        save_pending_seen(&pfile, "93002", "🖼️", 2000.0).unwrap();
        assert!(handle_own_bot_message_create(&cfg, &tok, &http, &bot_msg, bot_uid, 2020.0));
        assert!(!pfile.exists());
        assert!(read_typing_stop_signal(&cfg.data_dir) >= 2020.0);
        let calls: Vec<(HttpMethod, String)> = http
            .calls
            .borrow()
            .iter()
            .map(|c| (c.0, c.1.split("/reactions/").nth(1).unwrap_or("").to_string()))
            .collect();
        assert_eq!(
            calls,
            vec![(HttpMethod::Delete, "%E2%9A%99%EF%B8%8F/@me".to_string())]
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn process_reaction_add_acl_and_inbox_shape() {
        let owner_id = "987654321098765432";
        let cfg = temp_cfg("react-add", "123456789012345678", owner_id);
        fs::write(
            &cfg.history_file,
            r#"{"id":"555000111222333444","content":"deploy finished cleanly"}"#,
        )
        .unwrap();

        // Wrong channel -> ignored.
        let wrong_ch = json::parse(&format!(
            r#"{{"channel_id":"999","user_id":"{owner_id}","message_id":"555000111222333444","emoji":{{"name":"👍"}}}}"#
        ))
        .unwrap();
        assert_eq!(
            process_reaction_add(&cfg, &wrong_ch, "bot999").unwrap(),
            ReactionAction::IgnoredChannel
        );

        // Unauthorized user -> ignored.
        let unauth = json::parse(
            r#"{"channel_id":"123456789012345678","user_id":"777777777777777777","message_id":"555000111222333444","emoji":{"name":"👍"}}"#,
        )
        .unwrap();
        assert_eq!(
            process_reaction_add(&cfg, &unauth, "bot999").unwrap(),
            ReactionAction::IgnoredUnallowedUser
        );

        // Bot self-reaction -> ignored.
        let self_bot = json::parse(
            r#"{"channel_id":"123456789012345678","user_id":"bot999","message_id":"555000111222333444","emoji":{"name":"👍"}}"#,
        )
        .unwrap();
        assert_eq!(
            process_reaction_add(&cfg, &self_bot, "bot999").unwrap(),
            ReactionAction::IgnoredBot
        );
        assert!(!cfg.inbox_file.exists());

        // Authorized owner reaction -> enqueued with history preview & 0600 mode.
        let ok_ev = json::parse(&format!(
            r#"{{"channel_id":"123456789012345678","user_id":"{owner_id}","message_id":"555000111222333444","member":{{"nick":"syuan","user":{{"id":"{owner_id}","bot":false}}}},"emoji":{{"name":"🔥"}}}}"#
        ))
        .unwrap();
        match process_reaction_add(&cfg, &ok_ev, "bot999").unwrap() {
            ReactionAction::Enqueued(rec) => {
                assert!(rec.id.starts_with("react_555000111222333444_"));
                assert_eq!(rec.content, "[Reaction 🔥 on: deploy finished cleanly]");
            }
            other => panic!("expected Enqueued, got {other:?}"),
        }
        assert_mode_0600(&cfg.inbox_file);
        let raw = fs::read_to_string(&cfg.inbox_file).unwrap();
        let parsed = json::parse(raw.trim()).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.get("kind").and_then(JsonValue::as_str), Some("reaction"));
        assert_eq!(obj.get("emoji").and_then(JsonValue::as_str), Some("🔥"));
        assert_eq!(
            obj.get("target_message_id").and_then(JsonValue::as_str),
            Some("555000111222333444")
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn process_interaction_create_modal_submit_and_acl() {
        let owner_id = "987654321098765432";
        let cfg = temp_cfg("ix-modal", "123456789012345678", owner_id);
        let tok = SecretToken::new("fake_bot_token_12345").unwrap();
        let http = MockInteractionHttp::default();
        let secret_ix_token = "super_secret_modal_token_abc";

        let modal = json::parse(&format!(
            r#"{{"id":"223456789012345678","token":"{secret_ix_token}","type":5,"channel_id":"123456789012345678","member":{{"nick":"syuan-m","user":{{"id":"{owner_id}","username":"syuan"}}}},"data":{{"custom_id":"modal:quick_task","components":[{{"type":1,"components":[{{"type":4,"custom_id":"title","value":"fix bug"}}]}},{{"type":1,"components":[{{"type":4,"custom_id":"note","value":"urgent"}}]}} ]}}}}"#
        ))
        .unwrap();

        // Negative: unauthorized user modal submit -> ignored without callback.
        let unauth_modal = json::parse(&format!(
            r#"{{"id":"223456789012345679","token":"{secret_ix_token}","type":5,"channel_id":"123456789012345678","member":{{"user":{{"id":"777777777777777777"}}}},"data":{{"custom_id":"modal:quick_task","components":[]}}}}"#
        ))
        .unwrap();
        assert_eq!(
            process_interaction_create(&cfg, &tok, &http, &unauth_modal, "bot999").unwrap(),
            InteractionAction::IgnoredUnallowedUser
        );
        assert!(http.calls.lock().unwrap().is_empty());

        match process_interaction_create(&cfg, &tok, &http, &modal, "bot999").unwrap() {
            InteractionAction::Enqueued(rec) => {
                assert_eq!(rec.id, "ix-223456789012345678");
                assert_eq!(rec.author, "syuan-m");
                assert_eq!(rec.content, "[Modal modal:quick_task] title=fix bug | note=urgent");
            }
            other => panic!("expected Enqueued modal, got {other:?}"),
        }
        assert_mode_0600(&cfg.inbox_file);
        let raw = fs::read_to_string(&cfg.inbox_file).unwrap();
        assert!(!raw.contains(secret_ix_token));
        let parsed = json::parse(raw.trim()).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(
            obj.get("event_type").and_then(JsonValue::as_str),
            Some("modal_submit")
        );
        assert_eq!(
            obj.get("custom_id").and_then(JsonValue::as_str),
            Some("modal:quick_task")
        );
        let fields = obj.get("fields").and_then(JsonValue::as_object).unwrap();
        assert_eq!(fields.get("title").and_then(JsonValue::as_str), Some("fix bug"));
        assert_eq!(fields.get("note").and_then(JsonValue::as_str), Some("urgent"));

        // Verify ephemeral type 4 callback was sent.
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let body = calls[0].2.as_deref().unwrap_or("");
        assert!(body.contains("\"type\":4"), "body={body}");
        assert!(body.contains("\"flags\":64"), "body={body}");

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn status_with_target_and_latest_inbox_fallback() {
        let cfg = temp_cfg("status-fallback", "555666", "111222");
        let tok = SecretToken::new("mock-bot-token-statusfb").unwrap();
        let http = MockHttp::new();
        let rec = InboxRecord {
            id: "940011223344556677".to_string(),
            ts: "1000.0".to_string(),
            author: "syuan".to_string(),
            content: "hello".to_string(),
            images: vec![],
            audio: vec![],
            files: vec![],
        };
        append_inbox_record(&cfg.inbox_file, &rec).unwrap();

        // No pending-seen.json -> falls back to latest valid snowflake in inbox.jsonl.
        let n = update_pending_seen_status_with_target(&cfg, &tok, &http, "working", 1010.0, None)
            .unwrap();
        assert_eq!(n, 1);
        let pfile = cfg.data_dir.join("pending-seen.json");
        let items = read_pending_seen_items(&pfile, 1010.0);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "940011223344556677");
        assert_eq!(items[0].2, "⚙️");

        // Explicit --msg targets specified snowflake.
        http.calls.borrow_mut().clear();
        let n2 = update_pending_seen_status_with_target(
            &cfg,
            &tok,
            &http,
            "warn",
            1020.0,
            Some("950011223344556688"),
        )
        .unwrap();
        assert_eq!(n2, 1);
        assert!(
            http.calls
                .borrow()
                .iter()
                .any(|c| c.0 == HttpMethod::Put && c.1.contains("950011223344556688"))
        );

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn history_tail_and_formatting() {
        let cfg = temp_cfg("history-tail", "555666", "111222");
        assert!(read_history_tail(&cfg.history_file, 5).is_empty());
        assert!(format_history_human(&[]).contains("no #chief Discord history"));

        fs::write(
            &cfg.history_file,
            "{\"id\":\"1\",\"ts\":\"2026-12-27T10:00:00+08:00\",\"author\":\"syuan\",\"content\":\"one\"}\n\
             {\"id\":\"2\",\"ts\":\"2026-12-27T10:01:00+08:00\",\"author\":\"bot\",\"is_bot\":true,\"content\":\"two\"}\n\
             not json\n\
             {\"id\":\"3\",\"ts\":\"2026-12-27T10:02:00+08:00\",\"author\":\"wh\",\"is_webhook\":true,\"content\":\"three\"}\n",
        )
        .unwrap();
        let tail = read_history_tail(&cfg.history_file, 2);
        assert_eq!(tail.len(), 2);
        let j = format_history_json(&tail);
        assert!(j.contains("\"two\"") && j.contains("\"three\"") && !j.contains("\"one\""));
        let h = format_history_human(&tail);
        assert!(h.contains("(bot) bot: two"));
        assert!(h.contains("(webhook) wh: three"));

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[test]
    fn liveness_guard_detects_0231_deaf_incident_presence_cooldown_and_recovery() {
        let base = PresenceState::default();
        assert_eq!(base.discord_status, "online");

        // 1. Negative: healthy pure-watch, empty inbox -> online, no alert.
        let mut ls = LivenessState::default();
        let d_ok = ls.evaluate(&base, true, 0, 0.0, 1000.0);
        assert_eq!(d_ok.effective_presence.discord_status, "online");
        assert!(d_ok.alert_message.is_none());
        assert!(!ls.deaf);

        // 2. Negative: brief normal turn (pure-watch absent 10s, 1 unread aged 10s) -> no alert, no flicker.
        let d_turn0 = ls.evaluate(&base, false, 1, 0.0, 1010.0);
        assert_eq!(d_turn0.effective_presence.discord_status, "online");
        assert!(d_turn0.alert_message.is_none());
        let d_turn1 = ls.evaluate(&base, false, 1, 10.0, 1020.0);
        assert_eq!(d_turn1.effective_presence.discord_status, "online");
        assert!(d_turn1.alert_message.is_none());
        // Recovers without ever alerting -> NO spurious recovery notice!
        let d_turn_back = ls.evaluate(&base, true, 0, 0.0, 1022.0);
        assert_eq!(d_turn_back.effective_presence.discord_status, "online");
        assert!(d_turn_back.alert_message.is_none());

        // 3. Exact 02:31-02:34 regression: listener missing >= 25s + 8 unread aged 163s -> dnd + 1 alert.
        let _ = ls.evaluate(&base, false, 8, 138.0, 2000.0);
        let d_deaf = ls.evaluate(&base, false, 8, 163.0, 2025.0);
        assert!(ls.deaf);
        assert_eq!(d_deaf.effective_presence.discord_status, "dnd");
        assert!(d_deaf.effective_presence.text.contains("監聽中斷"));
        assert!(d_deaf.effective_presence.text.contains("未讀 8 則"));
        let msg = d_deaf.alert_message.expect("must alert when deaf");
        assert!(msg.contains("pure-watch 未啟動"), "msg={msg}");
        assert!(msg.contains("未讀 8 則"), "msg={msg}");
        assert!(msg.contains("163s"), "msg={msg}");

        // 4. Negative: cooldown suppression (5s later still deaf -> NO spam, presence stays dnd).
        let d_cd = ls.evaluate(&base, false, 8, 168.0, 2030.0);
        assert_eq!(d_cd.effective_presence.discord_status, "dnd");
        assert!(d_cd.alert_message.is_none(), "cooldown must suppress repeat alert");

        // 5. Re-alert after 300s cooldown expires while still deaf.
        let d_re = ls.evaluate(&base, false, 9, 463.0, 2325.0);
        assert!(d_re.alert_message.is_some(), "must re-alert after cooldown");

        // 6. Recovery: listener comes back -> snaps to online + sends 1 recovery line.
        let d_rec = ls.evaluate(&base, true, 0, 0.0, 2340.0);
        assert!(!ls.deaf);
        assert_eq!(d_rec.effective_presence.discord_status, "online");
        assert!(d_rec.is_recovery);
        assert!(d_rec.alert_message.unwrap().contains("已恢復監聽"));
        // Next healthy tick emits nothing.
        assert!(ls.evaluate(&base, true, 0, 0.0, 2345.0).alert_message.is_none());

        // 7. Idle deaf (missing >= 60s, unread=0) -> yellow idle presence, NO channel spam.
        let _ = ls.evaluate(&base, false, 0, 0.0, 3000.0);
        let d_idle_deaf = ls.evaluate(&base, false, 0, 0.0, 3060.0);
        assert!(!ls.deaf);
        assert_eq!(d_idle_deaf.effective_presence.discord_status, "idle");
        assert!(d_idle_deaf.effective_presence.text.contains("監聽未掛"));
        assert!(d_idle_deaf.alert_message.is_none());

        // 8. Hung Chief (pure-watch alive yet unread aged >= 120s) -> idle + alert, recovers when drained.
        let d_stalled = ls.evaluate(&base, true, 2, 125.0, 4000.0);
        assert!(ls.deaf);
        assert_eq!(d_stalled.effective_presence.discord_status, "idle");
        assert!(d_stalled.effective_presence.text.contains("處理塞車"));
        assert!(d_stalled.alert_message.unwrap().contains("游標沒動"));
        let d_stalled_rec = ls.evaluate(&base, true, 0, 0.0, 4010.0);
        assert!(d_stalled_rec.is_recovery);
        assert_eq!(d_stalled_rec.effective_presence.discord_status, "online");

        // 9. Health report regression: READY + 8 unread + listener missing -> FAIL + deaf=true.
        let cfg = temp_cfg("health-deaf", "555666", "111222");
        let now = 2_000_000.0;
        let mut h = HealthTelemetry::new(now - 60.0);
        h.state = "READY".to_string();
        h.last_ack_ts = Some(now - 5.0);
        h.heartbeat_ms = Some(217);
        h.session_active = true;
        write_health_telemetry(&cfg.health_file, &h).unwrap();
        for i in 0..8 {
            let rec = InboxRecord {
                id: format!("m{i}"),
                ts: format!("{}", now - (163.0 - i as f64)),
                author: "syuan".to_string(),
                content: "hello".to_string(),
                images: vec![],
                audio: vec![],
                files: vec![],
            };
            append_inbox_record(&cfg.inbox_file, &rec).unwrap();
        }
        let r_deaf = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(false));
        assert!(!r_deaf.ok, "READY + 8 unread + no pure-watch MUST fail health");
        assert!(r_deaf.deaf);
        assert!(!r_deaf.listener_alive);
        assert!(r_deaf.reasons.iter().any(|r| r.contains("listener_missing")));
        let r_json = r_deaf.to_json();
        assert!(r_json.contains("\"deaf\":true"), "json={r_json}");
        assert!(r_json.contains("\"listener_alive\":false"), "json={r_json}");

        // 10. Periodic tick MUST preserve active dnd override (never revert to online while deaf).
        let tok = fake_token();
        let http = MockHttp::new();
        let mut tick_state = PeriodicTickState::default();
        let mut op3_sent: Vec<String> = Vec::new();
        let dnd_override = PresenceState {
            state: "warn".to_string(),
            discord_status: "dnd".to_string(),
            text: "監聽中斷｜未讀 8 則（163s）".to_string(),
            ts: now,
        };
        let _ = run_periodic_tick_with_presence_override(
            &cfg,
            &tok,
            &http,
            now,
            &mut tick_state,
            Some(&dnd_override),
            |p| {
                op3_sent.push(p.to_string());
                Ok(())
            },
            &mut h,
        )
        .unwrap();
        assert_eq!(op3_sent.len(), 1);
        assert!(op3_sent[0].contains("\"status\":\"dnd\""), "op3={}", op3_sent[0]);
        assert!(!op3_sent[0].contains("\"status\":\"online\""), "op3={}", op3_sent[0]);

        // 11. Fake /proc probe test (positive + shell wrapper negative).
        let proc_root = cfg.data_dir.join("fake-proc");
        fs::create_dir_all(proc_root.join("1001")).unwrap();
        fs::write(
            proc_root.join("1001/cmdline"),
            b"bash\0-c\0pgrep -af 'pure-watch wait-event'\0",
        )
        .unwrap();
        assert!(!is_wait_event_running(&proc_root), "bash -c wrapper must not match");
        fs::create_dir_all(proc_root.join("1002")).unwrap();
        fs::write(
            proc_root.join("1002/cmdline"),
            b"/home/user/.local/bin/pure-watch\0wait-event\0--timeout\x0021600\0",
        )
        .unwrap();
        assert!(is_wait_event_running(&proc_root), "real pure-watch must match");

        // 12. Env gating helper.
        assert!(parse_deaf_alert_enabled(false, None));
        assert!(!parse_deaf_alert_enabled(true, None));
        assert!(!parse_deaf_alert_enabled(false, Some("0")));
        assert!(parse_deaf_alert_enabled(true, Some("1")));

        // 13. Failed deaf-alert send reverts commitment -> retries in 30s (not 300s) & preserves recovery.
        let mut ls_retry = LivenessState::default();
        let _ = ls_retry.evaluate(&base, false, 3, 20.0, 5000.0);
        let snap_before_alert = ls_retry.alert_snapshot();
        let d_first = ls_retry.evaluate(&base, false, 3, 45.0, 5025.0);
        assert!(d_first.alert_message.is_some());
        ls_retry.revert_failed_alert(snap_before_alert, 5025.0);
        assert!(ls_retry.alert_kind.is_none());
        // 15s later -> still inside 30s retry backoff.
        assert!(ls_retry.evaluate(&base, false, 3, 60.0, 5040.0).alert_message.is_none());
        // 30s later -> retries!
        let d_retry = ls_retry.evaluate(&base, false, 3, 75.0, 5055.0);
        assert!(d_retry.alert_message.is_some(), "must retry after 30s backoff");
        // Failed recovery send -> preserves alert_kind so recovery re-emits after 30s.
        let snap_before_rec = ls_retry.alert_snapshot();
        let d_rec_try = ls_retry.evaluate(&base, true, 0, 0.0, 5060.0);
        assert!(d_rec_try.is_recovery);
        ls_retry.revert_failed_alert(snap_before_rec, 5060.0);
        assert_eq!(ls_retry.alert_kind, Some(LivenessAlertKind::Deaf));
        // Inside 30s backoff -> recovery waits instead of hammering every 5s.
        assert!(!ls_retry.evaluate(&base, true, 0, 0.0, 5070.0).is_recovery);
        let d_rec_retry = ls_retry.evaluate(&base, true, 0, 0.0, 5091.0);
        assert!(d_rec_retry.is_recovery, "recovery must retry if previous send failed");

        // 14. Tail-read & seek inbox stats regression (large file >64 KiB + truncated reset).
        let big_cfg = temp_cfg("inbox-seek", "555666", "111222");
        let mut big_lines = String::new();
        let mut offset_after_200 = 0u64;
        for i in 0..205 {
            let pad = "x".repeat(400);
            let rec = InboxRecord {
                id: format!("{}", 1_500_000_000_000_000_000u64 + i),
                ts: format!("2026-12-28T10:00:{:02}+00:00", i % 60),
                author: "syuan".to_string(),
                content: pad,
                images: vec![],
                audio: vec![],
                files: vec![],
            };
            big_lines.push_str(&rec.to_json());
            big_lines.push('\n');
            if i == 199 {
                offset_after_200 = big_lines.len() as u64;
            }
        }
        fs::write(&big_cfg.inbox_file, big_lines.as_bytes()).unwrap();
        let cursor_p = big_cfg.data_dir.join("inbox.cursor");
        #[cfg(unix)]
        let big_ino = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&big_cfg.inbox_file).unwrap().ino()
        };
        #[cfg(not(unix))]
        let big_ino = 0u64;
        fs::write(&cursor_p, format!("{{\"inode\":{big_ino},\"offset\":{offset_after_200}}}\n")).unwrap();
        let st = get_inbox_stats(&big_cfg.inbox_file, &cursor_p, 1_798_452_060.0);
        assert_eq!(st.total_lines, 205);
        assert_eq!(st.unread_count, 5);
        assert_eq!(
            latest_inbox_message_id(&big_cfg.inbox_file).as_deref(),
            Some("1500000000000000204")
        );
        // Truncated file (smaller than cursor offset) resets cleanly to 0.
        fs::write(&big_cfg.inbox_file, "").unwrap();
        let st_trunc = get_inbox_stats(&big_cfg.inbox_file, &cursor_p, 1_798_452_060.0);
        assert_eq!(st_trunc.cursor_offset, 0);
        assert_eq!(st_trunc.unread_count, 0);
        let _ = fs::remove_dir_all(&big_cfg.data_dir);

        let _ = fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn query_service_active_times_out_and_nulls_stdin() {
        use std::os::unix::fs::PermissionsExt;
        if std::env::var("PURE_W2C_CHILD").as_deref() == Ok("sysc") {
            let start = Instant::now();
            let _ = query_service_active();
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "query_service_active lacked timeout: {:?}",
                start.elapsed()
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("pure-discord-sysc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("systemctl");
        fs::write(&fake, "#!/bin/sh\nsleep 6\necho active\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let path_val = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
        let exe = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new(exe)
            .args(["--exact", "daemon::tests::query_service_active_times_out_and_nulls_stdin"])
            .env("PURE_W2C_CHILD", "sysc")
            .env("PATH", path_val)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let st = loop {
            match child.try_wait().unwrap() {
                Some(s) => break Some(s),
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => thread::sleep(Duration::from_millis(50)),
            }
        };
        let _ = fs::remove_dir_all(&dir);
        assert!(st.is_some_and(|s| s.success()), "query_service_active timed out or failed");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_attachment_downloads_sets_proto_redir_and_null_stdin() {
        use std::os::unix::fs::PermissionsExt;
        if std::env::var("PURE_W2C_CHILD").as_deref() == Ok("curl") {
            let cfg = temp_cfg("curl-w2c", "123", "456");
            let payload = json::parse(
                r#"{"attachments":[{"url":"https://cdn.discordapp.com/attachments/1/2/a.png","filename":"a.png"}]}"#,
            )
            .unwrap();
            spawn_attachment_downloads(&cfg, &payload, "999", false);
            let log = std::path::PathBuf::from(std::env::var("FAKE_CURL_LOG").unwrap());
            let deadline = Instant::now() + Duration::from_secs(3);
            while !log.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(25));
            }
            let _ = fs::remove_dir_all(&cfg.data_dir);
            return;
        }
        let dir = std::env::temp_dir().join(format!("pure-discord-curl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("curl.log");
        let fake = dir.join("curl");
        fs::write(
            &fake,
            "#!/bin/sh\n{\n  printf 'ARGS:'; for a in \"$@\"; do printf ' %s' \"$a\"; done; printf '\\n'\n  printf 'STDIN:'; cat; printf '\\n'\n} > \"$FAKE_CURL_LOG.tmp\" && mv \"$FAKE_CURL_LOG.tmp\" \"$FAKE_CURL_LOG\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let path_val = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
        let exe = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "daemon::tests::spawn_attachment_downloads_sets_proto_redir_and_null_stdin",
            ])
            .env("PURE_W2C_CHILD", "curl")
            .env("PURE_DISCORD_AUTO_DOWNLOAD", "1")
            .env("FAKE_CURL_LOG", &log)
            .env("PATH", path_val)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(b"SECRET_STDIN\n");
        }
        let out = child.wait_with_output().unwrap();
        let content = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert!(out.status.success(), "curl child failed");
        assert!(
            content.contains("--proto-redir =https"),
            "curl missing --proto-redir =https: {content:?}"
        );
        assert!(
            !content.contains("SECRET_STDIN"),
            "curl stole parent stdin: {content:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn spawn_audio_sidecar_stt_nulls_stdin() {
        use std::os::unix::fs::PermissionsExt;
        if std::env::var("PURE_W2C_CHILD").as_deref() == Ok("stt") {
            let home = std::path::PathBuf::from(std::env::var("HOME").unwrap());
            let audio = home.join("voice.ogg");
            fs::write(&audio, b"fake").unwrap();
            spawn_audio_sidecar_stt(audio);
            let log = std::path::PathBuf::from(std::env::var("FAKE_STT_LOG").unwrap());
            let deadline = Instant::now() + Duration::from_secs(3);
            while !log.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(25));
            }
            return;
        }
        let dir = std::env::temp_dir().join(format!("pure-discord-stt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let py_dir = dir.join(".local/share/whisper-venv/bin");
        fs::create_dir_all(&py_dir).unwrap();
        let log = dir.join("stt.log");
        let fake_py = py_dir.join("python");
        fs::write(
            &fake_py,
            "#!/bin/sh\nprintf 'STDIN:'; cat > \"$FAKE_STT_LOG.tmp\" && mv \"$FAKE_STT_LOG.tmp\" \"$FAKE_STT_LOG\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake_py, fs::Permissions::from_mode(0o755)).unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new(exe)
            .args(["--exact", "daemon::tests::spawn_audio_sidecar_stt_nulls_stdin"])
            .env("PURE_W2C_CHILD", "stt")
            .env("HOME", &dir)
            .env("FAKE_STT_LOG", &log)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(b"SECRET_STDIN\n");
        }
        let out = child.wait_with_output().unwrap();
        let content = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert!(out.status.success(), "stt child failed");
        assert!(
            !content.contains("SECRET_STDIN"),
            "stt python stole parent stdin: {content:?}"
        );
    }
}
