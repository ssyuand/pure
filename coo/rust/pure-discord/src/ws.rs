//! Pure RFC 6455 WebSocket frame codec and Discord Gateway v10 payload builders.
//!
//! Zero external crates. Designed to plug directly into Slice 3's live TLS Gateway loop.

use crate::discord::SecretToken;
use crate::json::push_json_str;
use crate::store::{
    PRESENCE_ALLOWED_DISCORD_STATUSES, PRESENCE_DEFAULT_TEXT, PRESENCE_TEXT_MAX_LEN, PresenceState,
    collapse_whitespace_truncate,
};
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

/// GUILDS (1<<0) | GUILD_MESSAGES (1<<9) | GUILD_MESSAGE_REACTIONS (1<<10) | MESSAGE_CONTENT (1<<15).
pub const GATEWAY_INTENTS: u32 = (1 << 0) | (1 << 9) | (1 << 10) | (1 << 15);
pub const MAX_CONTROL_PAYLOAD_LEN: usize = 125;
pub const DEFAULT_MAX_FRAME_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WsOpcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WsOpcode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    pub const fn is_control(self) -> bool {
        (self as u8) >= 0x8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseFrame {
    pub code: u16,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

impl WsFrame {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Text,
            payload: s.into().into_bytes(),
        }
    }

    pub fn ping(payload: impl Into<Vec<u8>>) -> Result<Self, WsError> {
        let payload = payload.into();
        if payload.len() > MAX_CONTROL_PAYLOAD_LEN {
            return Err(WsError::ControlFrameTooLarge(payload.len()));
        }
        Ok(Self {
            fin: true,
            opcode: WsOpcode::Ping,
            payload,
        })
    }

    pub fn pong(payload: impl Into<Vec<u8>>) -> Result<Self, WsError> {
        let payload = payload.into();
        if payload.len() > MAX_CONTROL_PAYLOAD_LEN {
            return Err(WsError::ControlFrameTooLarge(payload.len()));
        }
        Ok(Self {
            fin: true,
            opcode: WsOpcode::Pong,
            payload,
        })
    }

    pub fn close(code: Option<u16>, reason: &str) -> Result<Self, WsError> {
        let mut payload = Vec::new();
        match code {
            Some(c) => {
                if !is_valid_close_code(c) {
                    return Err(WsError::InvalidCloseCode(c));
                }
                payload.extend_from_slice(&c.to_be_bytes());
                payload.extend_from_slice(reason.as_bytes());
            }
            None => {
                if !reason.is_empty() {
                    return Err(WsError::InvalidClosePayload);
                }
            }
        }
        if payload.len() > MAX_CONTROL_PAYLOAD_LEN {
            return Err(WsError::ControlFrameTooLarge(payload.len()));
        }
        Ok(Self {
            fin: true,
            opcode: WsOpcode::Close,
            payload,
        })
    }

    pub fn as_text(&self) -> Result<&str, WsError> {
        std::str::from_utf8(&self.payload).map_err(|_| WsError::InvalidUtf8)
    }

    pub fn parse_close(&self) -> Result<Option<CloseFrame>, WsError> {
        if self.opcode != WsOpcode::Close {
            return Err(WsError::InvalidClosePayload);
        }
        parse_close_payload(&self.payload)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    Incomplete { needed: usize },
    InvalidOpcode(u8),
    NonZeroRsv(u8),
    FragmentedControlFrame,
    ControlFrameTooLarge(usize),
    PayloadTooLarge(u64),
    InvalidPayloadLength,
    NonMinimalLength,
    UnexpectedMask,
    MissingMask,
    InvalidUtf8,
    InvalidClosePayload,
    InvalidCloseCode(u16),
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::Incomplete { needed } => {
                write!(f, "incomplete websocket frame (need at least {needed} bytes)")
            }
            WsError::InvalidOpcode(op) => write!(f, "invalid websocket opcode 0x{op:x}"),
            WsError::NonZeroRsv(rsv) => write!(f, "non-zero websocket RSV bits 0x{rsv:x}"),
            WsError::FragmentedControlFrame => write!(f, "fragmented websocket control frame"),
            WsError::ControlFrameTooLarge(n) => {
                write!(f, "control frame payload too large ({n} > 125)")
            }
            WsError::PayloadTooLarge(n) => write!(f, "frame payload exceeds limit ({n} bytes)"),
            WsError::InvalidPayloadLength => write!(f, "invalid 64-bit payload length (MSB set)"),
            WsError::NonMinimalLength => write!(f, "non-minimal payload length encoding"),
            WsError::UnexpectedMask => write!(f, "unexpected masked frame from server"),
            WsError::MissingMask => write!(f, "client frame missing required mask"),
            WsError::InvalidUtf8 => write!(f, "invalid UTF-8 in websocket text/close payload"),
            WsError::InvalidClosePayload => write!(f, "invalid close frame payload"),
            WsError::InvalidCloseCode(c) => write!(f, "invalid websocket close code {c}"),
        }
    }
}

impl std::error::Error for WsError {}

/// Validates RFC 6455 §7.4 close status codes (includes Discord Gateway codes 4000..=4999).
pub const fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Returns `true` for fatal non-resumable Discord Gateway close codes.
pub const fn is_fatal_discord_close_code(code: u16) -> bool {
    matches!(code, 4004 | 4010 | 4011 | 4012 | 4013 | 4014)
}

/// Parses an RFC 6455 close frame payload (`0` bytes -> `None`, `>= 2` bytes -> `code` + UTF-8 `reason`).
pub fn parse_close_payload(payload: &[u8]) -> Result<Option<CloseFrame>, WsError> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() == 1 || payload.len() > MAX_CONTROL_PAYLOAD_LEN {
        return Err(WsError::InvalidClosePayload);
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    if !is_valid_close_code(code) {
        return Err(WsError::InvalidCloseCode(code));
    }
    let reason = std::str::from_utf8(&payload[2..])
        .map_err(|_| WsError::InvalidUtf8)?
        .to_string();
    Ok(Some(CloseFrame { code, reason }))
}

/// Encodes an RFC 6455 frame with optional 4-byte client masking key.
pub fn encode_frame(frame: &WsFrame, mask: Option<[u8; 4]>) -> Result<Vec<u8>, WsError> {
    if frame.opcode.is_control() {
        if !frame.fin {
            return Err(WsError::FragmentedControlFrame);
        }
        if frame.payload.len() > MAX_CONTROL_PAYLOAD_LEN {
            return Err(WsError::ControlFrameTooLarge(frame.payload.len()));
        }
        if frame.opcode == WsOpcode::Close {
            let _ = parse_close_payload(&frame.payload)?;
        }
    } else if frame.opcode == WsOpcode::Text && frame.fin && std::str::from_utf8(&frame.payload).is_err()
    {
        return Err(WsError::InvalidUtf8);
    }

    let len = frame.payload.len();
    let mask_bit: u8 = if mask.is_some() { 0x80 } else { 0x00 };
    let header_len = 2
        + if len < 126 {
            0
        } else if len <= u16::MAX as usize {
            2
        } else {
            8
        }
        + if mask.is_some() { 4 } else { 0 };

    let mut out = Vec::with_capacity(header_len + len);
    let b0 = (if frame.fin { 0x80 } else { 0x00 }) | (frame.opcode as u8);
    out.push(b0);

    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if let Some(key) = mask {
        out.extend_from_slice(&key);
        for (i, &b) in frame.payload.iter().enumerate() {
            out.push(b ^ key[i & 3]);
        }
    } else {
        out.extend_from_slice(&frame.payload);
    }

    Ok(out)
}

/// Encodes a client-to-server RFC 6455 frame (always masked per RFC 6455 §5.1).
pub fn encode_client_frame(frame: &WsFrame, mask: [u8; 4]) -> Result<Vec<u8>, WsError> {
    encode_frame(frame, Some(mask))
}

/// Encodes a server-to-client RFC 6455 frame (always unmasked per RFC 6455 §5.1).
pub fn encode_server_frame(frame: &WsFrame) -> Result<Vec<u8>, WsError> {
    encode_frame(frame, None)
}

/// Decodes one RFC 6455 frame from `buf`, returning `(frame, bytes_consumed)`.
///
/// `expected_masked`:
/// - `Some(false)`: client decoding server frames (rejects masked frames per RFC 6455 §5.1)
/// - `Some(true)`: server decoding client frames (rejects unmasked frames per RFC 6455 §5.1)
/// - `None`: accepts either masked or unmasked frames
pub fn decode_frame(
    buf: &[u8],
    expected_masked: Option<bool>,
) -> Result<(WsFrame, usize), WsError> {
    decode_frame_with_limit(buf, expected_masked, DEFAULT_MAX_FRAME_PAYLOAD_LEN)
}

pub fn decode_frame_with_limit(
    buf: &[u8],
    expected_masked: Option<bool>,
    max_payload: usize,
) -> Result<(WsFrame, usize), WsError> {
    if buf.len() < 2 {
        return Err(WsError::Incomplete { needed: 2 });
    }

    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let rsv = b0 & 0x70;
    if rsv != 0 {
        return Err(WsError::NonZeroRsv(rsv));
    }
    let raw_op = b0 & 0x0F;
    let opcode = WsOpcode::from_u8(raw_op).ok_or(WsError::InvalidOpcode(raw_op))?;

    let masked = (b1 & 0x80) != 0;
    match expected_masked {
        Some(false) if masked => return Err(WsError::UnexpectedMask),
        Some(true) if !masked => return Err(WsError::MissingMask),
        _ => {}
    }

    if opcode.is_control() && !fin {
        return Err(WsError::FragmentedControlFrame);
    }

    let mut pos = 2usize;
    let len_code = b1 & 0x7F;
    let payload_len_u64: u64 = match len_code {
        0..=125 => len_code as u64,
        126 => {
            if buf.len() < pos + 2 {
                return Err(WsError::Incomplete { needed: pos + 2 });
            }
            let l = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as u64;
            pos += 2;
            if l < 126 {
                return Err(WsError::NonMinimalLength);
            }
            l
        }
        127 => {
            if buf.len() < pos + 8 {
                return Err(WsError::Incomplete { needed: pos + 8 });
            }
            let raw = u64::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            pos += 8;
            if (raw & (1u64 << 63)) != 0 {
                return Err(WsError::InvalidPayloadLength);
            }
            if raw <= u16::MAX as u64 {
                return Err(WsError::NonMinimalLength);
            }
            raw
        }
        _ => unreachable!(),
    };

    if opcode.is_control() && payload_len_u64 > MAX_CONTROL_PAYLOAD_LEN as u64 {
        return Err(WsError::ControlFrameTooLarge(payload_len_u64 as usize));
    }
    if payload_len_u64 > max_payload as u64 {
        return Err(WsError::PayloadTooLarge(payload_len_u64));
    }
    let payload_len = payload_len_u64 as usize;

    let mask_key = if masked {
        if buf.len() < pos + 4 {
            return Err(WsError::Incomplete { needed: pos + 4 });
        }
        let k = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(k)
    } else {
        None
    };

    let total_len = pos
        .checked_add(payload_len)
        .ok_or(WsError::PayloadTooLarge(payload_len_u64))?;
    if buf.len() < total_len {
        return Err(WsError::Incomplete { needed: total_len });
    }

    let raw_payload = &buf[pos..total_len];
    let payload = if let Some(key) = mask_key {
        raw_payload
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i & 3])
            .collect()
    } else {
        raw_payload.to_vec()
    };

    if opcode == WsOpcode::Text && fin && std::str::from_utf8(&payload).is_err() {
        return Err(WsError::InvalidUtf8);
    }
    if opcode == WsOpcode::Close {
        let _ = parse_close_payload(&payload)?;
    }

    Ok((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        total_len,
    ))
}

/// Zeroizing wire-bytes wrapper for sensitive encoded WebSocket client frames (`OP 2` / `OP 6`).
pub struct SecretWireFrame(Vec<u8>);

impl AsRef<[u8]> for SecretWireFrame {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretWireFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_WS_WIRE_FRAME]")
    }
}

impl Drop for SecretWireFrame {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Redacting, zeroizing wrapper for sensitive Gateway JSON frames (`OP 2` IDENTIFY / `OP 6` RESUME).
#[derive(PartialEq, Eq)]
pub struct SecretPayload(String);

impl SecretPayload {
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn into_ws_frame(self) -> WsFrame {
        WsFrame::text(self.0.clone())
    }

    /// Encodes this sensitive text payload directly into a masked RFC 6455 wire frame
    /// without leaving unzeroized intermediate copies behind.
    pub fn encode_client_wire(&self, mask: [u8; 4]) -> Result<SecretWireFrame, WsError> {
        let payload = self.0.as_bytes();
        let len = payload.len();
        let header_len = 2
            + if len < 126 {
                0
            } else if len <= u16::MAX as usize {
                2
            } else {
                8
            }
            + 4;
        let mut out = Vec::with_capacity(header_len + len);
        out.push(0x80 | (WsOpcode::Text as u8));
        if len < 126 {
            out.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        Ok(SecretWireFrame(out))
    }
}

impl fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_GATEWAY_PAYLOAD]")
    }
}

impl fmt::Display for SecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_GATEWAY_PAYLOAD]")
    }
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        // SAFETY: zero bytes are valid UTF-8.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

fn build_presence_data_json(state: &PresenceState) -> String {
    let clean_text = collapse_whitespace_truncate(&state.text, PRESENCE_TEXT_MAX_LEN);
    let final_text = if clean_text.is_empty() {
        PRESENCE_DEFAULT_TEXT
    } else {
        &clean_text
    };

    let status_lower = state.discord_status.trim().to_ascii_lowercase();
    let final_status = if PRESENCE_ALLOWED_DISCORD_STATUSES.contains(&status_lower.as_str()) {
        status_lower.as_str()
    } else {
        "online"
    };

    let mut out = String::with_capacity(final_text.len() + 96);
    out.push_str("{\"since\":null,\"activities\":[{\"name\":");
    push_json_str(&mut out, final_text);
    out.push_str(",\"type\":3}],\"status\":");
    push_json_str(&mut out, final_status);
    out.push_str(",\"afk\":false}");
    out
}

/// Builds a Discord Gateway `OP 3` Presence Update JSON payload (`Watching`, `type: 3`).
pub fn build_presence_payload(state: &PresenceState) -> String {
    let data = build_presence_data_json(state);
    let mut out = String::with_capacity(data.len() + 16);
    out.push_str("{\"op\":3,\"d\":");
    out.push_str(&data);
    out.push('}');
    out
}

/// Builds a Discord Gateway `OP 2` IDENTIFY payload wrapped in a zeroizing, redacted `SecretPayload`.
pub fn build_identify_payload(
    token: &SecretToken,
    intents: u32,
    presence: &PresenceState,
) -> SecretPayload {
    let pres_json = build_presence_data_json(presence);
    let mut out = String::with_capacity(token.expose().len() + pres_json.len() + 140);
    out.push_str("{\"op\":2,\"d\":{\"token\":");
    push_json_str(&mut out, token.expose());
    out.push_str(",\"intents\":");
    out.push_str(&intents.to_string());
    out.push_str(
        ",\"properties\":{\"os\":\"linux\",\"browser\":\"chief-discord\",\"device\":\"chief-discord\"},\"presence\":",
    );
    out.push_str(&pres_json);
    out.push_str("}}");
    SecretPayload(out)
}

/// Builds a Discord Gateway `OP 6` RESUME payload wrapped in a zeroizing, redacted `SecretPayload`.
pub fn build_resume_payload(token: &SecretToken, session_id: &str, seq: u64) -> SecretPayload {
    let mut out = String::with_capacity(token.expose().len() + session_id.len() + 64);
    out.push_str("{\"op\":6,\"d\":{\"token\":");
    push_json_str(&mut out, token.expose());
    out.push_str(",\"session_id\":");
    push_json_str(&mut out, session_id);
    out.push_str(",\"seq\":");
    out.push_str(&seq.to_string());
    out.push_str("}}");
    SecretPayload(out)
}

/// Builds a Discord Gateway `OP 1` Heartbeat JSON payload (`d: null` or `d: <seq>`).
pub fn build_heartbeat_payload(seq: Option<u64>) -> String {
    match seq {
        Some(n) => format!("{{\"op\":1,\"d\":{n}}}"),
        None => "{\"op\":1,\"d\":null}".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{self, JsonValue};
    use pure_fsm::ChatState;

    #[test]
    fn rfc6455_roundtrip_small_medium_large_and_control_frames() {
        let mask = [0x37, 0xFA, 0x21, 0x3D];

        // 7-bit length (< 126 bytes), UTF-8 CJK + emoji, masked client frame.
        let small = WsFrame::text("哈囉 Discord 🚀");
        let wire_small = encode_client_frame(&small, mask).unwrap();
        assert_eq!(wire_small[0], 0x81);
        assert_eq!(wire_small[1] & 0x80, 0x80);
        let (dec_small, consumed_small) = decode_frame(&wire_small, Some(true)).unwrap();
        assert_eq!(consumed_small, wire_small.len());
        assert_eq!(dec_small, small);
        assert_eq!(dec_small.as_text().unwrap(), "哈囉 Discord 🚀");

        // 16-bit extended length (126..=65535 bytes), unmasked server frame.
        let med_text = "A".repeat(1024);
        let med = WsFrame::text(med_text.clone());
        let wire_med = encode_server_frame(&med).unwrap();
        assert_eq!(wire_med[1], 126);
        assert_eq!(u16::from_be_bytes([wire_med[2], wire_med[3]]), 1024);
        let (dec_med, consumed_med) = decode_frame(&wire_med, Some(false)).unwrap();
        assert_eq!(consumed_med, wire_med.len());
        assert_eq!(dec_med.as_text().unwrap(), med_text);

        // 64-bit extended length (>= 65536 bytes), masked client frame.
        let large_text = "x".repeat(70_000);
        let large = WsFrame::text(large_text.clone());
        let wire_large = encode_client_frame(&large, mask).unwrap();
        assert_eq!(wire_large[1], 0x80 | 127);
        let encoded_len = u64::from_be_bytes(wire_large[2..10].try_into().unwrap());
        assert_eq!(encoded_len, 70_000);
        let (dec_large, consumed_large) = decode_frame(&wire_large, Some(true)).unwrap();
        assert_eq!(consumed_large, wire_large.len());
        assert_eq!(dec_large.as_text().unwrap(), large_text);

        // Ping / Pong / Close frames + Discord custom close code 4004.
        let ping = WsFrame::ping(b"hb-ping".to_vec()).unwrap();
        let wire_ping = encode_server_frame(&ping).unwrap();
        let (dec_ping, _) = decode_frame(&wire_ping, Some(false)).unwrap();
        assert_eq!(dec_ping.opcode, WsOpcode::Ping);
        assert_eq!(dec_ping.payload, b"hb-ping");

        let pong = WsFrame::pong(b"hb-ping".to_vec()).unwrap();
        let wire_pong = encode_client_frame(&pong, mask).unwrap();
        let (dec_pong, _) = decode_frame(&wire_pong, Some(true)).unwrap();
        assert_eq!(dec_pong.opcode, WsOpcode::Pong);
        assert_eq!(dec_pong.payload, b"hb-ping");

        let close_ok = WsFrame::close(Some(1000), "normal shutdown").unwrap();
        let wire_close = encode_server_frame(&close_ok).unwrap();
        let (dec_close, _) = decode_frame(&wire_close, Some(false)).unwrap();
        assert_eq!(
            dec_close.parse_close().unwrap(),
            Some(CloseFrame {
                code: 1000,
                reason: "normal shutdown".to_string()
            })
        );

        let close_4004 = WsFrame::close(Some(4004), "auth failed").unwrap();
        let wire_4004 = encode_server_frame(&close_4004).unwrap();
        let (dec_4004, _) = decode_frame(&wire_4004, Some(false)).unwrap();
        let parsed_4004 = dec_4004.parse_close().unwrap().unwrap();
        assert_eq!(parsed_4004.code, 4004);
        assert!(is_fatal_discord_close_code(parsed_4004.code));
        assert!(!is_fatal_discord_close_code(1000));

        // Empty close frame (0-byte payload) is valid and parses to None.
        let close_empty = WsFrame::close(None, "").unwrap();
        let wire_empty = encode_server_frame(&close_empty).unwrap();
        let (dec_empty, _) = decode_frame(&wire_empty, Some(false)).unwrap();
        assert_eq!(dec_empty.parse_close().unwrap(), None);
    }

    #[test]
    fn rfc6455_rejects_malformed_frames_bad_masks_and_invalid_utf8() {
        let mask = [1, 2, 3, 4];

        // Masked frame rejected when expecting server (unmasked) frame.
        let masked_wire = encode_client_frame(&WsFrame::text("hi"), mask).unwrap();
        assert_eq!(
            decode_frame(&masked_wire, Some(false)),
            Err(WsError::UnexpectedMask)
        );

        // Unmasked frame rejected when expecting client (masked) frame.
        let unmasked_wire = encode_server_frame(&WsFrame::text("hi")).unwrap();
        assert_eq!(
            decode_frame(&unmasked_wire, Some(true)),
            Err(WsError::MissingMask)
        );

        // Truncated buffer returns Incomplete with exact needed bytes.
        assert_eq!(
            decode_frame(&unmasked_wire[..1], Some(false)),
            Err(WsError::Incomplete { needed: 2 })
        );
        assert_eq!(
            decode_frame(&unmasked_wire[..unmasked_wire.len() - 1], Some(false)),
            Err(WsError::Incomplete {
                needed: unmasked_wire.len()
            })
        );

        // Non-zero RSV bit rejected.
        assert_eq!(
            decode_frame(&[0xC1, 0x00], Some(false)),
            Err(WsError::NonZeroRsv(0x40))
        );

        // Reserved/invalid opcode rejected.
        assert_eq!(
            decode_frame(&[0x83, 0x00], Some(false)),
            Err(WsError::InvalidOpcode(0x3))
        );

        // Fragmented control frame (FIN=0 on PING) rejected.
        assert_eq!(
            decode_frame(&[0x09, 0x00], Some(false)),
            Err(WsError::FragmentedControlFrame)
        );

        // Control frame > 125 bytes rejected (both on construct and decode).
        assert_eq!(
            WsFrame::ping(vec![0u8; 126]),
            Err(WsError::ControlFrameTooLarge(126))
        );
        assert_eq!(
            decode_frame(&[0x89, 126, 0x00, 126], Some(false)),
            Err(WsError::ControlFrameTooLarge(126))
        );

        // Non-minimal 16-bit length encoding (encoding len=10 with 126 marker) rejected.
        assert_eq!(
            decode_frame(&[0x81, 126, 0x00, 10], Some(false)),
            Err(WsError::NonMinimalLength)
        );

        // 64-bit length with MSB=1 rejected.
        assert_eq!(
            decode_frame(&[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1], Some(false)),
            Err(WsError::InvalidPayloadLength)
        );

        // Invalid UTF-8 in text frame rejected.
        assert_eq!(
            decode_frame(&[0x81, 0x02, 0xFF, 0xFE], Some(false)),
            Err(WsError::InvalidUtf8)
        );

        // 1-byte close frame payload rejected.
        assert_eq!(
            decode_frame(&[0x88, 0x01, 0x03], Some(false)),
            Err(WsError::InvalidClosePayload)
        );

        // Forbidden close code (1005 / 999) rejected.
        assert_eq!(
            WsFrame::close(Some(1005), ""),
            Err(WsError::InvalidCloseCode(1005))
        );
        assert_eq!(
            decode_frame(&[0x88, 0x02, 0x03, 0xE7], Some(false)),
            Err(WsError::InvalidCloseCode(999))
        );

        // Max payload cap enforcement prevents OOM.
        assert_eq!(
            decode_frame_with_limit(&[0x82, 126, 0x04, 0x00], Some(false), 512),
            Err(WsError::PayloadTooLarge(1024))
        );
    }

    #[test]
    fn gateway_op1_op2_op3_payload_builders_match_discord_v10_and_redact_token() {
        // OP 1 Heartbeat
        assert_eq!(build_heartbeat_payload(None), "{\"op\":1,\"d\":null}");
        assert_eq!(build_heartbeat_payload(Some(42)), "{\"op\":1,\"d\":42}");

        // OP 3 Presence Update (Watching, type: 3)
        let warn_pres = PresenceState::from_chat_state(ChatState::Warn, 100.0);
        let op3_raw = build_presence_payload(&warn_pres);
        let op3 = json::parse(&op3_raw).unwrap();
        let op3_obj = op3.as_object().unwrap();
        assert_eq!(op3_obj.get("op").and_then(JsonValue::as_u64_exact), Some(3));
        let d3 = op3_obj.get("d").unwrap().as_object().unwrap();
        assert_eq!(d3.get("since"), Some(&JsonValue::Null));
        assert_eq!(d3.get("status").and_then(JsonValue::as_str), Some("idle"));
        assert_eq!(d3.get("afk").and_then(JsonValue::as_bool), Some(false));
        let acts = d3.get("activities").unwrap().as_array().unwrap();
        assert_eq!(acts.len(), 1);
        let act0 = acts[0].as_object().unwrap();
        assert_eq!(
            act0.get("name").and_then(JsonValue::as_str),
            Some("需注意｜有異常")
        );
        assert_eq!(act0.get("type").and_then(JsonValue::as_u64_exact), Some(3));

        // Negative sanitization on Presence: bogus status + whitespace text falls back cleanly.
        let bad_pres = PresenceState {
            state: "x".into(),
            discord_status: "BOGUS".into(),
            text: "   \n\t  ".into(),
            ts: 0.0,
        };
        let op3_san = json::parse(&build_presence_payload(&bad_pres)).unwrap();
        let d3_san = op3_san.as_object().unwrap().get("d").unwrap().as_object().unwrap();
        assert_eq!(d3_san.get("status").and_then(JsonValue::as_str), Some("online"));
        assert_eq!(
            d3_san.get("activities").unwrap().as_array().unwrap()[0]
                .as_object()
                .unwrap()
                .get("name")
                .and_then(JsonValue::as_str),
            Some(PRESENCE_DEFAULT_TEXT)
        );

        // OP 2 IDENTIFY (redacted in Debug/Display, exact structure in exposed JSON).
        let raw_tok = ["FAKE_ID_TOKEN", "ABCDEF", "0123456789xyz"].join(".");
        let tok = SecretToken::new(raw_tok.clone()).unwrap();
        let idle_pres = PresenceState::from_chat_state(ChatState::Idle, 0.0);
        let op2_secret = build_identify_payload(&tok, GATEWAY_INTENTS, &idle_pres);

        assert!(!format!("{op2_secret:?}").contains(&raw_tok));
        assert!(!format!("{op2_secret}").contains(&raw_tok));
        assert_eq!(format!("{op2_secret}"), "[REDACTED_GATEWAY_PAYLOAD]");

        let op2 = json::parse(op2_secret.expose()).unwrap();
        let op2_obj = op2.as_object().unwrap();
        assert_eq!(op2_obj.get("op").and_then(JsonValue::as_u64_exact), Some(2));
        let d2 = op2_obj.get("d").unwrap().as_object().unwrap();
        assert_eq!(d2.get("token").and_then(JsonValue::as_str), Some(raw_tok.as_str()));
        assert_eq!(
            d2.get("intents").and_then(JsonValue::as_u64_exact),
            Some(34305)
        );
        let props = d2.get("properties").unwrap().as_object().unwrap();
        assert_eq!(props.get("os").and_then(JsonValue::as_str), Some("linux"));
        assert_eq!(
            props.get("browser").and_then(JsonValue::as_str),
            Some("chief-discord")
        );
        let p2 = d2.get("presence").unwrap().as_object().unwrap();
        assert_eq!(p2.get("status").and_then(JsonValue::as_str), Some("online"));
        assert_eq!(
            p2.get("activities").unwrap().as_array().unwrap()[0]
                .as_object()
                .unwrap()
                .get("type")
                .and_then(JsonValue::as_u64_exact),
            Some(3)
        );

        // OP 6 RESUME (redacted in Debug/Display, exact structure + masked wire roundtrip).
        let op6_secret = build_resume_payload(&tok, "sess_abc123", 77);
        assert!(!format!("{op6_secret:?}").contains(&raw_tok));
        assert!(!format!("{op6_secret}").contains(&raw_tok));
        let wire = op6_secret.encode_client_wire([0x11, 0x22, 0x33, 0x44]).unwrap();
        assert!(!format!("{wire:?}").contains(&raw_tok));
        let (dec_op6, consumed) = decode_frame(wire.as_ref(), Some(true)).unwrap();
        assert_eq!(consumed, wire.as_ref().len());
        let op6 = json::parse(dec_op6.as_text().unwrap()).unwrap();
        let op6_obj = op6.as_object().unwrap();
        assert_eq!(op6_obj.get("op").and_then(JsonValue::as_u64_exact), Some(6));
        let d6 = op6_obj.get("d").unwrap().as_object().unwrap();
        assert_eq!(d6.get("token").and_then(JsonValue::as_str), Some(raw_tok.as_str()));
        assert_eq!(
            d6.get("session_id").and_then(JsonValue::as_str),
            Some("sess_abc123")
        );
        assert_eq!(d6.get("seq").and_then(JsonValue::as_u64_exact), Some(77));
    }
}
