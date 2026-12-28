//! Discord Gateway v10 WebSocket handshake, TLS (`openssl s_client`) / loopback TCP stream,
//! `HeartbeatTracker`, and `GatewaySession` state machine (zero external crates).

use crate::crypto::{compute_ws_accept, generate_mask_key, generate_ws_key};
use crate::discord::{DISCORD_USER_AGENT, SecretToken};
use crate::json::{self, JsonValue, safe_ts};
use crate::store::PresenceState;
use crate::ws::{
    CloseFrame, DEFAULT_MAX_FRAME_PAYLOAD_LEN, GATEWAY_INTENTS, SecretPayload, WsError, WsFrame,
    WsOpcode, build_identify_payload, build_resume_payload, decode_frame, encode_client_frame,
    is_fatal_discord_close_code,
};
use pure_fsm::redact_secrets;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::{c_int, c_ulong};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

pub const DEFAULT_GATEWAY_BASE_URL: &str = "wss://gateway.discord.gg";
pub const MAX_HANDSHAKE_BYTES: usize = 32 * 1024;
pub const MAX_MISSED_HEARTBEAT_ACKS: u32 = 2;
pub const DEFAULT_HEARTBEAT_INTERVAL_S: f64 = 41.25;
pub const INITIAL_BACKOFF_S: f64 = 2.0;
pub const MAX_BACKOFF_S: f64 = 60.0;

#[cfg(unix)]
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[cfg(unix)]
const POLLIN: i16 = 0x0001;
#[cfg(unix)]
const POLLERR: i16 = 0x0008;
#[cfg(unix)]
const POLLHUP: i16 = 0x0010;
#[cfg(unix)]
const POLLNVAL: i16 = 0x0020;

#[cfg(unix)]
unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayError {
    InvalidUrl(String),
    Handshake(String),
    Transport(String),
    Frame(WsError),
    Protocol(String),
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GatewayError::InvalidUrl(m) => write!(f, "invalid gateway url: {m}"),
            GatewayError::Handshake(m) => write!(f, "websocket handshake failed: {m}"),
            GatewayError::Transport(m) => write!(f, "gateway transport error: {m}"),
            GatewayError::Frame(e) => write!(f, "websocket frame error: {e}"),
            GatewayError::Protocol(m) => write!(f, "gateway protocol error: {m}"),
        }
    }
}

impl std::error::Error for GatewayError {}

impl From<WsError> for GatewayError {
    fn from(err: WsError) -> Self {
        GatewayError::Frame(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayScheme {
    Wss,
    WsLoopback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayUrl {
    pub scheme: GatewayScheme,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl GatewayUrl {
    /// Parses a Gateway WebSocket URL. Allows `wss://<host>[:port][/path[?query]]`
    /// and strictly loopback `ws://127.0.0.1:<port>[/path[?query]]` (for local tests).
    pub fn parse(raw: &str) -> Result<Self, GatewayError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(GatewayError::InvalidUrl("empty url".into()));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(GatewayError::InvalidUrl(
                "url must not contain whitespace or control characters".into(),
            ));
        }

        let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("wss://") {
            (GatewayScheme::Wss, r, 443u16)
        } else if let Some(r) = trimmed.strip_prefix("ws://") {
            (GatewayScheme::WsLoopback, r, 80u16)
        } else {
            return Err(GatewayError::InvalidUrl(
                "scheme must be wss:// (or ws://127.0.0.1:<port> for loopback tests)".into(),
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
            return Err(GatewayError::InvalidUrl(
                "invalid authority in gateway url".into(),
            ));
        }

        let (host, port) = match authority.split_once(':') {
            Some((h, p_str)) => {
                if p_str.is_empty() || p_str.contains(':') {
                    return Err(GatewayError::InvalidUrl("invalid port".into()));
                }
                let p: u16 = p_str
                    .parse()
                    .map_err(|_| GatewayError::InvalidUrl("port out of range".into()))?;
                if p == 0 {
                    return Err(GatewayError::InvalidUrl("port must be non-zero".into()));
                }
                (h, p)
            }
            None => {
                if scheme == GatewayScheme::WsLoopback {
                    return Err(GatewayError::InvalidUrl(
                        "ws:// loopback url requires an explicit port".into(),
                    ));
                }
                (authority, default_port)
            }
        };

        if !is_valid_hostname(host) {
            return Err(GatewayError::InvalidUrl(format!("invalid host '{host}'")));
        }

        if scheme == GatewayScheme::WsLoopback && host != "127.0.0.1" {
            return Err(GatewayError::InvalidUrl(
                "plaintext ws:// is restricted strictly to 127.0.0.1 loopback".into(),
            ));
        }

        Ok(Self {
            scheme,
            host: host.to_string(),
            port,
            path_and_query,
        })
    }

    /// Normalizes a Gateway URL to ensure Discord Gateway v10 JSON query params are present.
    pub fn normalize_discord_v10(raw: &str) -> Result<String, GatewayError> {
        let parsed = Self::parse(raw)?;
        let scheme_str = match parsed.scheme {
            GatewayScheme::Wss => "wss",
            GatewayScheme::WsLoopback => "ws",
        };
        let authority = parsed.host_header();
        let pq = if parsed.path_and_query.contains("v=") {
            parsed.path_and_query
        } else if parsed.path_and_query.contains('?') {
            format!("{}&v=10&encoding=json", parsed.path_and_query)
        } else if parsed.path_and_query.ends_with('/') {
            format!("{}?v=10&encoding=json", parsed.path_and_query)
        } else {
            format!("{}/?v=10&encoding=json", parsed.path_and_query)
        };
        Ok(format!("{scheme_str}://{authority}{pq}"))
    }

    pub fn host_header(&self) -> String {
        let is_default = matches!(
            (self.scheme, self.port),
            (GatewayScheme::Wss, 443) | (GatewayScheme::WsLoopback, 80)
        );
        if is_default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') || host.starts_with('.') {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Builds a pure RFC 6455 §4.1 HTTP/1.1 WebSocket Upgrade request.
pub fn build_upgrade_request(url: &GatewayUrl, ws_key: &str) -> Result<String, GatewayError> {
    let key = ws_key.trim();
    if key.is_empty() || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GatewayError::Handshake("invalid Sec-WebSocket-Key".into()));
    }
    Ok(format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         User-Agent: {}\r\n\r\n",
        url.path_and_query,
        url.host_header(),
        key,
        DISCORD_USER_AGENT
    ))
}

/// Validates an HTTP/1.1 `101 Switching Protocols` WebSocket Upgrade response header block
/// (without trailing `\r\n\r\n`), verifying status `101`, `Upgrade: websocket`,
/// `Connection: Upgrade`, and exact RFC 6455 `Sec-WebSocket-Accept` SHA-1/Base64 digest.
pub fn validate_upgrade_response(
    header_bytes: &[u8],
    expected_ws_key: &str,
) -> Result<(), GatewayError> {
    if header_bytes.is_empty() {
        return Err(GatewayError::Handshake("empty handshake response".into()));
    }
    if header_bytes.len() > MAX_HANDSHAKE_BYTES {
        return Err(GatewayError::Handshake(
            "oversized handshake response".into(),
        ));
    }

    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| GatewayError::Handshake("missing HTTP status line".into()))?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    let code = status_parts.next().unwrap_or("");
    if proto != "HTTP/1.1" || code != "101" {
        return Err(GatewayError::Handshake(format!(
            "expected HTTP/1.1 101 Switching Protocols, got '{}'",
            redact_secrets(status_line)
                .chars()
                .take(120)
                .collect::<String>()
        )));
    }

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }

    let upgrade_ok = headers
        .get("upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    if !upgrade_ok {
        return Err(GatewayError::Handshake(
            "missing or invalid Upgrade: websocket header".into(),
        ));
    }

    let conn_ok = headers.get("connection").is_some_and(|v| {
        v.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
    });
    if !conn_ok {
        return Err(GatewayError::Handshake(
            "missing or invalid Connection: Upgrade header".into(),
        ));
    }

    let expected_accept = compute_ws_accept(expected_ws_key);
    match headers.get("sec-websocket-accept") {
        Some(actual) if actual == &expected_accept => Ok(()),
        Some(_) => Err(GatewayError::Handshake(
            "Sec-WebSocket-Accept digest mismatch".into(),
        )),
        None => Err(GatewayError::Handshake(
            "missing Sec-WebSocket-Accept header".into(),
        )),
    }
}

/// Builds `openssl s_client` argv strictly without any secrets or bot token.
///
/// Uses `-quiet -nocommands -no_ign_eof -verify_return_error -servername <host> -verify_hostname <host>`
/// for strict TLS verification and raw binary framing safety.
pub fn build_openssl_args(url: &GatewayUrl) -> Result<Vec<String>, GatewayError> {
    if url.scheme != GatewayScheme::Wss {
        return Err(GatewayError::InvalidUrl(
            "openssl TLS stream requires wss:// URL".into(),
        ));
    }
    Ok(vec![
        "s_client".to_string(),
        "-quiet".to_string(),
        "-nocommands".to_string(),
        "-no_ign_eof".to_string(),
        "-verify_return_error".to_string(),
        "-connect".to_string(),
        format!("{}:{}", url.host, url.port),
        "-servername".to_string(),
        url.host.clone(),
        "-verify_hostname".to_string(),
        url.host.clone(),
    ])
}

/// Verifies `openssl` CLI is installed and runnable (read-only check for `--dry-run`).
pub fn check_openssl_available() -> Result<String, GatewayError> {
    let output = Command::new("openssl")
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| GatewayError::Transport(format!("failed to execute openssl: {e}")))?;
    if !output.status.success() {
        return Err(GatewayError::Transport(format!(
            "openssl version failed with {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Underlying bidirectional byte stream: `openssl s_client` TLS pipe or loopback `TcpStream`.
pub enum GatewayStream {
    Tls {
        child: Child,
        stdin: Option<ChildStdin>,
        stdout: ChildStdout,
        stderr: Option<ChildStderr>,
    },
    LoopbackTcp(TcpStream),
}

impl GatewayStream {
    pub fn connect(url: &GatewayUrl, timeout: Duration) -> Result<Self, GatewayError> {
        match url.scheme {
            GatewayScheme::Wss => {
                let args = build_openssl_args(url)?;
                let mut child = Command::new("openssl")
                    .args(&args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| {
                        GatewayError::Transport(format!("failed to spawn openssl s_client: {e}"))
                    })?;
                let stdin = child.stdin.take().ok_or_else(|| {
                    GatewayError::Transport("openssl stdin pipe unavailable".into())
                })?;
                let stdout = child.stdout.take().ok_or_else(|| {
                    GatewayError::Transport("openssl stdout pipe unavailable".into())
                })?;
                let stderr = child.stderr.take();
                Ok(GatewayStream::Tls {
                    child,
                    stdin: Some(stdin),
                    stdout,
                    stderr,
                })
            }
            GatewayScheme::WsLoopback => {
                let addr: SocketAddr = format!("{}:{}", url.host, url.port)
                    .parse()
                    .map_err(|e| GatewayError::InvalidUrl(format!("bad loopback addr: {e}")))?;
                let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
                    GatewayError::Transport(format!("loopback tcp connect failed: {e}"))
                })?;
                let _ = tcp.set_nodelay(true);
                let _ = tcp.set_write_timeout(Some(timeout));
                Ok(GatewayStream::LoopbackTcp(tcp))
            }
        }
    }

    #[cfg(unix)]
    fn read_fd(&self) -> c_int {
        match self {
            GatewayStream::Tls { stdout, .. } => stdout.as_raw_fd(),
            GatewayStream::LoopbackTcp(tcp) => tcp.as_raw_fd(),
        }
    }

    /// Waits up to `timeout` for the underlying socket/pipe to become readable (or EOF/error).
    /// Returns `Ok(false)` on timeout or `EINTR` (allowing fast signal shutdown).
    pub fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        #[cfg(unix)]
        {
            let timeout_ms: c_int = timeout.as_millis().min(i32::MAX as u128) as c_int;
            let mut pfd = PollFd {
                fd: self.read_fd(),
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid single-element PollFd for an open fd owned by `self`.
            let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(false);
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(false);
            }
            if (pfd.revents & POLLNVAL) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gateway fd closed",
                ));
            }
            Ok((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0)
        }
        #[cfg(not(unix))]
        {
            let _ = timeout;
            Ok(true)
        }
    }

    pub fn read_some(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            GatewayStream::Tls { stdout, .. } => stdout.read(buf),
            GatewayStream::LoopbackTcp(tcp) => tcp.read(buf),
        }
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            GatewayStream::Tls { stdin, .. } => {
                let Some(pipe) = stdin.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "openssl stdin already closed",
                    ));
                };
                pipe.write_all(data)?;
                pipe.flush()
            }
            GatewayStream::LoopbackTcp(tcp) => {
                tcp.write_all(data)?;
                tcp.flush()
            }
        }
    }

    fn collect_tls_stderr_on_error(&mut self) -> String {
        if let GatewayStream::Tls {
            child,
            stdin,
            stderr,
            ..
        } = self
        {
            let _ = stdin.take();
            let _ = child.kill();
            let _ = child.wait();
            if let Some(mut err_pipe) = stderr.take() {
                let mut raw = vec![0u8; 1024];
                if let Ok(n) = err_pipe.read(&mut raw) {
                    raw.truncate(n);
                    let txt = String::from_utf8_lossy(&raw);
                    return redact_secrets(txt.trim())
                        .chars()
                        .take(200)
                        .collect();
                }
            }
        }
        String::new()
    }

    pub fn is_child_alive(&mut self) -> bool {
        match self {
            GatewayStream::Tls { child, .. } => matches!(child.try_wait(), Ok(None)),
            GatewayStream::LoopbackTcp(_) => true,
        }
    }

    pub fn close(&mut self) {
        match self {
            GatewayStream::Tls { child, stdin, .. } => {
                let _ = stdin.take();
                let _ = child.kill();
                let _ = child.wait();
            }
            GatewayStream::LoopbackTcp(tcp) => {
                let _ = tcp.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Drop for GatewayStream {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsEvent {
    Text(String),
    Closed(Option<CloseFrame>),
    Timeout,
}

/// Live RFC 6455 WebSocket client connection over `GatewayStream` (TLS or loopback TCP).
pub struct WsConnection {
    stream: GatewayStream,
    read_buf: Vec<u8>,
    pending_fragments: Option<(WsOpcode, Vec<u8>)>,
    closed: bool,
    close_code: Option<u16>,
}

impl WsConnection {
    /// Connects to `url`, executes the RFC 6455 HTTP/1.1 Upgrade handshake, verifies
    /// `101` + `Sec-WebSocket-Accept`, and preserves any pipelined frames after `\r\n\r\n`.
    pub fn connect(url: &GatewayUrl, timeout: Duration) -> Result<Self, GatewayError> {
        let mut stream = GatewayStream::connect(url, timeout)?;
        let ws_key = generate_ws_key()
            .map_err(|e| GatewayError::Transport(format!("csprng failed: {e}")))?;
        let req = build_upgrade_request(url, &ws_key)?;
        if let Err(err) = stream.write_all(req.as_bytes()) {
            let detail = stream.collect_tls_stderr_on_error();
            let msg = if detail.is_empty() {
                format!("write upgrade request failed: {err}")
            } else {
                format!("write upgrade request failed: {err} ({detail})")
            };
            return Err(GatewayError::Transport(msg));
        }

        let deadline = Instant::now() + timeout;
        let mut raw = Vec::with_capacity(1024);
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = find_crlf_crlf(&raw) {
                break pos;
            }
            if raw.len() > MAX_HANDSHAKE_BYTES {
                return Err(GatewayError::Handshake(
                    "oversized handshake response (>32 KiB)".into(),
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(GatewayError::Handshake("handshake timed out".into()));
            }
            let remaining = deadline.saturating_duration_since(now);
            let ready = stream
                .wait_readable(remaining)
                .map_err(|e| GatewayError::Transport(format!("handshake poll failed: {e}")))?;
            if !ready {
                if Instant::now() >= deadline {
                    return Err(GatewayError::Handshake("handshake timed out".into()));
                }
                continue;
            }
            let n = stream
                .read_some(&mut tmp)
                .map_err(|e| GatewayError::Transport(format!("handshake read failed: {e}")))?;
            if n == 0 {
                let detail = stream.collect_tls_stderr_on_error();
                let msg = if detail.is_empty() {
                    "EOF during WebSocket handshake".to_string()
                } else {
                    format!("EOF during WebSocket handshake ({detail})")
                };
                return Err(GatewayError::Handshake(msg));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        validate_upgrade_response(&raw[..header_end], &ws_key)?;
        let leftover = raw[header_end + 4..].to_vec();

        Ok(Self {
            stream,
            read_buf: leftover,
            pending_fragments: None,
            closed: false,
            close_code: None,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn close_code(&self) -> Option<u16> {
        self.close_code
    }

    /// Sends a masked RFC 6455 text frame.
    pub fn send_text(&mut self, text: &str) -> Result<(), GatewayError> {
        if self.closed {
            return Err(GatewayError::Transport("websocket already closed".into()));
        }
        let frame = WsFrame::text(text);
        let wire = encode_client_frame(&frame, generate_mask_key())?;
        self.stream
            .write_all(&wire)
            .map_err(|e| GatewayError::Transport(format!("ws send_text failed: {e}")))
    }

    /// Sends a sensitive Gateway payload (`OP 2` IDENTIFY / `OP 6` RESUME) using a zeroizing
    /// masked wire buffer so the bot token is wiped from heap immediately after write.
    pub fn send_secret_payload(&mut self, payload: &SecretPayload) -> Result<(), GatewayError> {
        if self.closed {
            return Err(GatewayError::Transport("websocket already closed".into()));
        }
        let wire = payload.encode_client_wire(generate_mask_key())?;
        self.stream
            .write_all(wire.as_ref())
            .map_err(|e| GatewayError::Transport(format!("ws send_secret_payload failed: {e}")))
    }

    /// Sends a masked RFC 6455 PONG frame echoing `payload`.
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), GatewayError> {
        if self.closed {
            return Ok(());
        }
        let frame = WsFrame::pong(payload.to_vec())?;
        let wire = encode_client_frame(&frame, generate_mask_key())?;
        self.stream
            .write_all(&wire)
            .map_err(|e| GatewayError::Transport(format!("ws send_pong failed: {e}")))
    }

    /// Sends a masked RFC 6455 CLOSE frame and marks the connection closed.
    pub fn send_close(&mut self, code: Option<u16>, reason: &str) -> Result<(), GatewayError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if let Some(c) = code {
            self.close_code = Some(c);
        }
        let frame = WsFrame::close(code, reason)?;
        let wire = encode_client_frame(&frame, generate_mask_key())?;
        let res = self
            .stream
            .write_all(&wire)
            .map_err(|e| GatewayError::Transport(format!("ws send_close failed: {e}")));
        self.stream.close();
        res
    }

    /// Polls for up to `timeout` and returns the next complete WebSocket text message,
    /// close event, or timeout. Automatically replies `PONG` to server `PING` frames
    /// and reassembles fragmented RFC 6455 text frames.
    pub fn poll_message(&mut self, timeout: Duration) -> Result<WsEvent, GatewayError> {
        if self.closed {
            return Ok(WsEvent::Closed(self.close_code.map(|code| CloseFrame {
                code,
                reason: String::new(),
            })));
        }
        let deadline = Instant::now() + timeout;
        let mut polled_once = false;
        let mut tmp = [0u8; 8192];

        loop {
            match decode_frame(&self.read_buf, Some(false)) {
                Ok((frame, consumed)) => {
                    self.read_buf.drain(..consumed);
                    match frame.opcode {
                        WsOpcode::Ping => {
                            self.send_pong(&frame.payload)?;
                            continue;
                        }
                        WsOpcode::Pong => {
                            continue;
                        }
                        WsOpcode::Close => {
                            let parsed = frame.parse_close()?;
                            let code = parsed.as_ref().map(|c| c.code);
                            self.close_code = code;
                            let _ = self.send_close(code, "");
                            return Ok(WsEvent::Closed(parsed));
                        }
                        WsOpcode::Text => {
                            if self.pending_fragments.is_some() {
                                return Err(GatewayError::Protocol(
                                    "received new text frame before previous fragmented message completed".into(),
                                ));
                            }
                            if frame.fin {
                                let text = String::from_utf8(frame.payload)
                                    .map_err(|_| GatewayError::Frame(WsError::InvalidUtf8))?;
                                return Ok(WsEvent::Text(text));
                            }
                            self.pending_fragments = Some((WsOpcode::Text, frame.payload));
                            continue;
                        }
                        WsOpcode::Binary => {
                            return Err(GatewayError::Protocol(
                                "unexpected binary frame on JSON gateway".into(),
                            ));
                        }
                        WsOpcode::Continuation => {
                            let Some((orig_op, mut buf)) = self.pending_fragments.take() else {
                                return Err(GatewayError::Protocol(
                                    "unexpected continuation frame without active fragmented message".into(),
                                ));
                            };
                            if buf.len().saturating_add(frame.payload.len())
                                > DEFAULT_MAX_FRAME_PAYLOAD_LEN
                            {
                                return Err(GatewayError::Frame(WsError::PayloadTooLarge(
                                    buf.len().saturating_add(frame.payload.len()) as u64,
                                )));
                            }
                            buf.extend_from_slice(&frame.payload);
                            if frame.fin {
                                if orig_op == WsOpcode::Text {
                                    let text = String::from_utf8(buf)
                                        .map_err(|_| GatewayError::Frame(WsError::InvalidUtf8))?;
                                    return Ok(WsEvent::Text(text));
                                }
                                return Err(GatewayError::Protocol(
                                    "unexpected binary continuation on JSON gateway".into(),
                                ));
                            }
                            self.pending_fragments = Some((orig_op, buf));
                            continue;
                        }
                    }
                }
                Err(WsError::Incomplete { .. }) => {
                    let now = Instant::now();
                    if polled_once && now >= deadline {
                        return Ok(WsEvent::Timeout);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    polled_once = true;
                    let ready = self.stream.wait_readable(remaining).map_err(|e| {
                        GatewayError::Transport(format!("gateway poll error: {e}"))
                    })?;
                    if !ready {
                        return Ok(WsEvent::Timeout);
                    }
                    let n = self.stream.read_some(&mut tmp).map_err(|e| {
                        GatewayError::Transport(format!("gateway read error: {e}"))
                    })?;
                    if n == 0 {
                        self.closed = true;
                        return Ok(WsEvent::Closed(None));
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => return Err(GatewayError::Frame(err)),
            }
        }
    }
}

impl Drop for WsConnection {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.send_close(Some(1000), "");
        }
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Tracks Gateway heartbeat latency and detects zombie connections after `max_missed_acks`
/// (default: `2`) consecutive missed `OP 11` HEARTBEAT_ACK responses.
#[derive(Debug, Clone, PartialEq)]
pub struct HeartbeatTracker {
    pub max_missed_acks: u32,
    pub interval_s: f64,
    pub awaiting_ack: bool,
    pub sent_mono: Option<f64>,
    pub sent_ts: Option<f64>,
    pub ack_ts: Option<f64>,
    pub heartbeat_ms: Option<u64>,
    pub missed_acks: u32,
}

impl Default for HeartbeatTracker {
    fn default() -> Self {
        Self::new(MAX_MISSED_HEARTBEAT_ACKS)
    }
}

impl HeartbeatTracker {
    pub fn new(max_missed_acks: u32) -> Self {
        Self {
            max_missed_acks: max_missed_acks.max(1),
            interval_s: DEFAULT_HEARTBEAT_INTERVAL_S,
            awaiting_ack: false,
            sent_mono: None,
            sent_ts: None,
            ack_ts: None,
            heartbeat_ms: None,
            missed_acks: 0,
        }
    }

    pub fn reset_connection(&mut self, interval_s: Option<f64>) {
        if let Some(iv) = interval_s
            && iv.is_finite()
            && iv > 0.0
        {
            self.interval_s = iv.max(0.05);
        }
        self.awaiting_ack = false;
        self.sent_mono = None;
        self.missed_acks = 0;
    }

    /// Records an outgoing `OP 1` heartbeat. Returns `false` if the zombie threshold
    /// (`missed_acks >= max_missed_acks`) has been reached and the socket must be reconnected.
    pub fn on_send(&mut self, now_mono: f64, now_ts: f64) -> bool {
        if self.awaiting_ack {
            self.missed_acks = self.missed_acks.saturating_add(1);
            if self.missed_acks >= self.max_missed_acks {
                return false;
            }
        }
        self.awaiting_ack = true;
        self.sent_mono = Some(now_mono);
        self.sent_ts = Some(safe_ts(now_ts));
        true
    }

    /// Records a received `OP 11` HEARTBEAT_ACK, computes RTT ms, and resets `missed_acks` to 0.
    pub fn on_ack(&mut self, now_mono: f64, now_ts: f64) -> Option<u64> {
        if let Some(sent_m) = self.sent_mono {
            let rtt_ms = ((now_mono - sent_m).max(0.0) * 1000.0).round() as u64;
            self.heartbeat_ms = Some(rtt_ms);
        }
        self.awaiting_ack = false;
        self.missed_acks = 0;
        self.ack_ts = Some(safe_ts(now_ts));
        self.heartbeat_ms
    }

    pub fn is_zombie(&self) -> bool {
        self.missed_acks >= self.max_missed_acks
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Identify,
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionDirective {
    Reconnect,
    FatalExit(u16),
}

/// Pure Discord Gateway v10 session tracker handling `IDENTIFY` (`OP 2`) vs `RESUME` (`OP 6`),
/// `resume_gateway_url`, `last_seq`, `RECONNECT` (`OP 7`), `INVALID_SESSION` (`OP 9`),
/// fatal close codes (`4004, 4010..=4014`), and exponential backoff (`2s -> 60s`).
#[derive(Debug, Clone, PartialEq)]
pub struct GatewaySession {
    pub session_id: Option<String>,
    pub resume_url: Option<String>,
    pub last_seq: Option<u64>,
    pub backoff_s: f64,
    pub initial_backoff_s: f64,
    pub max_backoff_s: f64,
    pub bot_username: String,
    pub bot_user_id: String,
    pub reconnects: u64,
}

impl Default for GatewaySession {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewaySession {
    pub fn new() -> Self {
        Self::with_backoff(INITIAL_BACKOFF_S, MAX_BACKOFF_S)
    }

    pub fn with_backoff(initial_backoff_s: f64, max_backoff_s: f64) -> Self {
        let init = if initial_backoff_s.is_finite() && initial_backoff_s > 0.0 {
            initial_backoff_s
        } else {
            INITIAL_BACKOFF_S
        };
        let max_b = if max_backoff_s.is_finite() && max_backoff_s >= init {
            max_backoff_s
        } else {
            init.max(MAX_BACKOFF_S)
        };
        Self {
            session_id: None,
            resume_url: None,
            last_seq: None,
            backoff_s: init,
            initial_backoff_s: init,
            max_backoff_s: max_b,
            bot_username: String::new(),
            bot_user_id: String::new(),
            reconnects: 0,
        }
    }

    pub fn can_resume(&self) -> bool {
        self.session_id.as_deref().is_some_and(|s| !s.is_empty()) && self.last_seq.is_some()
    }

    /// Selects `resume_url` if resumable, otherwise normalizes `default_base_url`.
    pub fn select_connect_url(&self, default_base_url: &str) -> Result<String, GatewayError> {
        if self.can_resume()
            && let Some(ref rurl) = self.resume_url
            && !rurl.trim().is_empty()
        {
            return GatewayUrl::normalize_discord_v10(rurl);
        }
        GatewayUrl::normalize_discord_v10(default_base_url)
    }

    /// Chooses `OP 6` RESUME when `session_id` + `last_seq` exist, otherwise `OP 2` IDENTIFY.
    pub fn build_auth_payload(
        &self,
        token: &SecretToken,
        presence: &PresenceState,
    ) -> (AuthMode, SecretPayload) {
        if let (Some(sid), Some(seq)) = (self.session_id.as_deref(), self.last_seq)
            && !sid.is_empty()
        {
            return (AuthMode::Resume, build_resume_payload(token, sid, seq));
        }
        (
            AuthMode::Identify,
            build_identify_payload(token, GATEWAY_INTENTS, presence),
        )
    }

    pub fn update_seq(&mut self, seq: Option<u64>) {
        if let Some(s) = seq {
            self.last_seq = Some(s);
        }
    }

    pub fn on_ready(
        &mut self,
        session_id: Option<String>,
        resume_url: Option<String>,
        bot_username: String,
        bot_user_id: String,
    ) {
        self.session_id = session_id.filter(|s| !s.trim().is_empty());
        self.resume_url = resume_url.filter(|s| !s.trim().is_empty());
        self.bot_username = bot_username;
        self.bot_user_id = bot_user_id;
        self.backoff_s = self.initial_backoff_s;
    }

    pub fn on_resumed(&mut self) {
        self.backoff_s = self.initial_backoff_s;
    }

    /// Handles `OP 7` RECONNECT: preserves session state so next connect sends `OP 6` RESUME.
    pub fn on_reconnect(&mut self) -> SessionDirective {
        SessionDirective::Reconnect
    }

    /// Handles `OP 9` INVALID_SESSION: clears session if `resumable == false`.
    pub fn on_invalid_session(&mut self, resumable: bool) -> SessionDirective {
        if !resumable {
            self.clear_session();
        }
        SessionDirective::Reconnect
    }

    /// Handles a WebSocket close code: exits fatally on Discord codes `4004, 4010..=4014`.
    pub fn on_close(&mut self, close_code: Option<u16>) -> SessionDirective {
        if let Some(code) = close_code
            && is_fatal_discord_close_code(code)
        {
            self.clear_session();
            return SessionDirective::FatalExit(code);
        }
        SessionDirective::Reconnect
    }

    pub fn clear_session(&mut self) {
        self.session_id = None;
        self.resume_url = None;
        self.last_seq = None;
    }

    /// Returns the current reconnect backoff delay (`2s -> 4s -> ... -> 60s`),
    /// increments `reconnects`, and doubles the stored backoff capped at `max_backoff_s`.
    pub fn next_backoff_s(&mut self) -> f64 {
        let delay = self.backoff_s.clamp(self.initial_backoff_s, self.max_backoff_s);
        self.reconnects = self.reconnects.saturating_add(1);
        self.backoff_s = (delay * 2.0).min(self.max_backoff_s);
        delay
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GatewayEvent {
    Hello {
        heartbeat_interval_ms: u64,
    },
    HeartbeatRequest,
    HeartbeatAck,
    Reconnect,
    InvalidSession {
        resumable: bool,
    },
    Dispatch {
        event_name: String,
        seq: Option<u64>,
        data: JsonValue,
    },
    Unknown {
        op: u64,
        seq: Option<u64>,
    },
}

/// Parses one JSON Gateway v10 frame payload into a typed `GatewayEvent`.
pub fn parse_gateway_event(raw: &str) -> Result<GatewayEvent, GatewayError> {
    let parsed = json::parse(raw)
        .map_err(|e| GatewayError::Protocol(format!("invalid gateway JSON: {e}")))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| GatewayError::Protocol("gateway payload must be JSON object".into()))?;
    let op = obj
        .get("op")
        .and_then(JsonValue::as_u64_exact)
        .ok_or_else(|| GatewayError::Protocol("gateway payload missing numeric 'op'".into()))?;
    let seq = obj.get("s").and_then(JsonValue::as_u64_exact);
    let d = obj.get("d").cloned().unwrap_or(JsonValue::Null);

    match op {
        10 => {
            let hb_ms = d
                .as_object()
                .and_then(|m| m.get("heartbeat_interval"))
                .and_then(JsonValue::as_u64_exact)
                .unwrap_or(41_250);
            Ok(GatewayEvent::Hello {
                heartbeat_interval_ms: hb_ms,
            })
        }
        1 => Ok(GatewayEvent::HeartbeatRequest),
        11 => Ok(GatewayEvent::HeartbeatAck),
        7 => Ok(GatewayEvent::Reconnect),
        9 => Ok(GatewayEvent::InvalidSession {
            resumable: d.as_bool().unwrap_or(false),
        }),
        0 => {
            let event_name = obj
                .get("t")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            Ok(GatewayEvent::Dispatch {
                event_name,
                seq,
                data: d,
            })
        }
        other => Ok(GatewayEvent::Unknown { op: other, seq }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;
    use pure_fsm::ChatState;

    fn fake_token() -> SecretToken {
        let raw = [
            "MTIzNDU2Nzg5MDEyMzQ1Njc4",
            "GhIjKl",
            "MnOpQrStUvWxYz0123456789",
        ]
        .join(".");
        SecretToken::new(raw).unwrap()
    }

    #[test]
    fn gateway_url_and_openssl_args_enforce_tls_and_loopback_boundaries() {
        let prod = GatewayUrl::parse("wss://gateway.discord.gg/?v=10&encoding=json").unwrap();
        assert_eq!(prod.scheme, GatewayScheme::Wss);
        assert_eq!(prod.host, "gateway.discord.gg");
        assert_eq!(prod.port, 443);
        assert_eq!(prod.path_and_query, "/?v=10&encoding=json");
        assert_eq!(prod.host_header(), "gateway.discord.gg");

        let args = build_openssl_args(&prod).unwrap();
        assert!(args.contains(&"-quiet".to_string()));
        assert!(args.contains(&"-nocommands".to_string()));
        assert!(args.contains(&"-no_ign_eof".to_string()));
        assert!(args.contains(&"-verify_return_error".to_string()));
        assert!(args.contains(&"-servername".to_string()));
        assert!(args.contains(&"-verify_hostname".to_string()));
        assert!(args.contains(&"gateway.discord.gg:443".to_string()));

        // Loopback ws://127.0.0.1:<port> is allowed for tests, never accepted by build_openssl_args.
        let lb = GatewayUrl::parse("ws://127.0.0.1:18443/?v=10&encoding=json").unwrap();
        assert_eq!(lb.scheme, GatewayScheme::WsLoopback);
        assert_eq!(lb.host, "127.0.0.1");
        assert_eq!(lb.port, 18443);
        assert_eq!(lb.host_header(), "127.0.0.1:18443");
        assert!(build_openssl_args(&lb).is_err());

        // Normalization appends v=10&encoding=json only when absent.
        assert_eq!(
            GatewayUrl::normalize_discord_v10("wss://gateway.discord.gg").unwrap(),
            "wss://gateway.discord.gg/?v=10&encoding=json"
        );
        assert_eq!(
            GatewayUrl::normalize_discord_v10("wss://gateway-us-east1-b.discord.gg/?v=10&encoding=json")
                .unwrap(),
            "wss://gateway-us-east1-b.discord.gg/?v=10&encoding=json"
        );

        // Negative: non-loopback plaintext ws://, http://, CRLF, leading dash host, missing port rejected.
        for bad in [
            "",
            "http://gateway.discord.gg",
            "https://gateway.discord.gg",
            "ws://gateway.discord.gg:80/",
            "ws://localhost:8080/",
            "ws://127.0.0.1/",
            "wss://-evil.example.com/",
            "wss://gateway.discord.gg/\r\nInjected: yes",
            "wss://user@gateway.discord.gg/",
        ] {
            assert!(
                GatewayUrl::parse(bad).is_err(),
                "expected GatewayUrl::parse to reject '{bad}'"
            );
        }
    }

    #[test]
    fn upgrade_handshake_accepts_rfc6455_vector_and_rejects_bad_status_or_hash() {
        let url = GatewayUrl::parse("wss://gateway.discord.gg/?v=10&encoding=json").unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = build_upgrade_request(&url, key).unwrap();
        assert!(req.starts_with("GET /?v=10&encoding=json HTTP/1.1\r\n"));
        assert!(req.contains("Host: gateway.discord.gg\r\n"));
        assert!(req.contains("Upgrade: websocket\r\n"));
        assert!(req.contains("Connection: Upgrade\r\n"));
        assert!(req.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        assert!(req.contains("Sec-WebSocket-Version: 13\r\n"));

        // Positive: RFC 6455 official accept hash passes.
        let ok_resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert!(validate_upgrade_response(ok_resp, key).is_ok());

        // Negative 1: wrong Sec-WebSocket-Accept hash rejected.
        let bad_hash = b"HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(validate_upgrade_response(bad_hash, key).is_err());

        // Negative 2: non-101 HTTP status rejected (including tricky "401 ... 101" reason text).
        let status_200 = b"HTTP/1.1 200 OK\r\n\
                           Upgrade: websocket\r\n\
                           Connection: Upgrade\r\n\
                           Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert!(validate_upgrade_response(status_200, key).is_err());

        let status_tricky = b"HTTP/1.1 403 Forbidden 101\r\n\
                              Upgrade: websocket\r\n\
                              Connection: Upgrade\r\n\
                              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert!(validate_upgrade_response(status_tricky, key).is_err());

        // Negative 3: missing Upgrade or Connection header rejected.
        let no_upgrade = b"HTTP/1.1 101 Switching Protocols\r\n\
                           Connection: Upgrade\r\n\
                           Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert!(validate_upgrade_response(no_upgrade, key).is_err());

        let no_conn = b"HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert!(validate_upgrade_response(no_conn, key).is_err());

        // Negative 4: CRLF in ws_key rejected.
        assert!(build_upgrade_request(&url, "abc\r\nEvil: 1").is_err());
    }

    #[test]
    fn heartbeat_tracker_detects_zombie_after_two_missed_acks_and_resets_on_ack() {
        let mut hb = HeartbeatTracker::default();
        hb.reset_connection(Some(41.25));
        assert_eq!(hb.interval_s, 41.25);
        assert!(!hb.is_zombie());

        // Send 1 -> ACK received in 42ms -> missed_acks stays 0.
        assert!(hb.on_send(10.0, 1000.0));
        assert_eq!(hb.sent_ts, Some(1000.0));
        assert_eq!(hb.on_ack(10.042, 1000.042), Some(42));
        assert_eq!(hb.heartbeat_ms, Some(42));
        assert_eq!(hb.ack_ts, Some(1000.042));
        assert_eq!(hb.missed_acks, 0);
        assert!(!hb.is_zombie());

        // Send 2 -> no ACK yet.
        assert!(hb.on_send(51.25, 1041.25));
        assert_eq!(hb.missed_acks, 0);

        // Send 3 while still awaiting ACK -> 1 missed ACK (not zombie yet).
        assert!(hb.on_send(92.5, 1082.5));
        assert_eq!(hb.missed_acks, 1);
        assert!(!hb.is_zombie());

        // ACK arrives now -> resets missed_acks to 0 cleanly!
        assert_eq!(hb.on_ack(92.55, 1082.55), Some(50));
        assert_eq!(hb.missed_acks, 0);
        assert!(!hb.is_zombie());

        // Now miss 2 consecutive ACKs -> zombie declared on the 3rd send!
        assert!(hb.on_send(133.75, 1123.75)); // awaiting #1
        assert!(hb.on_send(175.0, 1165.0)); // missed_acks = 1
        assert!(!hb.on_send(216.25, 1206.25)); // missed_acks = 2 -> ZOMBIE!
        assert_eq!(hb.missed_acks, 2);
        assert!(hb.is_zombie());
    }

    #[test]
    fn gateway_session_backoff_identify_vs_resume_and_fatal_close_codes() {
        let tok = fake_token();
        let pres = PresenceState::from_chat_state(ChatState::Idle, 10.0);
        let mut sess = GatewaySession::new();

        // Initially cannot resume -> selects OP 2 IDENTIFY and default URL.
        assert!(!sess.can_resume());
        let (mode1, payload1) = sess.build_auth_payload(&tok, &pres);
        assert_eq!(mode1, AuthMode::Identify);
        let p1 = json::parse(payload1.expose()).unwrap();
        assert_eq!(
            p1.as_object().unwrap().get("op").and_then(JsonValue::as_u64_exact),
            Some(2)
        );
        assert_eq!(
            sess.select_connect_url(DEFAULT_GATEWAY_BASE_URL).unwrap(),
            "wss://gateway.discord.gg/?v=10&encoding=json"
        );

        // Exponential backoff progression: 2 -> 4 -> 8 -> 16 -> 32 -> 60 -> 60.
        assert_eq!(sess.next_backoff_s(), 2.0);
        assert_eq!(sess.next_backoff_s(), 4.0);
        assert_eq!(sess.next_backoff_s(), 8.0);
        assert_eq!(sess.next_backoff_s(), 16.0);
        assert_eq!(sess.next_backoff_s(), 32.0);
        assert_eq!(sess.next_backoff_s(), 60.0);
        assert_eq!(sess.next_backoff_s(), 60.0);
        assert_eq!(sess.reconnects, 7);

        // READY resets backoff and stores session_id + resume_url.
        sess.on_ready(
            Some("sess-999".into()),
            Some("wss://us-east1.gateway.discord.gg".into()),
            "chief-bot".into(),
            "123456".into(),
        );
        sess.update_seq(Some(42));
        assert_eq!(sess.backoff_s, 2.0);
        assert!(sess.can_resume());
        assert_eq!(
            sess.select_connect_url(DEFAULT_GATEWAY_BASE_URL).unwrap(),
            "wss://us-east1.gateway.discord.gg/?v=10&encoding=json"
        );

        // With session_id + last_seq -> selects OP 6 RESUME!
        let (mode2, payload2) = sess.build_auth_payload(&tok, &pres);
        assert_eq!(mode2, AuthMode::Resume);
        let p2 = json::parse(payload2.expose()).unwrap();
        let p2_obj = p2.as_object().unwrap();
        assert_eq!(p2_obj.get("op").and_then(JsonValue::as_u64_exact), Some(6));
        let d2 = p2_obj.get("d").unwrap().as_object().unwrap();
        assert_eq!(
            d2.get("session_id").and_then(JsonValue::as_str),
            Some("sess-999")
        );
        assert_eq!(d2.get("seq").and_then(JsonValue::as_u64_exact), Some(42));

        // OP 7 RECONNECT and resumable OP 9 preserve session for RESUME.
        assert_eq!(sess.on_reconnect(), SessionDirective::Reconnect);
        assert!(sess.can_resume());
        assert_eq!(sess.on_invalid_session(true), SessionDirective::Reconnect);
        assert!(sess.can_resume());

        // Non-resumable OP 9 clears session -> falls back to OP 2 IDENTIFY!
        assert_eq!(sess.on_invalid_session(false), SessionDirective::Reconnect);
        assert!(!sess.can_resume());
        let (mode3, _) = sess.build_auth_payload(&tok, &pres);
        assert_eq!(mode3, AuthMode::Identify);

        // Non-fatal close codes reconnect; fatal close codes (4004, 4010..=4014) exit fatally.
        for non_fatal in [None, Some(1000), Some(1001), Some(1006), Some(4000), Some(4009)] {
            assert_eq!(sess.on_close(non_fatal), SessionDirective::Reconnect);
        }
        for fatal in [4004, 4010, 4011, 4012, 4013, 4014] {
            sess.on_ready(Some("s".into()), None, "b".into(), "1".into());
            sess.update_seq(Some(1));
            assert_eq!(sess.on_close(Some(fatal)), SessionDirective::FatalExit(fatal));
            assert!(!sess.can_resume());
        }
    }

    #[test]
    fn ws_connection_loopback_reassembles_fragments_with_interleaved_ping_and_rejects_bad_accept() {
        use crate::ws::encode_server_frame;
        use std::net::TcpListener;
        use std::thread;

        // Negative: server returns wrong Sec-WebSocket-Accept -> connect MUST fail.
        let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_port = bad_listener.local_addr().unwrap().port();
        let bad_server = thread::spawn(move || {
            let (mut s, _) = bad_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Accept: WRONG_DIGEST_VALUE=========\r\n\r\n",
            );
        });
        let bad_url = GatewayUrl::parse(&format!("ws://127.0.0.1:{bad_port}/")).unwrap();
        assert!(WsConnection::connect(&bad_url, Duration::from_secs(3)).is_err());
        bad_server.join().unwrap();

        // Positive: fragmented Text + interleaved PING + Continuation -> PONG echoed + full UTF-8 message returned.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let key = req
                .lines()
                .find_map(|ln| {
                    let (k, v) = ln.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let accept = compute_ws_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).unwrap();

            // Fragment 1 (FIN=0, Text)
            let f1 = WsFrame {
                fin: false,
                opcode: WsOpcode::Text,
                payload: "hello ".as_bytes().to_vec(),
            };
            // Interleaved PING control frame (RFC 6455 §5.4)
            let ping = WsFrame::ping(b"mid".to_vec()).unwrap();
            // Fragment 2 (FIN=1, Continuation)
            let f2 = WsFrame {
                fin: true,
                opcode: WsOpcode::Continuation,
                payload: "碎片重組!".as_bytes().to_vec(),
            };
            let mut combined = encode_server_frame(&f1).unwrap();
            combined.extend_from_slice(&encode_server_frame(&ping).unwrap());
            combined.extend_from_slice(&encode_server_frame(&f2).unwrap());
            s.write_all(&combined).unwrap();
            s.flush().unwrap();

            // Verify client echoed masked PONG("mid").
            let mut rbuf = [0u8; 256];
            let rn = s.read(&mut rbuf).unwrap();
            let (pong, _) = decode_frame(&rbuf[..rn], Some(true)).unwrap();
            assert_eq!(pong.opcode, WsOpcode::Pong);
            assert_eq!(pong.payload, b"mid");
        });

        let url = GatewayUrl::parse(&format!("ws://127.0.0.1:{port}/")).unwrap();
        let mut conn = WsConnection::connect(&url, Duration::from_secs(3)).unwrap();
        let ev = conn.poll_message(Duration::from_secs(3)).unwrap();
        assert_eq!(ev, WsEvent::Text("hello 碎片重組!".to_string()));
        server.join().unwrap();
    }
}
