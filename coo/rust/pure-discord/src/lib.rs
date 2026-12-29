//! Zero-dependency Rust Discord bridge core:
//! - `config`: secret-safe path, channel & ACL configuration
//! - `lock`: cross-process RAII `flock(LOCK_EX)` file locking
//! - `json`: minimal RFC 8259 JSON parser and serializer
//! - `crypto`: pure RFC 3174 SHA-1, RFC 4648 Base64, RFC 6455 accept digest & CSPRNG
//! - `store`: atomic `0600` persistence, event log rotation, presence reconciler, auto-settle, watchdog
//! - `discord`: secret-safe REST client (curl stdin-header transport), chunking, topic sync, reactions
//! - `ws`: pure RFC 6455 WebSocket frame codec and Discord Gateway OP 1/2/3/6 payload builders
//! - `gateway`: HTTP/1.1 WebSocket upgrade, TLS (`openssl s_client`)/loopback stream, heartbeat & session FSM
//! - `daemon`: live Gateway v10 daemon loop, `MESSAGE_CREATE` -> `inbox.jsonl`, 30s tick, `health.json`, `--dry-run`

pub mod config;
pub mod crypto;
pub mod daemon;
pub mod discord;
pub mod gateway;
pub use pure_common::json;
pub mod lock;
pub mod quick_cmd;
pub mod store;
pub mod ws;
