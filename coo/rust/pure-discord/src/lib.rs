//! Zero-dependency Rust Discord bridge core:
//! - `config`: secret-safe path & channel configuration
//! - `lock`: cross-process RAII `flock(LOCK_EX)` file locking
//! - `json`: minimal RFC 8259 JSON parser and serializer
//! - `store`: atomic `0600` persistence, event log rotation, presence reconciler, auto-settle
//! - `discord`: secret-safe REST client (curl stdin-header transport), chunking, topic sync, reactions
//! - `ws`: pure RFC 6455 WebSocket frame codec and Discord Gateway OP 1/2/3 payload builders

pub mod config;
pub mod discord;
pub mod json;
pub mod lock;
pub mod store;
pub mod ws;
