//! Minimal, secret-safe configuration loader matching `chief-discord.py` paths.

use std::collections::BTreeSet;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_DATA_REL: &str = ".local/share/chief-discord";
const DEFAULT_META_REL: &str = ".config/hermes/chief-discord.meta";
const DEFAULT_ENV_REL: &str = ".config/hermes/chief-discord.env";
const DEFAULT_DEBIAN_ENV_REL: &str = ".config/debian/chief-discord.env";

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub data_dir: PathBuf,
    pub state_snapshot_file: PathBuf,
    pub state_events_file: PathBuf,
    pub presence_file: PathBuf,
    pub topic_state_file: PathBuf,
    pub inbox_file: PathBuf,
    pub history_file: PathBuf,
    pub health_file: PathBuf,
    pub env_file: PathBuf,
    pub fallback_env_file: Option<PathBuf>,
    pub channel_id: String,
    pub guild_id: String,
    pub owner_user_id: String,
    pub allowed_user_ids: BTreeSet<String>,
}

impl Config {
    pub fn from_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self::with_channel_id(data_dir, String::new())
    }

    pub fn with_channel_id(data_dir: impl Into<PathBuf>, channel_id: String) -> Self {
        let data_dir = data_dir.into();
        let state_snapshot_file = data_dir.join("state-snapshot.json");
        let state_events_file = data_dir.join("state-events.jsonl");
        let presence_file = data_dir.join("presence.json");
        let topic_state_file = data_dir.join("topic-state.json");
        let inbox_file = data_dir.join("inbox.jsonl");
        let history_file = data_dir.join("history.jsonl");
        let health_file = data_dir.join("health.json");
        let env_file = data_dir.join("chief-discord.env");
        Self {
            data_dir,
            state_snapshot_file,
            state_events_file,
            presence_file,
            topic_state_file,
            inbox_file,
            history_file,
            health_file,
            env_file,
            fallback_env_file: None,
            channel_id,
            guild_id: String::new(),
            owner_user_id: String::new(),
            allowed_user_ids: BTreeSet::new(),
        }
    }

    /// Returns `true` if `user_id` is explicitly authorized (owner or allowlist).
    /// Fails closed when neither `owner_user_id` nor `allowed_user_ids` is configured.
    pub fn is_authorized_user(&self, user_id: &str) -> bool {
        let uid = user_id.trim();
        if uid.is_empty() {
            return false;
        }
        (!self.owner_user_id.is_empty() && uid == self.owner_user_id)
            || self.allowed_user_ids.contains(uid)
    }

    /// Returns `true` when at least one owner or allowlisted user ID is configured.
    pub fn has_acl(&self) -> bool {
        !self.owner_user_id.is_empty() || !self.allowed_user_ids.is_empty()
    }

    pub fn load() -> Self {
        let home = home_dir();
        let data_dir = non_empty_env("CHIEF_DISCORD_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(DEFAULT_DATA_REL));
        let meta_path = non_empty_env("CHIEF_DISCORD_META")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(DEFAULT_META_REL));

        let (env_path, fallback_env_path) = match non_empty_env("CHIEF_DISCORD_ENV") {
            Some(explicit) => (PathBuf::from(explicit), None),
            None => (
                home.join(DEFAULT_ENV_REL),
                Some(home.join(DEFAULT_DEBIAN_ENV_REL)),
            ),
        };

        let mut cfg = Self::load_from_paths_with_fallback(
            &data_dir,
            &meta_path,
            &env_path,
            fallback_env_path.as_deref(),
        );
        if let Some(inbox) = non_empty_env("CHIEF_DISCORD_INBOX") {
            cfg.inbox_file = PathBuf::from(inbox);
        }
        if let Some(health) = non_empty_env("CHIEF_DISCORD_HEALTH_FILE") {
            cfg.health_file = PathBuf::from(health);
        }
        cfg
    }

    pub fn load_from_paths(data_dir: &Path, meta_path: &Path, env_path: &Path) -> Self {
        Self::load_from_paths_with_fallback(data_dir, meta_path, env_path, None)
    }

    pub fn load_from_paths_with_fallback(
        data_dir: &Path,
        meta_path: &Path,
        env_path: &Path,
        fallback_env_path: Option<&Path>,
    ) -> Self {
        // Extract only routing/ACL IDs; discard all tokens/secrets immediately.
        let mut channel_id = String::new();
        let mut guild_id = String::new();
        let mut owner_user_id = String::new();
        let mut allowed_raw = String::new();

        for path in [Some(meta_path), fallback_env_path, Some(env_path)]
            .into_iter()
            .flatten()
        {
            if let Some(val) = read_kv_key(path, "DISCORD_CHANNEL_ID") {
                channel_id = val;
            }
            if let Some(val) = read_kv_key(path, "DISCORD_GUILD_ID") {
                guild_id = val;
            }
            if let Some(val) = read_kv_key(path, "DISCORD_OWNER_USER_ID") {
                owner_user_id = val;
            }
            if let Some(val) = read_kv_key(path, "DISCORD_ALLOWED_USER_IDS") {
                allowed_raw = val;
            }
        }
        if let Some(val) = non_empty_env("DISCORD_CHANNEL_ID") {
            channel_id = val;
        }
        if let Some(val) = non_empty_env("DISCORD_GUILD_ID") {
            guild_id = val;
        }
        if let Some(val) = non_empty_env("DISCORD_OWNER_USER_ID") {
            owner_user_id = val;
        }
        if let Some(val) = non_empty_env("DISCORD_ALLOWED_USER_IDS") {
            allowed_raw = val;
        }

        let allowed_user_ids = parse_user_id_list(&allowed_raw);

        let mut cfg = Self::with_channel_id(data_dir.to_path_buf(), channel_id);
        cfg.env_file = env_path.to_path_buf();
        cfg.fallback_env_file = fallback_env_path.map(Path::to_path_buf);
        cfg.guild_id = guild_id.trim().to_string();
        cfg.owner_user_id = owner_user_id.trim().to_string();
        cfg.allowed_user_ids = allowed_user_ids;
        cfg
    }
}

fn parse_user_id_list(raw: &str) -> BTreeSet<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ch = if self.channel_id.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        let owner = if self.owner_user_id.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        let acl = if self.allowed_user_ids.is_empty() {
            "0"
        } else {
            "[REDACTED]"
        };
        f.debug_struct("Config")
            .field("data_dir", &self.data_dir)
            .field("state_snapshot_file", &self.state_snapshot_file)
            .field("state_events_file", &self.state_events_file)
            .field("presence_file", &self.presence_file)
            .field("topic_state_file", &self.topic_state_file)
            .field("inbox_file", &self.inbox_file)
            .field("health_file", &self.health_file)
            .field("env_file", &self.env_file)
            .field("channel_id", &ch)
            .field("owner_user_id", &owner)
            .field("allowed_user_ids", &acl)
            .finish()
    }
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ch = if self.channel_id.is_empty() {
            "unset"
        } else {
            "[REDACTED]"
        };
        let acl = if self.has_acl() {
            "[REDACTED]"
        } else {
            "unset"
        };
        write!(
            f,
            "data_dir={} snapshot={} events={} presence={} topic_state={} inbox={} health={} channel_id={ch} acl={acl}",
            self.data_dir.display(),
            self.state_snapshot_file.display(),
            self.state_events_file.display(),
            self.presence_file.display(),
            self.topic_state_file.display(),
            self.inbox_file.display(),
            self.health_file.display(),
        )
    }
}

fn home_dir() -> PathBuf {
    non_empty_env("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn non_empty_env(key: &str) -> Option<String> {
    env::var(key).ok().and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

/// Reads a single `KEY=VALUE` entry from a dotenv-style file without caching any other keys.
pub fn read_kv_key(path: &Path, target_key: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let mut found = None;
    for line in raw.lines() {
        let ln = line.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        let Some((k, v)) = ln.split_once('=') else {
            continue;
        };
        if k.trim() != target_key {
            continue;
        }
        let mut val = v.trim();
        if val.len() >= 2 {
            let bytes = val.as_bytes();
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                val = &val[1..val.len() - 1];
            }
        }
        found = Some(val.to_string());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!(
            "pure-discord-cfg-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn config_resolves_paths_and_redacts_debug_display() {
        let dir = temp_dir("paths");
        let meta = dir.join("chief-discord.meta");
        let env_file = dir.join("chief-discord.env");
        let fake_tok = [
            "MTIzNDU2Nzg5MDEyMzQ1Njc4",
            "GhIjKl",
            "MnOpQrStUvWxYz0123456789",
        ]
        .join(".");
        let fake_channel = "999888777666555444";
        let fake_owner = "111222333444555666";
        let fake_allowed = "777888999000111222";

        fs::write(
            &meta,
            format!(
                "# comment\nDISCORD_CHANNEL_ID=\"{fake_channel}\"\nDISCORD_OWNER_USER_ID={fake_owner}\nDISCORD_ALLOWED_USER_IDS=\"{fake_owner}, {fake_allowed}\"\n"
            ),
        )
        .unwrap();
        let fake_api_key = ["sk", "-fake-0123456789abcdef"].concat();
        fs::write(
            &env_file,
            format!("DISCORD_BOT_TOKEN={fake_tok}\nDISCORD_API_KEY={fake_api_key}\n"),
        )
        .unwrap();

        let cfg = Config::load_from_paths(&dir, &meta, &env_file);
        assert_eq!(cfg.data_dir, dir);
        assert_eq!(cfg.state_snapshot_file, dir.join("state-snapshot.json"));
        assert_eq!(cfg.state_events_file, dir.join("state-events.jsonl"));
        assert_eq!(cfg.presence_file, dir.join("presence.json"));
        assert_eq!(cfg.topic_state_file, dir.join("topic-state.json"));
        assert_eq!(cfg.inbox_file, dir.join("inbox.jsonl"));
        assert_eq!(cfg.health_file, dir.join("health.json"));
        assert_eq!(cfg.env_file, env_file);
        assert_eq!(cfg.channel_id, fake_channel);
        assert!(cfg.has_acl());
        assert!(cfg.is_authorized_user(fake_owner));
        assert!(cfg.is_authorized_user(fake_allowed));
        assert!(!cfg.is_authorized_user("555555555"));
        assert!(!cfg.is_authorized_user(""));

        let dbg = format!("{cfg:?}");
        let disp = format!("{cfg}");
        for leak in [
            fake_channel,
            fake_owner,
            fake_allowed,
            fake_tok.as_str(),
            fake_api_key.as_str(),
        ] {
            assert!(!dbg.contains(leak), "Debug leaked secret: {dbg}");
            assert!(!disp.contains(leak), "Display leaked secret: {disp}");
        }
        assert!(dbg.contains("[REDACTED]"));
        assert!(disp.contains("[REDACTED]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_handles_missing_files_cleanly() {
        let dir = temp_dir("missing");
        let cfg = Config::load_from_paths(&dir, &dir.join("nope.meta"), &dir.join("nope.env"));
        assert!(cfg.channel_id.is_empty());
        assert!(!cfg.has_acl());
        assert!(!cfg.is_authorized_user("12345"));
        assert!(format!("{cfg}").contains("channel_id=unset"));
        let _ = fs::remove_dir_all(&dir);
    }
}
