//! Zero-dependency Rust event watcher (`DISCORD_INBOX` with burst coalescing,
//! worker `REPORT`, `chief-events.jsonl`, `PROJECT_MAIL`) and fast `/proc`
//! descendant PID tracker replacing `chief-core`'s per-2s `python3` fork.

pub use pure_common::json;

use json::{JsonValue, push_json_str, push_json_value};
use pure_fsm::write_atomic_private;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_SEEN_IDS: usize = 200;
const MAX_TAIL_READ_BYTES: usize = 1024 * 1024;

fn save_cursor_logged(cur: &JsonlCursor, path: &Path) {
    if let Err(err) = cur.save(path) {
        eprintln!(
            "[pure-watch] failed saving cursor {}: {err}",
            path.display()
        );
    }
}

/// Configuration for `wait-event`.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub timeout_s: f64,
    pub interval_s: f64,
    pub coalesce_s: f64,
    pub coalesce_max_s: f64,
    pub discord_inbox: PathBuf,
    pub discord_cursor: PathBuf,
    pub report_inbox: PathBuf,
    pub report_cursor: PathBuf,
    pub events_file: PathBuf,
    pub events_cursor: PathBuf,
    pub mail_dir: PathBuf,
    pub mail_cursor: PathBuf,
    pub no_mail: bool,
    pub compact: bool,
}

impl WatchConfig {
    pub fn from_env() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let h = PathBuf::from(home);
        let log_dir = h.join(".local/state/tmux-ai");
        let discord_dir = h.join(".local/share/chief-discord");

        let env_path = |key: &str, default: PathBuf| -> PathBuf {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map_or(default, PathBuf::from)
        };
        let env_f64 = |key: &str, default: f64| -> f64 {
            std::env::var(key)
                .ok()
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v >= 0.0)
                .unwrap_or(default)
        };

        Self {
            timeout_s: 3600.0,
            interval_s: 0.05,
            coalesce_s: env_f64("PURE_WATCH_COALESCE_S", 0.35),
            coalesce_max_s: env_f64("PURE_WATCH_COALESCE_MAX_S", 1.0),
            discord_inbox: env_path("CHIEF_DISCORD_INBOX", discord_dir.join("inbox.jsonl")),
            discord_cursor: env_path("CHIEF_DISCORD_INBOX_CURSOR", discord_dir.join("inbox.cursor")),
            report_inbox: env_path("CHIEF_REPORT_INBOX", log_dir.join("inbox.jsonl")),
            report_cursor: env_path("CHIEF_REPORT_INBOX_CURSOR", log_dir.join("inbox.cursor")),
            events_file: env_path("CHIEF_EVENTS_FILE", log_dir.join("chief-events.jsonl")),
            events_cursor: env_path("CHIEF_EVENTS_CURSOR", log_dir.join("chief-events.cursor")),
            mail_dir: env_path("PROJECT_MAIL_DIR", h.join(".local/share/chief/mail")),
            mail_cursor: env_path("CHIEF_MAIL_CURSOR", log_dir.join("project-mail.cursor")),
            no_mail: false,
            compact: false,
        }
    }
}

/// Persistent JSONL cursor (`0600`), compatible with `tmux-ai-engine.py`.
#[derive(Debug, Default, Clone)]
pub struct JsonlCursor {
    pub inode: Option<u64>,
    pub offset: u64,
    pub seen_ids: Vec<String>,
    pub last_patrol_fp: String,
}

impl JsonlCursor {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(val) = json::parse(&raw) else {
            return Self::default();
        };
        let Some(obj) = val.as_object() else {
            return Self::default();
        };
        let inode = obj
            .get("inode")
            .and_then(JsonValue::as_f64)
            .map(|v| v.max(0.0) as u64);
        let offset = obj
            .get("offset")
            .and_then(JsonValue::as_f64)
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);
        let mut seen_ids = Vec::new();
        if let Some(arr) = obj.get("seen_ids").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.is_empty()
                {
                    seen_ids.push(s.to_string());
                }
            }
        }
        let last_patrol_fp = obj
            .get("last_patrol_fp")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        Self {
            inode,
            offset,
            seen_ids,
            last_patrol_fp,
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut out = String::with_capacity(256);
        out.push('{');
        if !self.last_patrol_fp.is_empty() {
            out.push_str("\"last_patrol_fp\":");
            push_json_str(&mut out, &self.last_patrol_fp);
            out.push(',');
        }
        out.push_str("\"inode\":");
        match self.inode {
            Some(i) => out.push_str(&i.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"offset\":");
        out.push_str(&self.offset.to_string());
        out.push_str(",\"seen_ids\":[");
        let start = self.seen_ids.len().saturating_sub(MAX_SEEN_IDS);
        for (idx, id) in self.seen_ids[start..].iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, id);
        }
        out.push_str("]}\n");
        write_atomic_private(path, out.as_bytes()).map_err(io::Error::other)
    }

    pub fn has_seen(&self, id: &str) -> bool {
        self.seen_ids.iter().any(|s| s == id)
    }

    pub fn mark_seen(&mut self, id: &str) {
        if id.is_empty() {
            return;
        }
        if !self.has_seen(id) {
            self.seen_ids.push(id.to_string());
            if self.seen_ids.len() > MAX_SEEN_IDS {
                let drop_n = self.seen_ids.len() - MAX_SEEN_IDS;
                self.seen_ids.drain(0..drop_n);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileSig {
    inode: u64,
    size: u64,
    mtime_ns: i128,
}

fn file_sig_from_meta(meta: &fs::Metadata) -> Option<FileSig> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileSig {
            inode: meta.ino(),
            size: meta.len(),
            mtime_ns: (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn file_sig(path: &Path) -> Option<FileSig> {
    let meta = fs::metadata(path).ok()?;
    file_sig_from_meta(&meta)
}

/// Scans forward from the current position of `reader` in bounded 64 KiB chunks.
/// Returns `Some(bytes_consumed_including_nl)` if a `\n` is found, or `None` at EOF / read error.
fn skip_to_newline<R: io::Read>(reader: &mut R) -> Option<u64> {
    let mut chunk = [0u8; 64 * 1024];
    let mut skipped = 0u64;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                if let Some(nl_idx) = chunk[..n].iter().position(|b| *b == b'\n') {
                    return Some(skipped + nl_idx as u64 + 1);
                }
                skipped += n as u64;
            }
            Err(_) => return None,
        }
    }
}

/// Reads complete `\n`-terminated unread JSON lines from `path`, deduplicating by `id_field`,
/// handling inode rotation/truncation, seeking directly to the cursor offset in bounded chunks,
/// skipping complete oversized (`> 1 MiB`) lines without stalling subsequent events, logging
/// corrupt JSON lines and cursor save failures to stderr, and advancing `cursor_path` atomically
/// (`0600`). Returns `(raw_json_line, parsed_value)` pairs.
pub fn read_persistent_jsonl_unread(
    path: &Path,
    cursor_path: &Path,
    id_field: &str,
    max_records: usize,
) -> Vec<(String, JsonValue)> {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let Some(sig) = file_sig_from_meta(&meta) else {
        return Vec::new();
    };

    let mut cur = JsonlCursor::load(cursor_path);
    let same_inode = cur.inode == Some(sig.inode);
    let truncated = same_inode && cur.offset > sig.size;
    let start_offset = if same_inode && cur.offset <= sig.size {
        cur.offset
    } else {
        0
    };
    if start_offset == sig.size {
        if truncated {
            cur.offset = 0;
            save_cursor_logged(&cur, cursor_path);
        }
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut dirty = !same_inode || truncated;
    let mut cur_offset = start_offset;
    let mut bytes = Vec::new();

    'read: loop {
        bytes.clear();
        if cur_offset > 0 && file.seek(SeekFrom::Start(cur_offset)).is_err() {
            break;
        }
        if (&mut file)
            .take(MAX_TAIL_READ_BYTES as u64)
            .read_to_end(&mut bytes)
            .is_err()
        {
            break;
        }
        if bytes.is_empty() {
            break;
        }

        let mut rel_pos = 0usize;
        let mut skipped_oversized = false;

        while rel_pos < bytes.len() {
            let Some(rel_nl) = bytes[rel_pos..].iter().position(|b| *b == b'\n') else {
                // Incomplete trailing line: hold cursor unless a complete >1 MiB line exists.
                if rel_pos == 0 && bytes.len() == MAX_TAIL_READ_BYTES {
                    if let Some(extra) = skip_to_newline(&mut file) {
                        let bytes_skipped = bytes.len() as u64 + extra;
                        eprintln!(
                            "[pure-watch] skipping oversized line ({bytes_skipped} bytes) in {} at offset {cur_offset}",
                            path.display()
                        );
                        cur_offset += bytes_skipped;
                        dirty = true;
                        skipped_oversized = true;
                    } else {
                        eprintln!(
                            "[pure-watch] line exceeds {MAX_TAIL_READ_BYTES} bytes without newline in {} at offset {cur_offset}",
                            path.display()
                        );
                    }
                }
                break;
            };
            let line_start = cur_offset + rel_pos as u64;
            let end = rel_pos + rel_nl + 1;
            let line_str = String::from_utf8_lossy(&bytes[rel_pos..rel_pos + rel_nl])
                .trim()
                .to_string();
            rel_pos = end;
            dirty = true;
            if line_str.is_empty() {
                continue;
            }
            let val = match json::parse(&line_str) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!(
                        "[pure-watch] skipping corrupt JSONL line in {} at offset {line_start}: {err}",
                        path.display()
                    );
                    continue;
                }
            };
            let id = val
                .as_object()
                .and_then(|o| o.get(id_field))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            if !id.is_empty() && cur.has_seen(&id) {
                continue;
            }
            if !id.is_empty() {
                cur.mark_seen(&id);
            }
            out.push((line_str, val));
            if max_records > 0 && out.len() >= max_records {
                cur_offset += rel_pos as u64;
                break 'read;
            }
        }

        if skipped_oversized {
            continue;
        }
        cur_offset += rel_pos as u64;
        break;
    }

    if dirty {
        cur.inode = Some(sig.inode);
        cur.offset = cur_offset;
        save_cursor_logged(&cur, cursor_path);
    }
    out
}

/// Computes a deterministic SHA-like FNV-1a hex fingerprint for a `PATROL_ALERT` issues array.
pub fn compute_patrol_fingerprint(issues: Option<&JsonValue>) -> String {
    let Some(arr) = issues.and_then(JsonValue::as_array) else {
        return String::new();
    };
    if arr.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = arr.iter().map(canonical_json_key).collect();
    parts.sort();
    let joined = parts.join("|");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in joined.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn canonical_json_key(val: &JsonValue) -> String {
    match val {
        JsonValue::Null => "null".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => format!("{n}"),
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json_key).collect();
            format!("[{}]", inner.join(","))
        }
        JsonValue::Object(map) => {
            let mut entries: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{k}={}", canonical_json_key(v)))
                .collect();
            entries.sort();
            format!("{{{}}}", entries.join(","))
        }
    }
}

/// Loads `seen_ids` from `project-mail.cursor` (`0600`) preserving insertion/recency order.
fn load_mail_seen(path: &Path) -> Vec<String> {
    JsonlCursor::load(path).seen_ids
}

/// Merges `prev` seen IDs with `current` scanned IDs, preserving recency order
/// (dropping vanished IDs, keeping surviving IDs in order, appending newly seen IDs at the end)
/// and capping to the newest `MAX_SEEN_IDS` entries.
pub fn merge_mail_seen(prev: &[String], current: &[String]) -> Vec<String> {
    let cur_set: HashSet<&str> = current.iter().map(String::as_str).collect();
    let mut out: Vec<String> = Vec::with_capacity(current.len().min(MAX_SEEN_IDS));
    let mut included: HashSet<String> = HashSet::with_capacity(current.len());
    for id in prev {
        if cur_set.contains(id.as_str()) && included.insert(id.clone()) {
            out.push(id.clone());
        }
    }
    for id in current {
        if included.insert(id.clone()) {
            out.push(id.clone());
        }
    }
    if out.len() > MAX_SEEN_IDS {
        let drop_n = out.len() - MAX_SEEN_IDS;
        out.drain(0..drop_n);
    }
    out
}

fn save_mail_seen(path: &Path, ids: &[String]) {
    let start = ids.len().saturating_sub(MAX_SEEN_IDS);
    let cur = JsonlCursor {
        inode: None,
        offset: 0,
        seen_ids: ids[start..].to_vec(),
        last_patrol_fp: String::new(),
    };
    save_cursor_logged(&cur, path);
}

fn stat_project_mail(mail_dir: &Path) -> Vec<(String, u64, i128)> {
    let Ok(entries) = fs::read_dir(mail_dir) else {
        return Vec::new();
    };
    let mut sigs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path().join("inbox.jsonl");
        if let Some(sig) = file_sig(&p) {
            sigs.push((
                entry.file_name().to_string_lossy().to_string(),
                sig.size,
                sig.mtime_ns,
            ));
        }
    }
    sigs.sort();
    sigs
}

/// Scans `<mail_dir>/*/inbox.jsonl` read-only for unread (`status != "read"`) messages.
pub fn scan_project_mail_unread(mail_dir: &Path) -> (BTreeMap<String, usize>, usize, Vec<String>) {
    let mut by_project: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    let Ok(entries) = fs::read_dir(mail_dir) else {
        return (by_project, total, ids);
    };
    for entry in entries.flatten() {
        let slug = entry.file_name().to_string_lossy().to_string();
        let inbox = entry.path().join("inbox.jsonl");
        let Ok(raw) = fs::read_to_string(inbox) else {
            continue;
        };
        let mut proj_unread = 0usize;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = json::parse(trimmed) else {
                continue;
            };
            let Some(obj) = val.as_object() else {
                continue;
            };
            let status = obj
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("unread");
            if status.eq_ignore_ascii_case("read") {
                continue;
            }
            let id = obj
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            if !id.is_empty() {
                let key = format!("{slug}:{id}");
                if seen.insert(key.clone()) {
                    ids.push(key);
                }
            }
            proj_unread += 1;
            total += 1;
        }
        if proj_unread > 0 {
            by_project.insert(slug, proj_unread);
        }
    }
    (by_project, total, ids)
}

fn extract_hhmmss(ts: &str) -> &str {
    let after_t = ts.split_once('T').map_or(ts, |(_, rest)| rest);
    let trimmed = after_t
        .split(['.', '+', 'Z', 'z'])
        .next()
        .unwrap_or(after_t);
    if trimmed.len() >= 8 {
        let cand = &trimmed[..8];
        let b = cand.as_bytes();
        if b[2] == b':' && b[5] == b':' {
            return cand;
        }
    }
    ts
}

fn format_discord_batch(raw_lines: &[String]) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"event\":\"DISCORD_INBOX\",\"count\":");
    out.push_str(&raw_lines.len().to_string());
    out.push_str(",\"messages\":[");
    for (i, line) in raw_lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(line);
    }
    out.push_str("]}");
    out
}

/// Formats a `DISCORD_INBOX` batch using the terse `--compact` wire format:
/// `{"ev":"inbox","n":N,"msgs":[{"id":"...","at":"HH:MM:SS","by":"...","txt":"..."}]}`,
/// omitting empty `images`/`audio`/`files` arrays while preserving non-empty ones.
pub fn format_discord_batch_compact(raw_lines: &[String]) -> String {
    let mut out = String::with_capacity(192);
    out.push_str("{\"ev\":\"inbox\",\"n\":");
    out.push_str(&raw_lines.len().to_string());
    out.push_str(",\"msgs\":[");
    for (i, line) in raw_lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let Ok(val) = json::parse(line) else {
            out.push_str(line);
            continue;
        };
        let Some(obj) = val.as_object() else {
            out.push_str(line);
            continue;
        };
        let str_field = |k: &str| {
            obj.get(k)
                .and_then(JsonValue::as_str)
                .unwrap_or("")
        };
        out.push_str("{\"id\":");
        push_json_str(&mut out, str_field("id"));
        out.push_str(",\"at\":");
        push_json_str(&mut out, extract_hhmmss(str_field("ts")));
        out.push_str(",\"by\":");
        push_json_str(&mut out, str_field("author"));
        out.push_str(",\"txt\":");
        push_json_str(&mut out, str_field("content"));
        for media_key in ["images", "audio", "files"] {
            if let Some(arr_val) = obj.get(media_key)
                && let Some(arr) = arr_val.as_array()
                && !arr.is_empty()
            {
                out.push(',');
                push_json_str(&mut out, media_key);
                out.push(':');
                push_json_value(&mut out, arr_val);
            }
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn format_project_mail_event(by_project: &BTreeMap<String, usize>, total: usize) -> String {
    let mut out = String::from("{\"event\":\"PROJECT_MAIL\",\"projects\":{");
    for (i, (slug, cnt)) in by_project.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, slug);
        out.push(':');
        out.push_str(&cnt.to_string());
    }
    out.push_str("},\"total_unread\":");
    out.push_str(&total.to_string());
    out.push('}');
    out
}

fn format_report_event(rec_line: &str) -> String {
    let Ok(val) = json::parse(rec_line) else {
        return rec_line.to_string();
    };
    let Some(obj) = val.as_object() else {
        return rec_line.to_string();
    };
    let field_s = |k: &str| {
        obj.get(k)
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string()
    };
    let status = field_s("status").to_ascii_lowercase();
    let ts_str = obj
        .get("ts")
        .and_then(JsonValue::as_f64)
        .map_or_else(|| "0".to_string(), |v| format!("{}", v as i64));
    let mut out = String::from("{\"event\":\"REPORT\",\"report_status\":");
    push_json_str(&mut out, &status);
    for (out_k, in_k) in [
        ("target", "target"),
        ("window_name", "window_name"),
        ("session", "session"),
        ("pane_id", "pane_id"),
        ("summary", "summary"),
        ("time", "time"),
    ] {
        out.push(',');
        push_json_str(&mut out, out_k);
        out.push(':');
        push_json_str(&mut out, &field_s(in_k));
    }
    out.push_str(",\"ts\":");
    out.push_str(&ts_str);
    out.push_str(",\"recent_lines\":[]}");
    out
}

/// Runs the local event-watching loop, returning `Some(json_line)` on event
/// or `None` on timeout (`rc=124`).
pub fn wait_for_event(cfg: &WatchConfig) -> Option<String> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs_f64(cfg.timeout_s.max(0.1));
    let poll = Duration::from_secs_f64(cfg.interval_s.max(0.05));
    let coalesce = Duration::from_secs_f64(cfg.coalesce_s.max(0.0));
    let coalesce_max = if cfg.coalesce_max_s > 0.0 {
        Duration::from_secs_f64(cfg.coalesce_max_s)
    } else {
        coalesce
    };

    let mut seen_mail_ids = if cfg.no_mail {
        Vec::new()
    } else {
        load_mail_seen(&cfg.mail_cursor)
    };
    let mut last_d_sig: Option<FileSig> = None;
    let mut last_r_sig: Option<FileSig> = None;
    let mut last_e_sig: Option<FileSig> = None;
    let mut last_m_sig: Option<Vec<(String, u64, i128)>> = None;
    let mut first_pass = true;

    loop {
        // Priority 0a: Discord inbox with burst coalescing.
        let d_sig = file_sig(&cfg.discord_inbox);
        if first_pass || d_sig != last_d_sig {
            last_d_sig = d_sig;
            let initial = read_persistent_jsonl_unread(&cfg.discord_inbox, &cfg.discord_cursor, "id", 0);
            if !initial.is_empty() {
                let mut batch: Vec<String> = initial.into_iter().map(|(raw, _)| raw).collect();
                if !coalesce.is_zero() {
                    let burst_start = Instant::now();
                    let mut last_msg = burst_start;
                    let burst_poll = poll.min(Duration::from_millis(120));
                    loop {
                        let now = Instant::now();
                        if now.duration_since(last_msg) >= coalesce
                            || now.duration_since(burst_start) >= coalesce_max
                        {
                            break;
                        }
                        std::thread::sleep(burst_poll);
                        let more = read_persistent_jsonl_unread(
                            &cfg.discord_inbox,
                            &cfg.discord_cursor,
                            "id",
                            0,
                        );
                        if !more.is_empty() {
                            batch.extend(more.into_iter().map(|(raw, _)| raw));
                            last_msg = Instant::now();
                        }
                    }
                }
                return Some(if cfg.compact {
                    format_discord_batch_compact(&batch)
                } else {
                    format_discord_batch(&batch)
                });
            }
        }

        // Priority 0b: Worker REPORT mailbox.
        let r_sig = file_sig(&cfg.report_inbox);
        if first_pass || r_sig != last_r_sig {
            last_r_sig = r_sig;
            let recs = read_persistent_jsonl_unread(&cfg.report_inbox, &cfg.report_cursor, "id", 1);
            if let Some((raw, _)) = recs.into_iter().next() {
                return Some(format_report_event(&raw));
            }
        }

        // Priority 0c: chief-events.jsonl (dedup PATROL_ALERT by fingerprint).
        let e_sig = file_sig(&cfg.events_file);
        if first_pass || e_sig != last_e_sig {
            last_e_sig = e_sig;
            loop {
                let evs = read_persistent_jsonl_unread(
                    &cfg.events_file,
                    &cfg.events_cursor,
                    "event_id",
                    1,
                );
                let Some((raw, val)) = evs.into_iter().next() else {
                    break;
                };
                let ev_name = val
                    .as_object()
                    .and_then(|o| o.get("event"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                if ev_name == "PATROL_ALERT" {
                    let fp = compute_patrol_fingerprint(val.as_object().and_then(|o| o.get("issues")));
                    let mut cur = JsonlCursor::load(&cfg.events_cursor);
                    if !fp.is_empty() && fp == cur.last_patrol_fp {
                        continue;
                    }
                    if !fp.is_empty() {
                        cur.last_patrol_fp = fp;
                        save_cursor_logged(&cur, &cfg.events_cursor);
                    }
                }
                return Some(raw);
            }
        }

        // Priority 0d: cross-project mailbox (`PROJECT_MAIL`).
        if !cfg.no_mail {
            let m_sig = stat_project_mail(&cfg.mail_dir);
            if first_pass || last_m_sig.as_ref() != Some(&m_sig) {
                last_m_sig = Some(m_sig);
                let (by_proj, total, ids) = scan_project_mail_unread(&cfg.mail_dir);
                let prev_set: HashSet<&str> = seen_mail_ids.iter().map(String::as_str).collect();
                let has_new = ids.iter().any(|id| !prev_set.contains(id.as_str()));
                let merged = merge_mail_seen(&seen_mail_ids, &ids);
                if has_new {
                    seen_mail_ids = merged;
                    save_mail_seen(&cfg.mail_cursor, &seen_mail_ids);
                    return Some(format_project_mail_event(&by_proj, total));
                }
                if merged != seen_mail_ids {
                    seen_mail_ids = merged;
                    save_mail_seen(&cfg.mail_cursor, &seen_mail_ids);
                }
            }
        }

        first_pass = false;
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline.saturating_duration_since(now);
        std::thread::sleep(poll.min(rem));
    }
}

/// Checks whether a process `argv` matches `pattern` (supporting `(^|/)<name>$` exact basename
/// matching and plain substring matching with `\.` unescaped). Skips `bash`/`sh`/`zsh -c`.
pub fn argv_matches_pattern(argv: &[String], pattern: &str) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let base0 = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first.as_str());
    if matches!(base0, "bash" | "sh" | "zsh") && argv.iter().any(|a| a == "-c") {
        return false;
    }

    if let Some(exact_name) = pattern
        .strip_prefix("(^|/)")
        .and_then(|s| s.strip_suffix('$'))
    {
        if base0 == exact_name {
            return true;
        }
        if argv.len() > 1
            && base0 != "agy-safe"
            && Path::new(&argv[1])
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|b| b == exact_name)
        {
            return true;
        }
        return false;
    }

    let plain = pattern.replace("\\.", ".");
    if first.contains(&plain) {
        return true;
    }
    argv.len() > 1 && base0 != "agy-safe" && argv[1].contains(&plain)
}

/// Walks `/proc/<root_pid>/task/*/children` to find the newest descendant PID matching `pattern`.
pub fn find_pane_tracked_pid(root_pid: u32, pattern: &str) -> Option<u32> {
    if root_pid == 0 || pattern.is_empty() {
        return None;
    }
    let mut stack = vec![root_pid];
    let mut seen = HashSet::new();
    let mut matches: Vec<(u64, u32)> = Vec::new();

    while let Some(pid) = stack.pop() {
        if !seen.insert(pid) {
            continue;
        }
        if pid != root_pid
            && let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline"))
        {
            let argv: Vec<String> = raw
                .split(|b| *b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            if argv_matches_pattern(&argv, pattern) {
                let starttime = fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|s| {
                        let rp = s.rfind(')')?;
                        s[rp + 2..].split_whitespace().nth(19)?.parse::<u64>().ok()
                    })
                    .unwrap_or(0);
                matches.push((starttime, pid));
            }
        }
        if let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) {
            for t in tasks.flatten() {
                if let Ok(ch_txt) = fs::read_to_string(t.path().join("children")) {
                    for tok in ch_txt.split_whitespace() {
                        if let Ok(cpid) = tok.parse::<u32>()
                            && !seen.contains(&cpid)
                        {
                            stack.push(cpid);
                        }
                    }
                }
            }
        }
    }

    matches.sort();
    matches.last().map(|(_, pid)| *pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::thread;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("pure-watch-{label}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn append_line(path: &Path, line: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(f, "{line}").unwrap();
        f.flush().unwrap();
    }

    #[test]
    fn burst_coalescing_batches_rapid_messages_and_advances_cursor() {
        let dir = temp_dir("burst");
        let inbox = dir.join("inbox.jsonl");
        let cursor = dir.join("inbox.cursor");
        let cfg = WatchConfig {
            timeout_s: 3.0,
            interval_s: 0.05,
            coalesce_s: 0.35,
            coalesce_max_s: 2.0,
            discord_inbox: inbox.clone(),
            discord_cursor: cursor.clone(),
            report_inbox: dir.join("rep.jsonl"),
            report_cursor: dir.join("rep.cursor"),
            events_file: dir.join("ev.jsonl"),
            events_cursor: dir.join("ev.cursor"),
            mail_dir: dir.join("mail"),
            mail_cursor: dir.join("mail.cursor"),
            no_mail: true,
            compact: false,
        };

        let inbox_bg = inbox.clone();
        let writer = thread::spawn(move || {
            append_line(&inbox_bg, r#"{"id":"1","content":"msg1"}"#);
            thread::sleep(Duration::from_millis(120));
            append_line(&inbox_bg, r#"{"id":"2","content":"msg2"}"#);
            thread::sleep(Duration::from_millis(120));
            append_line(&inbox_bg, r#"{"id":"3","content":"msg3"}"#);
        });

        let out = wait_for_event(&cfg).expect("expected coalesced batch");
        writer.join().unwrap();
        let val = json::parse(&out).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj.get("event").and_then(JsonValue::as_str), Some("DISCORD_INBOX"));
        assert_eq!(obj.get("count").and_then(JsonValue::as_f64), Some(3.0));

        // Second wait with short timeout finds nothing and returns None (rc=124).
        let mut cfg2 = cfg;
        cfg2.timeout_s = 0.15;
        assert!(wait_for_event(&cfg2).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn burst_coalescing_respects_hard_max_ceiling() {
        let dir = temp_dir("ceiling");
        let inbox = dir.join("inbox.jsonl");
        let cfg = WatchConfig {
            timeout_s: 3.0,
            interval_s: 0.05,
            coalesce_s: 0.8,
            coalesce_max_s: 0.35,
            discord_inbox: inbox.clone(),
            discord_cursor: dir.join("inbox.cursor"),
            report_inbox: dir.join("rep.jsonl"),
            report_cursor: dir.join("rep.cursor"),
            events_file: dir.join("ev.jsonl"),
            events_cursor: dir.join("ev.cursor"),
            mail_dir: dir.join("mail"),
            mail_cursor: dir.join("mail.cursor"),
            no_mail: true,
            compact: false,
        };
        append_line(&inbox, r#"{"id":"10","content":"first"}"#);
        let t0 = Instant::now();
        let out = wait_for_event(&cfg).expect("expected batch at ceiling");
        let elapsed = t0.elapsed();
        assert!(elapsed < Duration::from_millis(750), "elapsed={elapsed:?}");
        assert!(out.contains("\"count\":1"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn patrol_alert_fingerprint_dedup_and_project_mail_unread() {
        let dir = temp_dir("dedup");
        let ev_file = dir.join("chief-events.jsonl");
        let ev_cur = dir.join("chief-events.cursor");
        let mail_dir = dir.join("mail");
        fs::create_dir_all(mail_dir.join("hermes")).unwrap();
        append_line(
            &mail_dir.join("hermes/inbox.jsonl"),
            r#"{"id":"m1","status":"unread","body":"hi"}"#,
        );
        append_line(
            &mail_dir.join("hermes/inbox.jsonl"),
            r#"{"id":"m2","status":"read","body":"old"}"#,
        );

        let cfg = WatchConfig {
            timeout_s: 0.25,
            interval_s: 0.05,
            coalesce_s: 0.0,
            coalesce_max_s: 0.0,
            discord_inbox: dir.join("d.jsonl"),
            discord_cursor: dir.join("d.cursor"),
            report_inbox: dir.join("r.jsonl"),
            report_cursor: dir.join("r.cursor"),
            events_file: ev_file.clone(),
            events_cursor: ev_cur.clone(),
            mail_dir: mail_dir.clone(),
            mail_cursor: dir.join("mail.cursor"),
            no_mail: false,
            compact: false,
        };

        // First patrol alert fires and records fingerprint.
        append_line(
            &ev_file,
            r#"{"event":"PATROL_ALERT","event_id":"e1","issues":[{"kind":"lag"}]}"#,
        );
        let ev1 = wait_for_event(&cfg).unwrap();
        assert!(ev1.contains("PATROL_ALERT"));

        // Identical fingerprint is suppressed; falls through to PROJECT_MAIL (1 unread).
        append_line(
            &ev_file,
            r#"{"event":"PATROL_ALERT","event_id":"e2","issues":[{"kind":"lag"}]}"#,
        );
        let ev2 = wait_for_event(&cfg).unwrap();
        assert!(ev2.contains("PROJECT_MAIL"), "got {ev2}");
        assert!(ev2.contains("\"total_unread\":1"), "got {ev2}");

        // Next call with unchanged unread mail times out (None).
        assert!(wait_for_event(&cfg).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn jsonl_cursor_handles_seen_ids_and_inode_rotation() {
        let dir = temp_dir("cursor");
        let log = dir.join("in.jsonl");
        let cur = dir.join("in.cursor");
        append_line(&log, r#"{"id":"a","v":1}"#);
        let r1 = read_persistent_jsonl_unread(&log, &cur, "id", 0);
        assert_eq!(r1.len(), 1);
        // Duplicate ID ignored even on new line.
        append_line(&log, r#"{"id":"a","v":2}"#);
        append_line(&log, r#"{"id":"b","v":3}"#);
        let r2 = read_persistent_jsonl_unread(&log, &cur, "id", 0);
        assert_eq!(r2.len(), 1);
        assert!(r2[0].0.contains("\"b\""));

        // Truncate/rotate file with new inode resets offset.
        let tmp_new = dir.join("in_new.jsonl");
        append_line(&tmp_new, r#"{"id":"c","v":4}"#);
        fs::rename(&tmp_new, &log).unwrap();
        let r3 = read_persistent_jsonl_unread(&log, &cur, "id", 0);
        assert_eq!(r3.len(), 1);
        assert!(r3[0].0.contains("\"c\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn argv_matcher_distinguishes_leaf_agy_from_wrapper() {
        let agy = vec!["/home/syuan/.local/bin/agy".to_string(), "--continue".to_string()];
        let agy_safe = vec![
            "python3".to_string(),
            "/home/syuan/.local/bin/agy-safe".to_string(),
            "--managed".to_string(),
        ];
        let bash_c = vec![
            "bash".to_string(),
            "-c".to_string(),
            "/home/syuan/.local/bin/agy".to_string(),
        ];
        let py_agent = vec![
            "python3".to_string(),
            "/tmp/sleep-agent.py".to_string(),
        ];

        assert!(argv_matches_pattern(&agy, "(^|/)agy$"));
        assert!(!argv_matches_pattern(&agy_safe, "(^|/)agy$"));
        assert!(!argv_matches_pattern(&bash_c, "(^|/)agy$"));
        assert!(argv_matches_pattern(&py_agent, "sleep-agent\\.py"));
        assert!(!argv_matches_pattern(&py_agent, "(^|/)agy$"));
    }

    #[test]
    fn compact_discord_batch_omits_empty_media_and_shrinks_payload() {
        let text_only = vec![
            r#"{"id":"1586810570286301309","ts":"2026-12-27T18:18:41.471000+00:00","author":"luwnick","content":"ok","images":[],"audio":[],"files":[]}"#.to_string(),
        ];
        let default_out = format_discord_batch(&text_only);
        let compact_out = format_discord_batch_compact(&text_only);
        let parsed = json::parse(&compact_out).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.get("ev").and_then(JsonValue::as_str), Some("inbox"));
        assert_eq!(obj.get("n").and_then(JsonValue::as_f64), Some(1.0));
        let msg = obj
            .get("msgs")
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert_eq!(msg.get("id").and_then(JsonValue::as_str), Some("1586810570286301309"));
        assert_eq!(msg.get("at").and_then(JsonValue::as_str), Some("18:18:41"));
        assert_eq!(msg.get("by").and_then(JsonValue::as_str), Some("luwnick"));
        assert_eq!(msg.get("txt").and_then(JsonValue::as_str), Some("ok"));
        assert!(msg.get("images").is_none());
        assert!(msg.get("audio").is_none());
        assert!(msg.get("files").is_none());
        assert!(
            compact_out.len() * 100 <= default_out.len() * 70,
            "expected >=30% smaller: default={} compact={} ({compact_out})",
            default_out.len(),
            compact_out.len()
        );

        let with_media = vec![
            r#"{"id":"2","ts":"2026-12-27T09:05:06+00:00","author":"syuan","content":"check","images":["/tmp/a.png"],"audio":["/tmp/b.ogg"],"files":["/tmp/c.pdf"]}"#.to_string(),
        ];
        let media_out = format_discord_batch_compact(&with_media);
        let mp = json::parse(&media_out).unwrap();
        let mmsg = mp
            .as_object()
            .unwrap()
            .get("msgs")
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert_eq!(mmsg.get("at").and_then(JsonValue::as_str), Some("09:05:06"));
        assert_eq!(mmsg.get("images").and_then(JsonValue::as_array).unwrap().len(), 1);
        assert_eq!(mmsg.get("audio").and_then(JsonValue::as_array).unwrap().len(), 1);
        assert_eq!(mmsg.get("files").and_then(JsonValue::as_array).unwrap().len(), 1);
    }

    #[test]
    fn merge_mail_seen_evicts_oldest_not_alphabetically_earliest() {
        // Seed 200 items where "a_old_000".."a_old_004" arrive first and "z_new_200".."z_new_204" arrive last.
        let mut prev: Vec<String> = (0..5).map(|i| format!("a_old_{i:03}")).collect();
        prev.extend((5..200).map(|i| format!("m_mid_{i:03}")));
        let mut current = prev.clone();
        // Add 5 newest items whose names sort AFTER everything, plus keep "0_early_keep" added at end.
        for i in 200..204 {
            current.push(format!("z_new_{i:03}"));
        }
        current.push("0_newest_keep".to_string());
        let merged = merge_mail_seen(&prev, &current);
        assert_eq!(merged.len(), MAX_SEEN_IDS);
        // Oldest 5 ("a_old_000".."a_old_004") must be evicted.
        assert!(!merged.iter().any(|s| s.starts_with("a_old_")));
        // Alphabetically earliest yet NEWEST item MUST survive!
        assert!(merged.iter().any(|s| s == "0_newest_keep"));
        assert!(merged.iter().any(|s| s == "z_new_203"));
        assert_eq!(merged.first().map(String::as_str), Some("m_mid_005"));
        assert_eq!(merged.last().map(String::as_str), Some("0_newest_keep"));
    }
}
