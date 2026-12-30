//! Bounded (`<= 4096 B`) deterministic handoff snapshot builder (`chief-auto-compact rotate`).

use crate::{format_utc_iso, json, now_epoch_secs, run_cmd_timeout};
use json::JsonValue;
use pure_fsm::{redact_secrets, write_atomic_private};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const MAX_SNAPSHOT_BYTES: usize = 4096;
pub const DEFAULT_SNAPSHOT_REL: &str = ".local/share/chief/handoff-snapshot.md";
pub const DEFAULT_DEAD_ENDS_REL: &str = ".local/share/chief/dead-ends.md";
pub const DEFAULT_MAX_ROTATION_DB_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_MAX_ROTATION_STEPS: u64 = 1000;
pub const MAX_ACTIVE_FILES: usize = 12;
pub const MAX_DEAD_ENDS: usize = 8;
const MAX_ACTIVE_FILE_CHARS: usize = 80;
const MAX_DEAD_END_CHARS: usize = 120;
const DEAD_ENDS_READ_CAP_BYTES: u64 = 64 * 1024;
const TRANSCRIPT_TAIL_BYTES: u64 = 256 * 1024;
const OWNER_MSG_LIMIT: usize = 5;
const INBOX_TAIL_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveFiles {
    pub available: bool,
    pub files: Vec<String>,
    pub omitted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationGate {
    pub rotation_needed: bool,
    pub db_bytes: u64,
    pub step_count: u64,
    pub max_db_bytes: u64,
    pub max_steps: u64,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RotateOptions {
    pub home_dir: PathBuf,
    pub pure_repo: PathBuf,
    pub inbox_path: PathBuf,
    pub health_path: PathBuf,
    pub tasks_path: PathBuf,
    pub dead_ends_path: PathBuf,
    pub conv_id_file: PathBuf,
    pub backup_bin: PathBuf,
    pub out_path: PathBuf,
    pub docs_dir: PathBuf,
    pub max_rotation_db_bytes: u64,
    pub max_rotation_steps: u64,
    pub apply: bool,
    pub run_systemctl: bool,
    pub now_s: f64,
}

fn env_u64(key: &str, default: u64) -> u64 {
    env::var(key)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

impl RotateOptions {
    pub fn from_env(apply: bool, out_override: Option<PathBuf>) -> Self {
        let home_dir = env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        let pure_repo = env::var("PURE_REPO")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join("pure"));
        let inbox_path = env::var("CHIEF_AUTO_COMPACT_INBOX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".local/share/chief-discord/inbox.jsonl"));
        let health_path = env::var("CHIEF_DISCORD_HEALTH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".local/share/chief-discord/health.json"));
        let tasks_path = env::var("PURE_TASKS_LEDGER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".local/share/chief/tasks.jsonl"));
        let dead_ends_path = env::var("CHIEF_DEAD_ENDS_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(DEFAULT_DEAD_ENDS_REL));
        let conv_id_file = home_dir.join(".local/state/assistant/chief-conversation-id");
        let backup_bin = env::var("CHIEF_AUTO_COMPACT_BACKUP_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".local/bin/chief-context-backup"));
        let out_path = out_override.unwrap_or_else(|| home_dir.join(DEFAULT_SNAPSHOT_REL));
        let docs_dir = home_dir.join(".gemini/config/plugins/syuan-core/docs");
        let max_rotation_db_bytes =
            env_u64("CHIEF_ROTATE_MAX_DB_BYTES", DEFAULT_MAX_ROTATION_DB_BYTES);
        let max_rotation_steps = env_u64("CHIEF_ROTATE_MAX_STEPS", DEFAULT_MAX_ROTATION_STEPS);

        Self {
            home_dir,
            pure_repo,
            inbox_path,
            health_path,
            tasks_path,
            dead_ends_path,
            conv_id_file,
            backup_bin,
            out_path,
            docs_dir,
            max_rotation_db_bytes,
            max_rotation_steps,
            apply,
            run_systemctl: true,
            now_s: now_epoch_secs(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RotateReport {
    pub conv_id: String,
    pub db_bytes: u64,
    pub step_count: u64,
    pub sysgen_bytes: u64,
    pub checkpoint_bytes: u64,
    pub active_files: ActiveFiles,
    pub dead_ends: Vec<String>,
    pub rotation_gate: RotationGate,
    pub snapshot_bytes: usize,
    pub snapshot: String,
    pub written_path: Option<PathBuf>,
    pub backup_ran: bool,
}

fn fmt_mib_compact(bytes: u64) -> String {
    if bytes.is_multiple_of(1_048_576) {
        format!("{}MiB", bytes / 1_048_576)
    } else {
        format!("{:.1}MiB", bytes as f64 / 1_048_576.0)
    }
}

/// Evaluates whether the active conversation has crossed rotation thresholds.
/// A threshold of `0` disables that specific check.
pub fn evaluate_rotation_gate(
    db_bytes: u64,
    step_count: u64,
    max_db_bytes: u64,
    max_steps: u64,
) -> RotationGate {
    let mut reasons = Vec::new();
    if max_db_bytes > 0 && db_bytes >= max_db_bytes {
        reasons.push(format!(
            "db_bytes={}>={}",
            fmt_mib_compact(db_bytes),
            fmt_mib_compact(max_db_bytes)
        ));
    }
    if max_steps > 0 && step_count >= max_steps {
        reasons.push(format!("step={step_count}>={max_steps}"));
    }
    let rotation_needed = !reasons.is_empty();
    let reason = if rotation_needed {
        reasons.join(",")
    } else if max_db_bytes == 0 && max_steps == 0 {
        "thresholds_disabled".to_string()
    } else {
        "below_thresholds".to_string()
    };
    RotationGate {
        rotation_needed,
        db_bytes,
        step_count,
        max_db_bytes,
        max_steps,
        reason,
    }
}

fn conv_db_bytes(agy_dir: &Path, conv_id: &str) -> u64 {
    let db_base = agy_dir.join("conversations").join(format!("{conv_id}.db"));
    let mut db_bytes = fs::metadata(&db_base).map_or(0, |m| m.len());
    for ext in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{ext}", db_base.display()));
        db_bytes = db_bytes.saturating_add(fs::metadata(&p).map_or(0, |m| m.len()));
    }
    db_bytes
}

fn latest_step_count(brain_dir: &Path) -> u64 {
    let logs = brain_dir.join(".system_generated/logs");
    let candidates = [logs.join("transcript.jsonl"), logs.join("transcript_full.jsonl")];
    for cand in candidates {
        let Ok(mut file) = File::open(&cand) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        let start = meta.len().saturating_sub(TRANSCRIPT_TAIL_BYTES);
        if file.seek(SeekFrom::Start(start)).is_err() {
            continue;
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            continue;
        }
        let raw = String::from_utf8_lossy(&buf);
        let lines: Vec<&str> = raw.lines().collect();
        let skip_first = start > 0 && !lines.is_empty();
        for line in lines.iter().skip(usize::from(skip_first)).rev() {
            if !line.contains("\"step_index\"") {
                continue;
            }
            if let Ok(JsonValue::Object(obj)) = json::parse(line.trim())
                && let Some(step) = obj.get("step_index").and_then(JsonValue::as_f64)
                && step.is_finite()
                && step >= 0.0
            {
                return step as u64;
            }
        }
    }
    0
}

pub fn measure_rotation_gate(opts: &RotateOptions) -> RotationGate {
    let conv_id = resolve_conv_id(opts);
    let agy_dir = opts.home_dir.join(".gemini/antigravity-cli");
    let db_bytes = conv_db_bytes(&agy_dir, &conv_id);
    let brain_dir = agy_dir.join("brain").join(&conv_id);
    let step_count = latest_step_count(&brain_dir);
    evaluate_rotation_gate(
        db_bytes,
        step_count,
        opts.max_rotation_db_bytes,
        opts.max_rotation_steps,
    )
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1_048_576 {
        format!("{:.1} MiB ({b} B)", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.1} KiB ({b} B)", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    for entry in rd.filter_map(Result::ok) {
        total = total.saturating_add(dir_size_bytes(&entry.path()));
    }
    total
}

fn resolve_conv_id(opts: &RotateOptions) -> String {
    for key in ["CHIEF_CONV_ID", "CONVERSATION_ID"] {
        if let Ok(v) = env::var(key)
            && !v.trim().is_empty()
        {
            return v.trim().to_string();
        }
    }
    if let Ok(raw) = fs::read_to_string(&opts.conv_id_file) {
        let t = raw.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if opts.run_systemctl {
        let (rc, out, _) = run_cmd_timeout("systemctl", &["cat", "chief-core.service"], 3.0);
        if rc == 0 {
            for tok in out.split_whitespace().collect::<Vec<_>>().windows(2) {
                if tok[0] == "--conversation" && !tok[1].trim().is_empty() {
                    return tok[1].trim().to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn latest_checkpoint_bytes(brain_dir: &Path) -> (u64, Option<String>) {
    let logs = brain_dir.join(".system_generated/logs");
    let candidates = [logs.join("transcript_full.jsonl"), logs.join("transcript.jsonl")];
    for cand in candidates {
        let Ok(file) = File::open(&cand) else {
            continue;
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut latest_bytes = 0u64;
        let mut latest_meta = None;
        loop {
            line.clear();
            let Ok(n) = reader.read_line(&mut line) else {
                break;
            };
            if n == 0 {
                break;
            }
            if line.contains("\"CHECKPOINT\"")
                && let Ok(JsonValue::Object(obj)) = json::parse(line.trim())
                && obj.get("type").and_then(JsonValue::as_str) == Some("CHECKPOINT")
            {
                latest_bytes = line.trim_end_matches(['\r', '\n']).len() as u64;
                let step = obj
                    .get("step_index")
                    .and_then(JsonValue::as_f64)
                    .map(|v| format!("step {}", v as u64));
                let ts = obj
                    .get("created_at")
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned);
                latest_meta = match (step, ts) {
                    (Some(s), Some(t)) => Some(format!("{s} @ {t}")),
                    (Some(s), None) => Some(s),
                    (None, Some(t)) => Some(t),
                    (None, None) => None,
                };
            }
        }
        if latest_bytes > 0 {
            return (latest_bytes, latest_meta);
        }
    }
    (0, None)
}

fn sanitize_entry(raw: &str, max_chars: usize) -> String {
    // Replace control chars with spaces so adjacent secrets cannot fuse across word boundaries.
    let spaced: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = collapse_ws(&redact_secrets(&spaced));
    truncate_utf8_chars(&redacted, max_chars)
}

fn parse_porcelain_z_entries(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = raw.split('\0');
    while let Some(rec) = iter.next() {
        if rec.is_empty() || rec.as_bytes().get(2) != Some(&b' ') {
            continue;
        }
        let code = rec.get(..2).unwrap_or("");
        if let Some(rest) = rec.get(3..) {
            let sanitized = sanitize_entry(rest, MAX_ACTIVE_FILE_CHARS);
            if !sanitized.is_empty() {
                out.push(sanitized);
            }
        }
        // Under `git status --porcelain -z`, R/C entries emit `<XY> <dest>\0<src>\0`.
        if code.contains('R') || code.contains('C') {
            let _src_ignored = iter.next();
        }
    }
    out
}

/// Derives active file paths directly from live git state (`status --porcelain -z` + HEAD `diff-tree -z`).
/// Returns `available: false` on non-git dirs or git status failure; gracefully ignores unborn HEAD.
pub fn collect_active_files(repo: &Path, limit: usize) -> ActiveFiles {
    if !repo.join(".git").exists() {
        return ActiveFiles {
            available: false,
            files: Vec::new(),
            omitted: 0,
        };
    }
    let rs = repo.to_string_lossy().into_owned();
    let (rc_s, out_s, _) = run_cmd_timeout(
        "git",
        &["-C", &rs, "status", "--porcelain", "-z"],
        3.0,
    );
    if rc_s != 0 {
        return ActiveFiles {
            available: false,
            files: Vec::new(),
            omitted: 0,
        };
    }
    let mut set = std::collections::BTreeSet::new();
    for entry in parse_porcelain_z_entries(&out_s) {
        set.insert(entry);
    }
    // Include files from the most recent commit; `--root` handles single-commit repos.
    // Ignore non-zero exit so unborn repos (no HEAD yet) still report dirty/untracked files.
    let (rc_d, out_d, _) = run_cmd_timeout(
        "git",
        &[
            "-C",
            &rs,
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-r",
            "--root",
            "-z",
            "HEAD",
        ],
        3.0,
    );
    if rc_d == 0 {
        for rec in out_d.split('\0') {
            if rec.is_empty() {
                continue;
            }
            let sanitized = sanitize_entry(rec, MAX_ACTIVE_FILE_CHARS);
            if !sanitized.is_empty() {
                set.insert(sanitized);
            }
        }
    }
    let total = set.len();
    let files: Vec<String> = set.into_iter().take(limit).collect();
    let omitted = total.saturating_sub(files.len());
    ActiveFiles {
        available: true,
        files,
        omitted,
    }
}

/// Reads up to `limit` most recent non-empty dead-end entries from the tail of `path`.
/// Ignores missing files, directories, and symlinks; redacts secrets and caps line length.
pub fn read_dead_ends(path: &Path, limit: usize) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let start = meta.len().saturating_sub(DEAD_ENDS_READ_CAP_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file.take(DEAD_ENDS_READ_CAP_BYTES).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = raw.lines().collect();
    let skip_first = start > 0 && !lines.is_empty();
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for line in lines.iter().skip(usize::from(skip_first)).rev() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || (trimmed.starts_with("<!--") && trimmed.ends_with("-->"))
        {
            continue;
        }
        let body = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .unwrap_or(trimmed)
            .trim();
        let entry = sanitize_entry(body, MAX_DEAD_END_CHARS);
        if entry.is_empty() || !seen.insert(entry.clone()) {
            continue;
        }
        out.push(entry);
        if out.len() >= limit {
            break;
        }
    }
    out.reverse();
    out
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write symlink output path: {}",
            path.display()
        ));
    }
    Ok(())
}

fn collect_git_state(repo: &Path) -> (String, usize) {
    if !repo.join(".git").exists() {
        return ("unknown".to_string(), 0);
    }
    let rs = repo.to_string_lossy().into_owned();
    let (rc_h, out_h, _) = run_cmd_timeout("git", &["-C", &rs, "rev-parse", "--short", "HEAD"], 3.0);
    let head = if rc_h == 0 && !out_h.trim().is_empty() {
        out_h.trim().to_string()
    } else {
        "unknown".to_string()
    };
    let (rc_s, out_s, _) = run_cmd_timeout("git", &["-C", &rs, "status", "--porcelain"], 3.0);
    let dirty = if rc_s == 0 {
        out_s.lines().filter(|l| !l.trim().is_empty()).count()
    } else {
        0
    };
    (head, dirty)
}

fn collect_health_summary(path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(path) else {
        return "unavailable".to_string();
    };
    let Ok(JsonValue::Object(obj)) = json::parse(raw.trim()) else {
        return "invalid_json".to_string();
    };
    let state = obj
        .get("state")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let status = obj
        .get("status")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            let missed = obj
                .get("missed_acks")
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.0);
            let err_empty = obj
                .get("last_error")
                .and_then(JsonValue::as_str)
                .is_none_or(|s| s.is_empty());
            if state == "READY" && missed == 0.0 && err_empty {
                "ok".to_string()
            } else {
                "degraded".to_string()
            }
        });
    let hb = obj
        .get("heartbeat_ms")
        .and_then(JsonValue::as_f64)
        .map_or_else(|| "n/a".to_string(), |v| format!("{}ms", v.round() as i64));
    let p50 = obj
        .get("reply_lag_p50_s")
        .and_then(JsonValue::as_f64)
        .map_or_else(|| "n/a".to_string(), |v| format!("{v:.2}s"));
    let p95 = obj
        .get("reply_lag_p95_s")
        .and_then(JsonValue::as_f64)
        .map_or_else(|| "n/a".to_string(), |v| format!("{v:.2}s"));
    format!("state={state} status={status} hb={hb} lag_p50={p50} lag_p95={p95}")
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn read_last_owner_messages(path: &Path, limit: usize) -> Vec<(String, String, String)> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let len = file.metadata().map_or(0, |m| m.len());
    let start = len.saturating_sub(INBOX_TAIL_BYTES);
    let _ = file.seek(SeekFrom::Start(start));
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&buf);
    let mut parsed = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    let skip_first = start > 0 && !lines.is_empty();
    for line in lines.iter().skip(usize::from(skip_first)).rev() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Ok(JsonValue::Object(obj)) = json::parse(t) else {
            continue;
        };
        let ts_raw = obj
            .get("ts")
            .or_else(|| obj.get("timestamp"))
            .or_else(|| obj.get("created_at"))
            .and_then(|v| match v {
                JsonValue::String(s) => Some(s.clone()),
                JsonValue::Number(n) => Some(format_utc_iso(*n)),
                _ => None,
            })
            .unwrap_or_else(|| "unknown-ts".to_string());
        let author_raw = obj
            .get("author")
            .and_then(JsonValue::as_str)
            .unwrap_or("owner");
        let content_raw = obj
            .get("content")
            .or_else(|| obj.get("text"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let author = collapse_ws(&redact_secrets(author_raw));
        let content = collapse_ws(&redact_secrets(content_raw));
        parsed.push((ts_raw, author, content));
        if parsed.len() >= limit {
            break;
        }
    }
    parsed.reverse();
    parsed
}

struct OpenTask {
    id: String,
    status: String,
    repo: String,
    title: String,
}

fn read_open_tasks(path: &Path) -> (usize, usize, Vec<OpenTask>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (0, 0, Vec::new());
    };
    let mut map: std::collections::BTreeMap<String, (String, String, String)> =
        std::collections::BTreeMap::new();
    for line in raw.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let Ok(JsonValue::Object(obj)) = json::parse(s) else {
            continue;
        };
        let Some(id) = obj.get("id").and_then(JsonValue::as_str).map(str::trim).filter(|v| !v.is_empty()) else {
            continue;
        };
        match obj.get("op").and_then(JsonValue::as_str) {
            Some("add") => {
                let status = obj
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("open")
                    .to_string();
                let repo = obj
                    .get("repo")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let title = collapse_ws(&redact_secrets(
                    obj.get("title").and_then(JsonValue::as_str).unwrap_or(""),
                ));
                map.insert(id.to_string(), (status, repo, title));
            }
            Some("set") => {
                if let Some(rec) = map.get_mut(id) {
                    if let Some(st) = obj.get("status").and_then(JsonValue::as_str)
                        && !st.trim().is_empty()
                    {
                        rec.0 = st.to_string();
                    }
                    if let Some(title) = obj.get("title").and_then(JsonValue::as_str)
                        && !title.trim().is_empty()
                    {
                        rec.2 = collapse_ws(&redact_secrets(title));
                    }
                }
            }
            _ => {}
        }
    }
    let mut open_count = 0usize;
    let mut blocked_count = 0usize;
    let mut items = Vec::new();
    for (id, (status, repo, title)) in map {
        if status == "done" || status == "dropped" {
            continue;
        }
        if status == "blocked_owner" {
            blocked_count += 1;
        } else if status != "review" {
            open_count += 1;
        }
        items.push(OpenTask {
            id,
            status,
            repo,
            title,
        });
    }
    items.sort_by(|a, b| {
        let rank = |st: &str| match st {
            "blocked_owner" => 0,
            "review" => 1,
            "open" => 2,
            "backlog" => 3,
            _ => 4,
        };
        rank(&a.status).cmp(&rank(&b.status)).then_with(|| a.id.cmp(&b.id))
    });
    (open_count, blocked_count, items)
}

fn collect_systemd_summary(run_systemctl: bool) -> (String, Vec<String>) {
    if !run_systemctl {
        return ("skipped (test)".to_string(), Vec::new());
    }
    let (rc, out, _) = run_cmd_timeout(
        "systemctl",
        &[
            "--user",
            "list-units",
            "--type=service,timer",
            "--state=active",
            "--no-legend",
            "--no-pager",
        ],
        5.0,
    );
    if rc != 0 {
        return ("unavailable".to_string(), Vec::new());
    }
    let mut services = 0usize;
    let mut timers = 0usize;
    let mut key_units = Vec::new();
    for line in out.lines() {
        let Some(unit) = line.split_whitespace().next() else {
            continue;
        };
        if unit.ends_with(".service") {
            services += 1;
        } else if unit.ends_with(".timer") {
            timers += 1;
        }
        if unit.starts_with("chief-") || unit.starts_with("pure-") {
            key_units.push(unit.to_string());
        }
    }
    key_units.sort();
    (format!("{services} services, {timers} timers active"), key_units)
}

fn list_docs_files(docs_dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(docs_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

fn truncate_to_bytes(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let marker = "\n[truncated]\n";
    let target = max_bytes.saturating_sub(marker.len());
    let mut end = target.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str(marker);
    s
}

#[allow(clippy::too_many_arguments)]
fn render_snapshot(
    ts_utc: &str,
    conv_id: &str,
    db_bytes: u64,
    sysgen_bytes: u64,
    checkpoint_bytes: u64,
    checkpoint_meta: Option<&str>,
    rotation_gate: &RotationGate,
    git_head: &str,
    git_dirty: usize,
    health: &str,
    active_files: &ActiveFiles,
    dead_ends: &[String],
    messages: &[(String, String, String)],
    open_tasks_count: usize,
    blocked_tasks_count: usize,
    open_tasks: &[OpenTask],
    systemd_summary: &str,
    key_units: &[String],
    docs_dir: &Path,
    docs_files: &[String],
) -> String {
    #[allow(clippy::too_many_arguments)]
    let build = |msg_limit: usize,
                 msg_chars: usize,
                 task_cap: usize,
                 task_chars: usize,
                 file_cap: usize,
                 file_chars: usize,
                 dead_cap: usize,
                 dead_chars: usize,
                 unit_cap: usize,
                 include_docs: bool|
     -> String {
        let mut s = String::new();
        s.push_str("# Chief Handoff Snapshot\n");
        s.push_str(&format!("- generated_utc: {ts_utc}\n"));
        s.push_str(&format!("- pinned_conv_id: {conv_id}\n"));
        s.push_str(&format!("- conv_db_bytes: {}\n", fmt_bytes(db_bytes)));
        s.push_str(&format!(
            "- system_generated_bytes: {}\n",
            fmt_bytes(sysgen_bytes)
        ));
        if let Some(meta) = checkpoint_meta {
            s.push_str(&format!(
                "- latest_checkpoint: {} ({meta})\n",
                fmt_bytes(checkpoint_bytes)
            ));
        } else {
            s.push_str(&format!(
                "- latest_checkpoint: {}\n",
                fmt_bytes(checkpoint_bytes)
            ));
        }
        s.push_str(&format!(
            "- rotation_needed: {} ({})\n",
            rotation_gate.rotation_needed, rotation_gate.reason
        ));
        s.push_str(&format!("- pure_repo: HEAD={git_head} dirty={git_dirty}\n"));
        s.push_str(&format!("- chief_discord: {health}\n\n"));

        let review_tasks_count = open_tasks.iter().filter(|t| t.status == "review").count();
        if review_tasks_count > 0 {
            s.push_str(&format!(
                "## Open Tasks (open={open_tasks_count} review={review_tasks_count} blocked_owner={blocked_tasks_count})\n"
            ));
        } else {
            s.push_str(&format!(
                "## Open Tasks (open={open_tasks_count} blocked_owner={blocked_tasks_count})\n"
            ));
        }
        if open_tasks.is_empty() {
            s.push_str("- (none)\n");
        } else if task_cap > 0 {
            for t in open_tasks.iter().take(task_cap) {
                let preview = truncate_utf8_chars(&t.title, task_chars);
                let scope = if t.repo.is_empty() {
                    "-"
                } else {
                    t.repo.as_str()
                };
                s.push_str(&format!("- [{}] {} ({scope}): {preview}\n", t.status, t.id));
            }
            let extra = open_tasks.len().saturating_sub(task_cap);
            if extra > 0 {
                s.push_str(&format!("- (+{extra} more non-done in tasks.jsonl)\n"));
            }
        } else {
            s.push_str(&format!(
                "- (see tasks.jsonl: {} non-done)\n",
                open_tasks.len()
            ));
        }
        s.push('\n');

        s.push_str("## Active Files (git)\n");
        if !active_files.available {
            s.push_str("- [unavailable]\n");
        } else if active_files.files.is_empty() && active_files.omitted == 0 {
            s.push_str("- (none)\n");
        } else if file_cap > 0 {
            let shown = active_files.files.len().min(file_cap);
            for path in active_files.files.iter().take(shown) {
                s.push_str(&format!("- {}\n", truncate_utf8_chars(path, file_chars)));
            }
            let extra = active_files
                .omitted
                .saturating_add(active_files.files.len().saturating_sub(shown));
            if extra > 0 {
                s.push_str(&format!("- (+{extra} more active files)\n"));
            }
        }
        s.push('\n');

        if !dead_ends.is_empty() && dead_cap > 0 {
            s.push_str("## Dead Ends\n");
            let start = dead_ends.len().saturating_sub(dead_cap);
            for entry in &dead_ends[start..] {
                s.push_str(&format!("- {}\n", truncate_utf8_chars(entry, dead_chars)));
            }
            if start > 0 {
                s.push_str(&format!("- (+{start} older in dead-ends.md)\n"));
            }
            s.push('\n');
        }

        if msg_limit > 0 {
            s.push_str("## Last 5 Owner Messages (redacted)\n");
            if messages.is_empty() {
                s.push_str("- (none)\n");
            } else {
                let start = messages.len().saturating_sub(msg_limit);
                for (ts, author, content) in &messages[start..] {
                    let preview = truncate_utf8_chars(content, msg_chars);
                    let safe_author = truncate_utf8_chars(author, 40);
                    s.push_str(&format!("- [{ts}] {safe_author}: {preview}\n"));
                }
            }
            s.push('\n');
        }

        if unit_cap > 0 {
            s.push_str("## User Systemd\n");
            s.push_str(&format!("- summary: {systemd_summary}\n"));
            if !key_units.is_empty() {
                let shown: Vec<&str> =
                    key_units.iter().take(unit_cap).map(String::as_str).collect();
                let extra = key_units.len().saturating_sub(shown.len());
                if extra > 0 {
                    s.push_str(&format!(
                        "- key_units: {} (+{extra} more)\n",
                        shown.join(", ")
                    ));
                } else {
                    s.push_str(&format!("- key_units: {}\n", shown.join(", ")));
                }
            }
            s.push('\n');
        }

        if include_docs {
            s.push_str("## On-Demand Docs\n");
            s.push_str(&format!("- dir: {}/\n", docs_dir.display()));
            if !docs_files.is_empty() {
                s.push_str(&format!("- files: {}\n", docs_files.join(", ")));
            }
        }
        s
    };

    for (
        msg_limit,
        msg_chars,
        task_cap,
        task_chars,
        file_cap,
        file_chars,
        dead_cap,
        dead_chars,
        unit_cap,
        include_docs,
    ) in [
        (5, 180, 12, 96, 12, 80, 8, 120, 14, true),
        (5, 120, 10, 72, 10, 64, 6, 96, 10, true),
        (3, 90, 8, 56, 8, 56, 5, 80, 6, true),
        (2, 64, 6, 48, 6, 48, 4, 64, 0, false),
        (0, 0, 5, 40, 5, 40, 3, 48, 0, false),
        (0, 0, 3, 32, 3, 32, 2, 36, 0, false),
    ] {
        let candidate = build(
            msg_limit,
            msg_chars,
            task_cap,
            task_chars,
            file_cap,
            file_chars,
            dead_cap,
            dead_chars,
            unit_cap,
            include_docs,
        );
        if candidate.len() <= MAX_SNAPSHOT_BYTES {
            return candidate;
        }
    }
    truncate_to_bytes(build(0, 0, 2, 24, 2, 24, 1, 24, 0, false), MAX_SNAPSHOT_BYTES)
}

pub fn build_rotate_snapshot(opts: &RotateOptions) -> RotateReport {
    let conv_id = resolve_conv_id(opts);
    let agy_dir = opts.home_dir.join(".gemini/antigravity-cli");
    let db_bytes = conv_db_bytes(&agy_dir, &conv_id);
    let brain_dir = agy_dir.join("brain").join(&conv_id);
    let sysgen_bytes = dir_size_bytes(&brain_dir.join(".system_generated"));
    let (checkpoint_bytes, checkpoint_meta) = latest_checkpoint_bytes(&brain_dir);
    let step_count = latest_step_count(&brain_dir);
    let rotation_gate = evaluate_rotation_gate(
        db_bytes,
        step_count,
        opts.max_rotation_db_bytes,
        opts.max_rotation_steps,
    );

    let (git_head, git_dirty) = collect_git_state(&opts.pure_repo);
    let active_files = collect_active_files(&opts.pure_repo, MAX_ACTIVE_FILES);
    let dead_ends = read_dead_ends(&opts.dead_ends_path, MAX_DEAD_ENDS);
    let health = collect_health_summary(&opts.health_path);
    let messages = read_last_owner_messages(&opts.inbox_path, OWNER_MSG_LIMIT);
    let (open_tasks_count, blocked_tasks_count, open_tasks) = read_open_tasks(&opts.tasks_path);
    let (systemd_summary, key_units) = collect_systemd_summary(opts.run_systemctl);
    let docs_files = list_docs_files(&opts.docs_dir);
    let ts_utc = format_utc_iso(opts.now_s);

    let snapshot = render_snapshot(
        &ts_utc,
        &conv_id,
        db_bytes,
        sysgen_bytes,
        checkpoint_bytes,
        checkpoint_meta.as_deref(),
        &rotation_gate,
        &git_head,
        git_dirty,
        &health,
        &active_files,
        &dead_ends,
        &messages,
        open_tasks_count,
        blocked_tasks_count,
        &open_tasks,
        &systemd_summary,
        &key_units,
        &opts.docs_dir,
        &docs_files,
    );
    let snapshot_bytes = snapshot.len();
    RotateReport {
        conv_id,
        db_bytes,
        step_count,
        sysgen_bytes,
        checkpoint_bytes,
        active_files,
        dead_ends,
        rotation_gate,
        snapshot_bytes,
        snapshot,
        written_path: None,
        backup_ran: false,
    }
}

/// Refreshes `opts.out_path` atomically (`0600`) without re-running `chief-context-backup`.
/// Callers MUST ensure mandatory safety backup already succeeded (e.g. inside `execute_auto_compact`).
pub fn write_snapshot_only(opts: &RotateOptions) -> Result<RotateReport, String> {
    ensure_not_symlink(&opts.out_path)?;
    let mut report = build_rotate_snapshot(opts);
    write_atomic_private(&opts.out_path, report.snapshot.as_bytes())
        .map_err(|e| format!("atomic write {} failed: {e:?}", opts.out_path.display()))?;
    report.written_path = Some(opts.out_path.clone());
    Ok(report)
}

pub fn execute_rotate(opts: &RotateOptions) -> Result<RotateReport, String> {
    let mut report = build_rotate_snapshot(opts);
    if !opts.apply {
        return Ok(report);
    }

    ensure_not_symlink(&opts.out_path)?;

    // --apply MUST run chief-context-backup FIRST and abort on failure.
    if !opts.backup_bin.is_file() {
        return Err(format!(
            "backup binary missing: {} (aborting before snapshot write)",
            opts.backup_bin.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&opts.backup_bin)
            .map_err(|e| format!("stat backup binary failed: {e}"))?
            .permissions()
            .mode();
        if mode & 0o111 == 0 {
            return Err(format!(
                "backup binary not executable: {} (aborting before snapshot write)",
                opts.backup_bin.display()
            ));
        }
    }
    let backup_str = opts.backup_bin.to_string_lossy().into_owned();
    let (rc, _, err) = run_cmd_timeout(&backup_str, &[], 180.0);
    if rc != 0 {
        let detail = if err.trim().is_empty() {
            format!("exit code {rc}")
        } else {
            err.trim().chars().take(240).collect()
        };
        return Err(format!(
            "chief-context-backup failed ({detail}); aborting snapshot write"
        ));
    }
    report.backup_ran = true;

    ensure_not_symlink(&opts.out_path)?;
    write_atomic_private(&opts.out_path, report.snapshot.as_bytes())
        .map_err(|e| format!("atomic write {} failed: {e:?}", opts.out_path.display()))?;
    report.written_path = Some(opts.out_path.clone());
    Ok(report)
}

pub fn format_rotate_output(report: &RotateReport, apply: bool) -> String {
    let pct_line = if report.checkpoint_bytes > 0 {
        let diff = report.checkpoint_bytes as i64 - report.snapshot_bytes as i64;
        let pct = (diff as f64 / report.checkpoint_bytes as f64) * 100.0;
        format!("{pct:.1}% reduction ({} -> {} B)", report.checkpoint_bytes, report.snapshot_bytes)
    } else {
        format!("n/a (checkpoint=0 B, snapshot={} B)", report.snapshot_bytes)
    };
    let mode = if apply { "APPLY" } else { "DRY-RUN" };
    let mut out = String::new();
    out.push_str(&format!("ROTATE [{mode}]\n"));
    out.push_str(&format!(
        "  active_checkpoint_bytes: {}\n  step_count: {}\n  rotation_needed: {} ({})\n  snapshot_bytes: {}\n  delta: {pct_line}\n",
        report.checkpoint_bytes,
        report.step_count,
        report.rotation_gate.rotation_needed,
        report.rotation_gate.reason,
        report.snapshot_bytes
    ));
    if apply {
        out.push_str(&format!("  backup_ran: {}\n", report.backup_ran));
        if let Some(p) = &report.written_path {
            out.push_str(&format!("  written: {} (mode 0600)\n", p.display()));
            out.push_str(&format!(
                "  next_step: start a fresh Chief conversation seeded with {} (chief-core.service NOT restarted)\n",
                p.display()
            ));
        }
    } else {
        out.push_str("  side_effects: none (dry-run; no backup, no writes, no restarts)\n");
    }
    out.push_str("--- SNAPSHOT PREVIEW ---\n");
    out.push_str(&report.snapshot);
    if !report.snapshot.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("--- END PREVIEW ---\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static ROT_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = ROT_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = env::temp_dir().join(format!(
            "pure-compact-rot-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn snapshot_bounded_4096_and_redacts_secrets() {
        let root = temp_dir("bound-redact");
        let conv_id = "test-conv-1234";
        let conv_file = root.join(".local/state/assistant/chief-conversation-id");
        fs::create_dir_all(conv_file.parent().unwrap()).unwrap();
        fs::write(&conv_file, format!("{conv_id}\n")).unwrap();

        let agy_dir = root.join(".gemini/antigravity-cli");
        let logs = agy_dir.join("brain").join(conv_id).join(".system_generated/logs");
        fs::create_dir_all(&logs).unwrap();
        fs::create_dir_all(agy_dir.join("conversations")).unwrap();
        fs::write(agy_dir.join("conversations").join(format!("{conv_id}.db")), vec![0u8; 4096]).unwrap();

        // Synthetic checkpoint entry (~12 KB)
        let big_ckpt = "x".repeat(12_000);
        fs::write(
            logs.join("transcript_full.jsonl"),
            format!("{{\"type\":\"CHECKPOINT\",\"step_index\":42,\"created_at\":\"2026-12-28T00:00:00Z\",\"content\":\"{big_ckpt}\"}}\n"),
        )
        .unwrap();

        let inbox = root.join("inbox.jsonl");
        let fake_sk = ["sk-", "ant-", "api03-", "ABCDEF1234567890abcdef1234567890"].concat();
        let fake_aq = ["AQ.", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].concat();
        let giant_pad = "hello world ".repeat(400);
        let mut inbox_body = String::new();
        for i in 0..7 {
            inbox_body.push_str(&format!(
                "{{\"ts\":\"2026-12-28T00:0{i}:00Z\",\"author\":\"syuan\",\"content\":\"msg {i} {fake_sk} {fake_aq} {giant_pad}\"}}\n"
            ));
        }
        fs::write(&inbox, inbox_body).unwrap();

        let health = root.join("health.json");
        fs::write(
            &health,
            "{\"state\":\"READY\",\"heartbeat_ms\":123,\"reply_lag_p50_s\":2.5,\"reply_lag_p95_s\":8.1,\"missed_acks\":0,\"last_error\":\"\"}",
        )
        .unwrap();

        let docs_dir = root.join("docs");
        fs::create_dir_all(&docs_dir).unwrap();
        fs::write(docs_dir.join("OPS-INDEX.local.md"), "# doc\n").unwrap();

        let out_path = root.join("out/handoff-snapshot.md");
        let opts = RotateOptions {
            home_dir: root.clone(),
            pure_repo: root.join("no-repo"),
            inbox_path: inbox,
            health_path: health,
            tasks_path: root.join("missing-tasks.jsonl"),
            dead_ends_path: root.join("missing-dead-ends.md"),
            conv_id_file: conv_file,
            backup_bin: root.join("missing-backup"),
            out_path: out_path.clone(),
            docs_dir,
            max_rotation_db_bytes: DEFAULT_MAX_ROTATION_DB_BYTES,
            max_rotation_steps: DEFAULT_MAX_ROTATION_STEPS,
            apply: false,
            run_systemctl: false,
            now_s: 1_798_000_000.0,
        };

        let report = execute_rotate(&opts).expect("dry-run must succeed even without backup");
        assert!(
            report.snapshot_bytes <= MAX_SNAPSHOT_BYTES,
            "snapshot exceeded 4096 B: {}",
            report.snapshot_bytes
        );
        assert_eq!(report.snapshot.len(), report.snapshot_bytes);
        assert!(report.checkpoint_bytes > 12_000);
        assert!(report.snapshot.contains(conv_id));
        assert!(report.snapshot.contains("state=READY status=ok hb=123ms lag_p50=2.50s lag_p95=8.10s"));
        assert!(report.snapshot.contains("OPS-INDEX.local.md"));
        assert!(!report.snapshot.contains(&fake_sk), "sk- token leaked!");
        assert!(!report.snapshot.contains(&fake_aq), "AQ. token leaked!");
        assert!(!report.backup_ran, "dry-run must not run backup");
        assert!(report.written_path.is_none(), "dry-run must not write file");
        assert!(!out_path.exists(), "dry-run must cause zero file writes");

        // Last 5 messages only (msg 0 and msg 1 dropped, msg 2..6 present)
        assert!(!report.snapshot.contains("msg 0 "));
        assert!(!report.snapshot.contains("msg 1 "));
        assert!(report.snapshot.contains("msg 6 "));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_aborts_on_backup_failure_and_writes_0600_on_success() {
        let root = temp_dir("apply");
        let conv_file = root.join("conv-id");
        fs::write(&conv_file, "conv-apply-1\n").unwrap();
        let out_path = root.join("handoff/snapshot.md");
        let bad_backup = root.join("bad-backup");
        crate::write_exec_script(&bad_backup, "#!/bin/sh\necho fail >&2\nexit 3\n");
        let good_backup = root.join("good-backup");
        crate::write_exec_script(&good_backup, "#!/bin/sh\nexit 0\n");

        let make = |backup_bin: PathBuf| RotateOptions {
            home_dir: root.clone(),
            pure_repo: root.join("no-repo"),
            inbox_path: root.join("missing-inbox.jsonl"),
            health_path: root.join("missing-health.json"),
            tasks_path: root.join("missing-tasks.jsonl"),
            dead_ends_path: root.join("missing-dead-ends.md"),
            conv_id_file: conv_file.clone(),
            backup_bin,
            out_path: out_path.clone(),
            docs_dir: root.join("missing-docs"),
            max_rotation_db_bytes: DEFAULT_MAX_ROTATION_DB_BYTES,
            max_rotation_steps: DEFAULT_MAX_ROTATION_STEPS,
            apply: true,
            run_systemctl: false,
            now_s: 1_798_000_000.0,
        };

        let err = execute_rotate(&make(bad_backup)).unwrap_err();
        assert!(err.contains("backup failed"), "unexpected error: {err}");
        assert!(!out_path.exists(), "snapshot must not be written on backup failure");

        let ok = execute_rotate(&make(good_backup)).expect("apply must succeed when backup passes");
        assert!(ok.backup_ran);
        assert_eq!(ok.written_path.as_deref(), Some(out_path.as_path()));
        assert!(out_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "snapshot file must be 0600");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_includes_non_done_tasks_only_and_redacts_titles() {
        let root = temp_dir("tasks");
        let conv_file = root.join("conv-id");
        fs::write(&conv_file, "conv-tasks-1\n").unwrap();
        let fake_sk = ["sk-", "ant-", "api03-", "ZYXWVU9876543210zyxwvu9876543210"].concat();
        let tasks = root.join("tasks.jsonl");
        let body = format!(
            concat!(
                "{{\"op\":\"add\",\"id\":\"t-open\",\"status\":\"open\",\"repo\":\"pure\",\"title\":\"Fix timeout {sk}\"}}\n",
                "{{\"op\":\"add\",\"id\":\"t-block\",\"status\":\"blocked_owner\",\"repo\":\"app\",\"title\":\"Approve budget\"}}\n",
                "{{\"op\":\"add\",\"id\":\"t-done\",\"status\":\"open\",\"repo\":\"pure\",\"title\":\"Already finished\"}}\n",
                "{{\"op\":\"set\",\"id\":\"t-done\",\"status\":\"done\",\"evidence\":\"commit abc\"}}\n",
                "{{\"op\":\"add\",\"id\":\"t-drop\",\"status\":\"open\",\"repo\":\"pure\",\"title\":\"Cancelled\"}}\n",
                "{{\"op\":\"set\",\"id\":\"t-drop\",\"status\":\"dropped\",\"evidence\":\"superseded\"}}\n",
            ),
            sk = fake_sk
        );
        fs::write(&tasks, body).unwrap();
        let out_path = root.join("handoff-snapshot.md");
        let opts = RotateOptions {
            home_dir: root.clone(),
            pure_repo: root.join("no-repo"),
            inbox_path: root.join("missing-inbox.jsonl"),
            health_path: root.join("missing-health.json"),
            tasks_path: tasks,
            dead_ends_path: root.join("missing-dead-ends.md"),
            conv_id_file: conv_file,
            backup_bin: root.join("missing-backup"),
            out_path: out_path.clone(),
            docs_dir: root.join("missing-docs"),
            max_rotation_db_bytes: DEFAULT_MAX_ROTATION_DB_BYTES,
            max_rotation_steps: DEFAULT_MAX_ROTATION_STEPS,
            apply: false,
            run_systemctl: false,
            now_s: 1_798_000_000.0,
        };
        let rep = write_snapshot_only(&opts).expect("write_snapshot_only must succeed");
        assert!(rep.snapshot_bytes <= MAX_SNAPSHOT_BYTES);
        assert!(rep.snapshot.contains("open=1 blocked_owner=1"));
        assert!(rep.snapshot.contains("[blocked_owner] t-block (app): Approve budget"));
        assert!(rep.snapshot.contains("[open] t-open (pure): Fix timeout"));
        assert!(!rep.snapshot.contains("t-done"));
        assert!(!rep.snapshot.contains("t-drop"));
        assert!(!rep.snapshot.contains(&fake_sk));
        assert!(out_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn render_snapshot_shows_omitted_count_when_files_empty_and_omitted_nonzero() {
        let gate = evaluate_rotation_gate(0, 0, DEFAULT_MAX_ROTATION_DB_BYTES, DEFAULT_MAX_ROTATION_STEPS);
        let active = ActiveFiles {
            available: true,
            files: Vec::new(),
            omitted: 3,
        };
        let rendered = render_snapshot(
            "2026-12-29T00:00:00Z",
            "conv-omitted-1",
            0,
            0,
            0,
            None,
            &gate,
            "abc1234",
            0,
            "ok",
            &active,
            &[],
            &[],
            0,
            0,
            &[],
            "skipped (test)",
            &[],
            Path::new("/tmp/missing-docs"),
            &[],
        );
        assert!(rendered.contains("(+3 more active files)"), "rendered={rendered}");
        assert!(
            !rendered.contains("## Active Files (git)\n- (none)"),
            "must not render (none) when omitted > 0: {rendered}"
        );
    }
}
