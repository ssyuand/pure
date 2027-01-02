//! Event-driven task dispatcher (`pure-task-dispatcher`) sharing `pure-fsm` directly.
//!
//! - Fails closed on symlink, FIFO/non-regular, corrupt, or truncated ledgers and corrupt state files.
//! - Runs bounded level-triggered 3-pass `(mtime, size, ino)` rescan under `<state>.lock`.
//! - Emits deduped `TASK_READY` and `TASK_LEASE_EXPIRED` events under `<events>.lock` (mode `0600`).
//! - Optionally arms/disarms a one-shot transient `systemd-run --user` wakeup timer clamped to `[1, 86400]s`
//!   with `--expand-environment=no` for custom paths.

use crate::format::{iso_utc_from_epoch, push_opt_u64_json};
use crate::ledger::{default_ledger_path, now_epoch_utc};
use crate::storage::{
    FileStatKey, LedgerLock, append_blob_unlocked, create_canonical_temp_dir,
    ensure_regular_or_absent, read_bytes_strict, stat_regular_key, write_atomic_0600,
};
use pure_common::cmd::run_cmd_timeout;
use pure_common::fs::home_dir;
use pure_common::json::{JsonValue, parse_strict, push_json_str};
use pure_fsm::redact_secrets;
use pure_fsm::task_fsm::{
    DerivedState, MAX_LEDGER_BYTES, TaskRecord, TaskState, normalize_repo,
    pick_next_ready_filtered, replay_jsonl_bytes,
};
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAX_TITLE_LEN: usize = 160;
pub const MAX_RESCAN_PASSES: usize = 3;
pub const DEFAULT_WAKEUP_UNIT: &str = "pure-task-dispatcher";
pub const CUSTOM_WAKEUP_PREFIX: &str = "pure-task-wakeup";
pub const WAKEUP_MIN_S: u64 = 1;
pub const WAKEUP_MAX_S: u64 = 86_400;
pub const EVENT_SOURCE: &str = "pure-task-dispatcher";
const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;

static WAKEUP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn default_events_path() -> PathBuf {
    home_dir().join(".local/state/tmux-ai/chief-events.jsonl")
}

pub fn default_state_path() -> PathBuf {
    home_dir().join(".local/state/chief/task-dispatcher-state.json")
}

/// Validates a systemd unit name (`^[A-Za-z0-9_][A-Za-z0-9._:@-]{0,119}$`).
pub fn is_safe_unit_name(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.is_empty() || b.len() > 120 {
        return false;
    }
    if !(b[0].is_ascii_alphanumeric() || b[0] == b'_') {
        return false;
    }
    b[1..].iter().all(|&ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'_' | b':' | b'@' | b'-')
    })
}

fn is_stripped_ctrl(c: char) -> bool {
    let u = c as u32;
    u <= 0x08 || u == 0x0b || u == 0x0c || (0x0e..=0x1f).contains(&u) || (0x7f..=0x9f).contains(&u)
}

fn collapse_and_truncate(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars + 16));
    let mut in_ws = false;
    for ch in raw.chars() {
        if is_stripped_ctrl(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    let trimmed = out.trim_end();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut trunc: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
        trunc.push_str("...");
        trunc
    }
}

pub fn sanitize_text(raw: &str) -> String {
    let red = redact_secrets(raw);
    collapse_and_truncate(&red, MAX_TITLE_LEN)
}

fn lowercase_preserving_redacted_markers(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"[REDACTED") {
            let mut j = i + b"[REDACTED".len();
            while j < bytes.len()
                && (bytes[j].is_ascii_uppercase() || bytes[j] == b'_' || bytes[j] == b':')
            {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' {
                out.push_str(&input[i..=j]);
                i = j + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        for lc in ch.to_lowercase() {
            out.push(lc);
        }
        i += ch.len_utf8();
    }
    out
}

pub fn sanitize_repo(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "_default".to_string();
    }
    let red = redact_secrets(trimmed);
    let collapsed = collapse_and_truncate(&red, MAX_TITLE_LEN * 2);
    if collapsed.is_empty() {
        return "_default".to_string();
    }
    let norm = lowercase_preserving_redacted_markers(&collapsed);
    if norm.chars().count() <= MAX_TITLE_LEN {
        norm
    } else {
        let mut trunc: String = norm.chars().take(MAX_TITLE_LEN - 3).collect();
        trunc.push_str("...");
        trunc
    }
}

pub fn lexical_abspath(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn is_default_paths(ledger: &Path, events: &Path, state: &Path) -> bool {
    lexical_abspath(ledger) == lexical_abspath(&default_ledger_path())
        && lexical_abspath(events) == lexical_abspath(&default_events_path())
        && lexical_abspath(state) == lexical_abspath(&default_state_path())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedEntry {
    pub task_id: String,
    pub backlog_count: usize,
    pub ts: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatcherState {
    pub last_emitted: BTreeMap<String, EmittedEntry>,
    pub last_lease_expired: BTreeMap<String, u64>,
    pub wakeup_unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchEvent {
    TaskReady {
        event_id: String,
        epoch: u64,
        ts: String,
        repo: String,
        task_id: String,
        title: String,
        backlog_count: usize,
        priority: String,
        attempts: u32,
        ready_count: usize,
        why: Option<String>,
    },
    TaskLeaseExpired {
        event_id: String,
        epoch: u64,
        ts: String,
        repo: String,
        task_id: String,
        title: String,
        lease_until: u64,
        attempts: u32,
        owner: Option<String>,
    },
}

impl DispatchEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            DispatchEvent::TaskReady { .. } => "TASK_READY",
            DispatchEvent::TaskLeaseExpired { .. } => "TASK_LEASE_EXPIRED",
        }
    }

    pub fn to_json_compact(&self) -> String {
        let mut out = String::with_capacity(256);
        match self {
            DispatchEvent::TaskReady {
                event_id,
                epoch,
                ts,
                repo,
                task_id,
                title,
                backlog_count,
                priority,
                attempts,
                ready_count,
                why,
            } => {
                out.push_str("{\"event\":\"TASK_READY\",\"event_id\":");
                push_json_str(&mut out, event_id);
                let _ = write!(out, ",\"epoch\":{epoch},\"ts\":");
                push_json_str(&mut out, ts);
                out.push_str(",\"source\":");
                push_json_str(&mut out, EVENT_SOURCE);
                out.push_str(",\"repo\":");
                push_json_str(&mut out, repo);
                out.push_str(",\"task_id\":");
                push_json_str(&mut out, task_id);
                out.push_str(",\"title\":");
                push_json_str(&mut out, title);
                let _ = write!(out, ",\"backlog_count\":{backlog_count},\"priority\":");
                push_json_str(&mut out, priority);
                let _ = write!(out, ",\"attempts\":{attempts},\"ready_count\":{ready_count}");
                if let Some(w) = why {
                    out.push_str(",\"why\":");
                    push_json_str(&mut out, w);
                }
                out.push('}');
            }
            DispatchEvent::TaskLeaseExpired {
                event_id,
                epoch,
                ts,
                repo,
                task_id,
                title,
                lease_until,
                attempts,
                owner,
            } => {
                out.push_str("{\"event\":\"TASK_LEASE_EXPIRED\",\"event_id\":");
                push_json_str(&mut out, event_id);
                let _ = write!(out, ",\"epoch\":{epoch},\"ts\":");
                push_json_str(&mut out, ts);
                out.push_str(",\"source\":");
                push_json_str(&mut out, EVENT_SOURCE);
                out.push_str(",\"repo\":");
                push_json_str(&mut out, repo);
                out.push_str(",\"task_id\":");
                push_json_str(&mut out, task_id);
                out.push_str(",\"title\":");
                push_json_str(&mut out, title);
                let _ = write!(out, ",\"lease_until\":{lease_until},\"attempts\":{attempts}");
                if let Some(o) = owner {
                    out.push_str(",\"owner\":");
                    push_json_str(&mut out, o);
                }
                out.push('}');
            }
        }
        out
    }

    pub fn format_plain_line(&self, dry_run: bool) -> String {
        let tag = if dry_run { "DRY_RUN" } else { "EMITTED" };
        match self {
            DispatchEvent::TaskReady {
                repo,
                task_id,
                priority,
                backlog_count,
                ..
            } => format!(
                "{tag} TASK_READY repo={repo} task_id={task_id} priority={priority} backlog={backlog_count}"
            ),
            DispatchEvent::TaskLeaseExpired { repo, task_id, .. } => {
                format!("{tag} TASK_LEASE_EXPIRED repo={repo} task_id={task_id}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchSummary {
    pub ok: bool,
    pub dry_run: bool,
    pub ledger_exists: bool,
    pub emitted_count: usize,
    pub candidates: Vec<DispatchEvent>,
    pub wakeup_at: Option<u64>,
    pub wakeup_delay_s: Option<u64>,
    pub wakeup_armed: bool,
    pub wakeup_disarmed: bool,
    pub passes: usize,
    pub rescan_truncated: bool,
}

impl DispatchSummary {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256 + self.candidates.len() * 200);
        let _ = write!(
            out,
            "{{\"ok\":{},\"dry_run\":{},\"ledger_exists\":{},\"emitted_count\":{},\"candidates\":[",
            if self.ok { "true" } else { "false" },
            if self.dry_run { "true" } else { "false" },
            if self.ledger_exists { "true" } else { "false" },
            self.emitted_count
        );
        for (i, ev) in self.candidates.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&ev.to_json_compact());
        }
        out.push_str("],\"wakeup_at\":");
        push_opt_u64_json(&mut out, self.wakeup_at);
        out.push_str(",\"wakeup_delay_s\":");
        push_opt_u64_json(&mut out, self.wakeup_delay_s);
        let _ = writeln!(
            out,
            ",\"wakeup_armed\":{},\"wakeup_disarmed\":{},\"passes\":{},\"rescan_truncated\":{}}}",
            if self.wakeup_armed { "true" } else { "false" },
            if self.wakeup_disarmed { "true" } else { "false" },
            self.passes,
            if self.rescan_truncated { "true" } else { "false" }
        );
        out
    }

    pub fn format_plain(&self) -> String {
        let mut out = String::new();
        for ev in &self.candidates {
            out.push_str(&ev.format_plain_line(self.dry_run));
            out.push('\n');
        }
        out
    }
}

pub fn read_state(state_path: &Path) -> Result<DispatcherState, String> {
    let raw = match read_bytes_strict(state_path, MAX_STATE_BYTES, "state") {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(DispatcherState::default()),
        Err(e) => return Err(e.to_string()),
    };
    let text = std::str::from_utf8(&raw).map_err(|e| {
        format!(
            "corrupted state file (invalid UTF-8): {}: {e}",
            state_path.display()
        )
    })?;
    if text.trim().is_empty() {
        return Err(format!("corrupted state file (empty): {}", state_path.display()));
    }
    let val = parse_strict(text).map_err(|e| {
        format!(
            "corrupted state file (invalid JSON): {}: {e}",
            state_path.display()
        )
    })?;
    let root = val.as_object().ok_or_else(|| {
        format!(
            "corrupted state file (missing object root): {}",
            state_path.display()
        )
    })?;
    let le_obj = root
        .get("last_emitted")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            format!(
                "corrupted state file (missing object 'last_emitted'): {}",
                state_path.display()
            )
        })?;

    let mut last_emitted = BTreeMap::new();
    for (repo, entry_val) in le_obj {
        let entry = entry_val.as_object().ok_or_else(|| {
            format!(
                "corrupted state file (invalid last_emitted entry): {}",
                state_path.display()
            )
        })?;
        let task_id = entry
            .get("task_id")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "corrupted state file (invalid task_id for repo '{repo}'): {}",
                    state_path.display()
                )
            })?;
        let backlog_count = entry
            .get("backlog_count")
            .and_then(JsonValue::as_u64_exact)
            .unwrap_or(0) as usize;
        let ts = entry
            .get("ts")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        last_emitted.insert(
            repo.clone(),
            EmittedEntry {
                task_id: task_id.to_string(),
                backlog_count,
                ts,
            },
        );
    }

    let mut last_lease_expired = BTreeMap::new();
    if let Some(raw_leases) = root.get("last_lease_expired")
        && !matches!(raw_leases, JsonValue::Null)
    {
        let lobj = raw_leases.as_object().ok_or_else(|| {
            format!(
                "corrupted state file (invalid last_lease_expired): {}",
                state_path.display()
            )
        })?;
        for (tid, lv) in lobj {
            if tid.trim().is_empty() {
                return Err(format!(
                    "corrupted state file (invalid lease expiry entry): {}",
                    state_path.display()
                ));
            }
            let lu = lv.as_u64_exact().ok_or_else(|| {
                format!(
                    "corrupted state file (invalid lease expiry entry): {}",
                    state_path.display()
                )
            })?;
            last_lease_expired.insert(tid.clone(), lu);
        }
    }

    let mut wakeup_unit = None;
    if let Some(raw_u) = root.get("wakeup_unit")
        && !matches!(raw_u, JsonValue::Null)
    {
        let u = raw_u.as_str().ok_or_else(|| {
            format!(
                "corrupted state file (invalid wakeup_unit): {}",
                state_path.display()
            )
        })?;
        if !is_safe_unit_name(u) {
            return Err(format!(
                "corrupted state file (invalid wakeup_unit): {}",
                state_path.display()
            ));
        }
        wakeup_unit = Some(u.to_string());
    }

    Ok(DispatcherState {
        last_emitted,
        last_lease_expired,
        wakeup_unit,
    })
}

pub fn write_state_atomic(state_path: &Path, state: &DispatcherState) -> Result<(), String> {
    let mut out = String::with_capacity(256);
    out.push_str("{\n  \"last_emitted\": {");
    if !state.last_emitted.is_empty() {
        out.push('\n');
        for (i, (repo, entry)) in state.last_emitted.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    ");
            push_json_str(&mut out, repo);
            let _ = write!(
                out,
                ": {{\n      \"backlog_count\": {},\n      \"task_id\": ",
                entry.backlog_count
            );
            push_json_str(&mut out, &entry.task_id);
            out.push_str(",\n      \"ts\": ");
            push_json_str(&mut out, &entry.ts);
            out.push_str("\n    }");
        }
        out.push_str("\n  ");
    }
    out.push('}');
    if !state.last_lease_expired.is_empty() {
        out.push_str(",\n  \"last_lease_expired\": {\n");
        for (i, (tid, lu)) in state.last_lease_expired.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    ");
            push_json_str(&mut out, tid);
            let _ = write!(out, ": {lu}");
        }
        out.push_str("\n  }");
    }
    if let Some(ref unit) = state.wakeup_unit {
        out.push_str(",\n  \"wakeup_unit\": ");
        push_json_str(&mut out, unit);
    }
    out.push_str(",\n  \"version\": 1\n}\n");
    write_atomic_0600(state_path, out.as_bytes(), "state", false).map_err(|e| e.to_string())
}

fn append_events_locked(events_path: &Path, events: &[DispatchEvent]) -> Result<(), String> {
    if events.is_empty() {
        return Ok(());
    }
    let _lock = LedgerLock::acquire(events_path, "events").map_err(|e| e.to_string())?;
    let mut blob = Vec::with_capacity(events.len() * 200);
    for ev in events {
        blob.extend_from_slice(ev.to_json_compact().as_bytes());
        blob.push(b'\n');
    }
    append_blob_unlocked(events_path, &blob, "events").map_err(|e| e.to_string())
}

fn read_ledger_fsm(ledger_path: &Path, now_epoch: u64) -> Result<Option<BTreeMap<String, TaskRecord>>, String> {
    if stat_regular_key(ledger_path, "ledger")
        .map_err(|e| e.to_string())?
        .is_none()
    {
        return Ok(None);
    }
    let Some(raw) =
        read_bytes_strict(ledger_path, MAX_LEDGER_BYTES as usize, "ledger").map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let (tasks, rep) = replay_jsonl_bytes(&raw, now_epoch);
    if !rep.errors.is_empty() {
        return Err(format!(
            "corrupt ledger ({} issue(s)): {}",
            rep.errors.len(),
            rep.errors[0]
        ));
    }
    Ok(Some(tasks))
}

fn compute_next_wakeup(tasks: &BTreeMap<String, TaskRecord>, now_epoch: u64) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    for rec in tasks.values() {
        let cand = match rec.status {
            TaskState::Backlog if !rec.retry_after_invalid => {
                rec.retry_after.filter(|&ra| ra > now_epoch)
            }
            TaskState::Open if !rec.lease_invalid => rec.lease_until.filter(|&lu| lu > now_epoch),
            _ => None,
        };
        if let Some(t) = cand {
            earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
        }
    }
    earliest
}

pub fn build_wakeup_cmd(
    delay_s: u64,
    ledger_path: &Path,
    events_path: &Path,
    state_path: &Path,
    unit_name: Option<&str>,
    self_exe: Option<&Path>,
) -> Vec<String> {
    let clamped = delay_s.clamp(WAKEUP_MIN_S, WAKEUP_MAX_S);
    let ledger_abs = lexical_abspath(ledger_path);
    let events_abs = lexical_abspath(events_path);
    let state_abs = lexical_abspath(state_path);
    if is_default_paths(&ledger_abs, &events_abs, &state_abs) {
        let unit = unit_name.unwrap_or(DEFAULT_WAKEUP_UNIT);
        return vec![
            "systemd-run".to_string(),
            "--user".to_string(),
            "--collect".to_string(),
            format!("--unit={unit}"),
            format!("--on-active={clamped}s"),
            "--timer-property=AccuracySec=1s".to_string(),
        ];
    }
    let unit = match unit_name {
        Some(u) => u.to_string(),
        None => generate_custom_unit_name(),
    };
    let exe_str = self_exe
        .map(Path::to_path_buf)
        .or_else(|| env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("pure-task-dispatcher"))
        .display()
        .to_string();
    vec![
        "systemd-run".to_string(),
        "--user".to_string(),
        "--collect".to_string(),
        "--expand-environment=no".to_string(),
        format!("--unit={unit}"),
        format!("--on-active={clamped}s"),
        "--timer-property=AccuracySec=1s".to_string(),
        exe_str,
        "--ledger".to_string(),
        ledger_abs.display().to_string(),
        "--events".to_string(),
        events_abs.display().to_string(),
        "--state".to_string(),
        state_abs.display().to_string(),
        "--arm-wakeup".to_string(),
    ]
}

fn generate_custom_unit_name() -> String {
    let pid = std::process::id();
    let seq = WAKEUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos()) as u64;
    format!(
        "{CUSTOM_WAKEUP_PREFIX}-{pid}-{:08x}",
        (nanos ^ seq.rotate_left(17)) & 0xFFFF_FFFF
    )
}

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(5);
const WAKEUP_CMD_TIMEOUT: Duration = Duration::from_secs(10);

fn stop_timer_quiet(unit_timer: &str) -> bool {
    let stopped = match run_cmd_timeout(
        "systemctl",
        &["--user", "stop", unit_timer],
        None,
        SYSTEMCTL_TIMEOUT,
    ) {
        Ok(out) if !out.timed_out && out.code == 0 => true,
        Ok(out) if out.timed_out => {
            eprintln!("warning: stopping timer {unit_timer} timed out after 5s");
            false
        }
        Ok(_) => false,
        Err(e) => {
            eprintln!(
                "warning: failed to stop timer {unit_timer}: {}",
                sanitize_text(&e.to_string())
            );
            false
        }
    };
    let _ = run_cmd_timeout(
        "systemctl",
        &["--user", "reset-failed", unit_timer],
        None,
        SYSTEMCTL_TIMEOUT,
    );
    stopped
}

fn default_wakeup_runner(cmd: &[String]) -> bool {
    let Some((prog, args)) = cmd.split_first() else {
        return false;
    };
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match run_cmd_timeout(prog, &arg_refs, None, WAKEUP_CMD_TIMEOUT) {
        Ok(out) if !out.timed_out && out.code == 0 => true,
        Ok(out) if out.timed_out => {
            eprintln!("warning: wakeup command timed out after 10s");
            false
        }
        Ok(out) => {
            let detail = String::from_utf8_lossy(if !out.stderr.is_empty() {
                &out.stderr
            } else {
                &out.stdout
            });
            let clean = sanitize_text(detail.trim());
            let suffix = if clean.is_empty() {
                String::new()
            } else {
                format!(": {clean}")
            };
            eprintln!("warning: wakeup command exited {}{suffix}", out.code);
            false
        }
        Err(e) => {
            eprintln!(
                "warning: wakeup command failed: {}",
                sanitize_text(&e.to_string())
            );
            false
        }
    }
}

struct PlanOutcome {
    emitted: Vec<DispatchEvent>,
    next_last: BTreeMap<String, EmittedEntry>,
    next_leases: BTreeMap<String, u64>,
    wakeup_at: Option<u64>,
}

fn plan_dispatch(
    tasks: &BTreeMap<String, TaskRecord>,
    prev_state: &DispatcherState,
    epoch: u64,
) -> PlanOutcome {
    let ts_iso = iso_utc_from_epoch(epoch);
    let overall = pick_next_ready_filtered(tasks, epoch, None);

    let mut by_repo: BTreeMap<String, Vec<&TaskRecord>> = BTreeMap::new();
    for rec in tasks.values() {
        by_repo
            .entry(normalize_repo(&rec.repo))
            .or_default()
            .push(rec);
    }

    let mut emitted = Vec::new();
    let mut next_last = BTreeMap::new();

    for (norm_repo, repo_tasks) in &by_repo {
        let backlog_tasks: Vec<&TaskRecord> = repo_tasks
            .iter()
            .copied()
            .filter(|r| r.status == TaskState::Backlog)
            .collect();
        let backlog_count = backlog_tasks.len();
        let ready_count = backlog_tasks
            .iter()
            .filter(|r| overall.derived.get(&r.id) == Some(&DerivedState::Ready))
            .count();

        let dec = pick_next_ready_filtered(tasks, epoch, Some(norm_repo));
        let Some(task_id) = dec.next_ready else {
            // WIP-locked, no backlog, or all blocked: clear dedup to re-arm cleanly.
            continue;
        };

        let chosen = &tasks[&task_id];
        let safe_repo = sanitize_repo(&chosen.repo);
        if let Some(prev) = prev_state.last_emitted.get(&safe_repo)
            && prev.task_id == task_id
        {
            next_last.insert(safe_repo, prev.clone());
            continue;
        }

        let why_clean = sanitize_text(&chosen.why);
        emitted.push(DispatchEvent::TaskReady {
            event_id: format!("task-ready:{safe_repo}:{task_id}:{backlog_count}:{epoch}"),
            epoch,
            ts: ts_iso.clone(),
            repo: safe_repo.clone(),
            task_id: task_id.clone(),
            title: sanitize_text(&chosen.title),
            backlog_count,
            priority: chosen.priority.as_str().to_string(),
            attempts: chosen.attempts,
            ready_count,
            why: if why_clean.is_empty() {
                None
            } else {
                Some(why_clean)
            },
        });
        next_last.insert(
            safe_repo,
            EmittedEntry {
                task_id,
                backlog_count,
                ts: ts_iso.clone(),
            },
        );
    }

    let mut next_leases = BTreeMap::new();
    for (tid, rec) in tasks {
        if rec.status != TaskState::Open || rec.lease_invalid {
            continue;
        }
        let Some(lu) = rec.lease_until else {
            continue;
        };
        if epoch < lu {
            continue;
        }
        next_leases.insert(tid.clone(), lu);
        if prev_state.last_lease_expired.get(tid) == Some(&lu) {
            continue;
        }
        let safe_repo = sanitize_repo(&rec.repo);
        let owner_clean = rec
            .owner
            .as_deref()
            .map(sanitize_text)
            .filter(|s| !s.is_empty());
        emitted.push(DispatchEvent::TaskLeaseExpired {
            event_id: format!("task-lease-expired:{safe_repo}:{tid}:{lu}:{epoch}"),
            epoch,
            ts: ts_iso.clone(),
            repo: safe_repo,
            task_id: tid.clone(),
            title: sanitize_text(&rec.title),
            lease_until: lu,
            attempts: rec.attempts,
            owner: owner_clean,
        });
    }

    let wakeup_at = compute_next_wakeup(tasks, epoch);
    PlanOutcome {
        emitted,
        next_last,
        next_leases,
        wakeup_at,
    }
}

fn persist_wakeup_unit(state_path: &Path, unit: Option<String>) -> Result<(), String> {
    let _lock = LedgerLock::acquire(state_path, "state").map_err(|e| e.to_string())?;
    let mut state = read_state(state_path)?;
    if state.wakeup_unit != unit {
        state.wakeup_unit = unit;
        write_state_atomic(state_path, &state)?;
    }
    Ok(())
}

type StatProbe<'a> = &'a mut dyn FnMut(&Path) -> Result<Option<FileStatKey>, String>;
type WakeupRunner<'a> = &'a mut dyn FnMut(&[String]) -> bool;
type WakeupDisarmer<'a> = &'a mut dyn FnMut(&str) -> bool;

#[derive(Default)]
pub struct DispatchHooks<'a> {
    pub stat_fn: Option<StatProbe<'a>>,
    pub wakeup_runner: Option<WakeupRunner<'a>>,
    pub wakeup_disarmer: Option<WakeupDisarmer<'a>>,
    pub self_exe: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct DispatchConfig {
    pub ledger_path: PathBuf,
    pub events_path: PathBuf,
    pub state_path: PathBuf,
    pub dry_run: bool,
    pub now_epoch: Option<u64>,
    pub arm_wakeup: bool,
}

pub fn dispatch(
    cfg: &DispatchConfig,
    hooks: &mut DispatchHooks<'_>,
) -> Result<DispatchSummary, String> {
    ensure_regular_or_absent(&cfg.ledger_path, "ledger").map_err(|e| e.to_string())?;
    ensure_regular_or_absent(&cfg.events_path, "events").map_err(|e| e.to_string())?;
    ensure_regular_or_absent(&cfg.state_path, "state").map_err(|e| e.to_string())?;

    let epoch = cfg.now_epoch.unwrap_or_else(now_epoch_utc);
    let is_default = is_default_paths(&cfg.ledger_path, &cfg.events_path, &cfg.state_path);

    if cfg.dry_run {
        let Some(tasks) = read_ledger_fsm(&cfg.ledger_path, epoch)? else {
            return Ok(DispatchSummary {
                ok: true,
                dry_run: true,
                ledger_exists: false,
                emitted_count: 0,
                candidates: Vec::new(),
                wakeup_at: None,
                wakeup_delay_s: None,
                wakeup_armed: false,
                wakeup_disarmed: false,
                passes: 1,
                rescan_truncated: false,
            });
        };
        let prev_state = read_state(&cfg.state_path)?;
        let plan = plan_dispatch(&tasks, &prev_state, epoch);
        let wakeup_delay_s = plan
            .wakeup_at
            .filter(|&w| w > epoch)
            .map(|w| (w - epoch).clamp(WAKEUP_MIN_S, WAKEUP_MAX_S));
        return Ok(DispatchSummary {
            ok: true,
            dry_run: true,
            ledger_exists: true,
            emitted_count: plan.emitted.len(),
            candidates: plan.emitted,
            wakeup_at: plan.wakeup_at,
            wakeup_delay_s,
            wakeup_armed: false,
            wakeup_disarmed: false,
            passes: 1,
            rescan_truncated: false,
        });
    }

    // Fail closed on missing/corrupt/symlink/FIFO ledger BEFORE creating state lock.
    if read_ledger_fsm(&cfg.ledger_path, epoch)?.is_none() {
        return Ok(DispatchSummary {
            ok: true,
            dry_run: false,
            ledger_exists: false,
            emitted_count: 0,
            candidates: Vec::new(),
            wakeup_at: None,
            wakeup_delay_s: None,
            wakeup_armed: false,
            wakeup_disarmed: false,
            passes: 1,
            rescan_truncated: false,
        });
    }

    let mut all_emitted = Vec::new();
    let mut wakeup_at = None;
    let mut passes = 0usize;
    let mut rescan_truncated = false;
    let prev_wakeup_unit: Option<String>;

    {
        let _state_lock =
            LedgerLock::acquire(&cfg.state_path, "state").map_err(|e| e.to_string())?;
        let mut cur_state = read_state(&cfg.state_path)?;
        prev_wakeup_unit = cur_state.wakeup_unit.clone();

        for pass_idx in 1..=MAX_RESCAN_PASSES {
            passes = pass_idx;
            let st_before = match hooks.stat_fn.as_mut() {
                Some(f) => f(&cfg.ledger_path)?,
                None => stat_regular_key(&cfg.ledger_path, "ledger").map_err(|e| e.to_string())?,
            };
            if st_before.is_none() {
                if pass_idx == 1 {
                    return Ok(DispatchSummary {
                        ok: true,
                        dry_run: false,
                        ledger_exists: false,
                        emitted_count: 0,
                        candidates: Vec::new(),
                        wakeup_at: None,
                        wakeup_delay_s: None,
                        wakeup_armed: false,
                        wakeup_disarmed: false,
                        passes,
                        rescan_truncated: false,
                    });
                }
                break;
            }
            let Some(tasks) = read_ledger_fsm(&cfg.ledger_path, epoch)? else {
                break;
            };
            let plan = plan_dispatch(&tasks, &cur_state, epoch);
            wakeup_at = plan.wakeup_at;
            if !plan.emitted.is_empty() {
                append_events_locked(&cfg.events_path, &plan.emitted)?;
                all_emitted.extend(plan.emitted);
            }
            if plan.next_last != cur_state.last_emitted
                || plan.next_leases != cur_state.last_lease_expired
            {
                cur_state.last_emitted = plan.next_last;
                cur_state.last_lease_expired = plan.next_leases;
                write_state_atomic(&cfg.state_path, &cur_state)?;
            }
            let st_after = match hooks.stat_fn.as_mut() {
                Some(f) => f(&cfg.ledger_path)?,
                None => stat_regular_key(&cfg.ledger_path, "ledger").map_err(|e| e.to_string())?,
            };
            if st_after == st_before {
                rescan_truncated = false;
                break;
            }
            if pass_idx == MAX_RESCAN_PASSES {
                rescan_truncated = true;
            }
        }
    }

    let wakeup_delay_s = wakeup_at
        .filter(|&w| w > epoch)
        .map(|w| (w - epoch).clamp(WAKEUP_MIN_S, WAKEUP_MAX_S));
    let mut wakeup_armed = false;
    let mut wakeup_disarmed = false;
    let prev_stop_timer = if is_default {
        Some(format!("{DEFAULT_WAKEUP_UNIT}.timer"))
    } else {
        prev_wakeup_unit.as_ref().map(|u| format!("{u}.timer"))
    };

    if cfg.arm_wakeup {
        if let Some(delay_s) = wakeup_delay_s {
            let unit_name = if is_default {
                DEFAULT_WAKEUP_UNIT.to_string()
            } else {
                generate_custom_unit_name()
            };
            let cmd = build_wakeup_cmd(
                delay_s,
                &cfg.ledger_path,
                &cfg.events_path,
                &cfg.state_path,
                Some(&unit_name),
                hooks.self_exe.as_deref(),
            );
            if let Some(ref timer) = prev_stop_timer {
                if let Some(disarmer) = hooks.wakeup_disarmer.as_mut() {
                    let _ = disarmer(timer);
                } else if hooks.wakeup_runner.is_none() {
                    let _ = stop_timer_quiet(timer);
                }
            }
            wakeup_armed = match hooks.wakeup_runner.as_mut() {
                Some(runner) => runner(&cmd),
                None => default_wakeup_runner(&cmd),
            };
            if wakeup_armed && !is_default {
                persist_wakeup_unit(&cfg.state_path, Some(unit_name))?;
            }
        } else {
            let target_timer = prev_stop_timer.or_else(|| {
                if !is_default {
                    Some(format!("{CUSTOM_WAKEUP_PREFIX}.timer"))
                } else {
                    None
                }
            });
            if let Some(ref timer) = target_timer {
                if let Some(disarmer) = hooks.wakeup_disarmer.as_mut() {
                    wakeup_disarmed = disarmer(timer);
                } else if hooks.wakeup_runner.is_none() {
                    wakeup_disarmed = stop_timer_quiet(timer);
                }
            }
            if !is_default && prev_wakeup_unit.is_some() {
                persist_wakeup_unit(&cfg.state_path, None)?;
            }
        }
    }

    Ok(DispatchSummary {
        ok: true,
        dry_run: false,
        ledger_exists: true,
        emitted_count: all_emitted.len(),
        candidates: all_emitted,
        wakeup_at,
        wakeup_delay_s,
        wakeup_armed,
        wakeup_disarmed,
        passes,
        rescan_truncated,
    })
}

/// Built-in self-test for `pure-task-dispatcher --selftest` (canonicalized temp dir safe on macOS).
pub fn run_dispatcher_selftest() -> Result<(), String> {
    let root = create_canonical_temp_dir("pure-task-dispatcher-selftest")?;
    let res = (|| -> Result<(), String> {
        let ledger = root.join("tasks.jsonl");
        let events = root.join("chief-events.jsonl");
        let state = root.join("state.json");
        let mut hooks = DispatchHooks::default();

        // 1. Missing ledger -> 0 emitted, no side effects.
        let cfg_live = DispatchConfig {
            ledger_path: ledger.clone(),
            events_path: events.clone(),
            state_path: state.clone(),
            dry_run: false,
            now_epoch: Some(1_800_000_000),
            arm_wakeup: false,
        };
        let r0 = dispatch(&cfg_live, &mut hooks)?;
        if r0.emitted_count != 0 || events.exists() || state.exists() {
            return Err("missing ledger should emit 0 events with no side effects".to_string());
        }

        // 2. Dry-run emits nothing to disk.
        let fake_secret = ["sk", "-", "ZZZZZZZZZZZZZZZZZZZZZZZZ"].concat();
        let rows_v1 = format!(
            "{{\"op\":\"add\",\"id\":\"t2\",\"title\":\"Later\",\"status\":\"backlog\",\"repo\":\"demo\",\"ts\":\"2026-12-29T11:00:00Z\"}}\n\
             {{\"op\":\"add\",\"id\":\"t1\",\"title\":\"First {fake_secret}\",\"status\":\"backlog\",\"repo\":\"Demo\",\"priority\":\"p1\",\"ts\":\"2026-12-29T10:00:00Z\"}}\n\
             {{\"op\":\"add\",\"id\":\"b1\",\"title\":\"Blocked\",\"status\":\"blocked_owner\",\"repo\":\"wait\",\"ts\":\"2026-12-29T09:00:00Z\"}}\n\
             {{\"op\":\"add\",\"id\":\"o1\",\"title\":\"Open\",\"status\":\"open\",\"repo\":\"busy\",\"ts\":\"2026-12-29T08:00:00Z\"}}\n\
             {{\"op\":\"add\",\"id\":\"q1\",\"title\":\"Queued\",\"status\":\"backlog\",\"repo\":\"busy\",\"ts\":\"2026-12-29T09:00:00Z\"}}\n"
        );
        fs::write(&ledger, &rows_v1).map_err(|e| e.to_string())?;
        let mut cfg_dry = cfg_live.clone();
        cfg_dry.dry_run = true;
        let dry = dispatch(&cfg_dry, &mut hooks)?;
        if dry.emitted_count != 1 || events.exists() || state.exists() {
            return Err("dry-run must report 1 candidate without creating files".to_string());
        }

        // 3. Live emit picks p1, normalizes repo, redacts secret, respects WIP=1.
        let r1 = dispatch(&cfg_live, &mut hooks)?;
        if r1.emitted_count != 1 {
            return Err(format!("expected 1 event, got {}", r1.emitted_count));
        }
        let ev_text = fs::read_to_string(&events).map_err(|e| e.to_string())?;
        if ev_text.contains(&fake_secret) || !ev_text.contains("[REDACTED") {
            return Err("secret redaction failed in dispatcher selftest".to_string());
        }
        if !ev_text.contains("\"repo\":\"demo\"") || !ev_text.contains("\"task_id\":\"t1\"") {
            return Err("unexpected TASK_READY payload in selftest".to_string());
        }

        // 4. Dedup suppresses second unchanged run.
        let r2 = dispatch(&cfg_live, &mut hooks)?;
        if r2.emitted_count != 0 {
            return Err("dedup failed on unchanged ledger".to_string());
        }

        // 5. Re-arm on open -> review -> done emits t2.
        let rows_v2 = format!(
            "{rows_v1}\
             {{\"op\":\"set\",\"id\":\"t1\",\"status\":\"open\",\"ts\":\"2026-12-29T12:00:00Z\"}}\n\
             {{\"op\":\"set\",\"id\":\"t1\",\"status\":\"review\",\"ts\":\"2026-12-29T12:30:00Z\"}}\n"
        );
        fs::write(&ledger, &rows_v2).map_err(|e| e.to_string())?;
        if dispatch(&cfg_live, &mut hooks)?.emitted_count != 0 {
            return Err("expected 0 events while t1 is in review".to_string());
        }
        let rows_v3 = format!(
            "{rows_v2}\
             {{\"op\":\"set\",\"id\":\"t1\",\"status\":\"done\",\"evidence\":\"ok\",\"ts\":\"2026-12-29T13:00:00Z\"}}\n"
        );
        fs::write(&ledger, &rows_v3).map_err(|e| e.to_string())?;
        let r3 = dispatch(&cfg_live, &mut hooks)?;
        if r3.emitted_count != 1 {
            return Err("expected t2 to emit after t1 completed".to_string());
        }

        // 6. Corrupted state fails closed.
        fs::write(&state, "{bad").map_err(|e| e.to_string())?;
        if dispatch(&cfg_live, &mut hooks).is_ok() {
            return Err("corrupted state file must fail closed".to_string());
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&root);
    res
}
