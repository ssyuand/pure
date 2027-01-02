//! Zero-dependency Task Lifecycle FSM + Scheduler v1 runtime.
//!
//! Spec constants and transition matrix live in `src/task_spec_gen.rs` and are
//! verified natively against `coo/specs/task-fsm.v1.json` by `pure-fsm verify-specs`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::str::FromStr;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[cfg(unix)]
use pure_common::fs::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK};
use pure_common::json::parse_strict;

use crate::{push_json_str, redact_secrets};

pub use crate::task_spec_gen::{
    ALL_DERIVED_STATES, ALL_PRIORITIES, ALL_TASK_EVENTS, ALL_TASK_STATES, ALLOWED_INITIAL_STATES,
    BACKOFF_BASE_S, BACKOFF_MAX_S, CONFORMANCE_BACKOFF_CASES, CONFORMANCE_INVALID_INPUTS,
    CONFORMANCE_LEGACY_REPLAY_CASES, CONFORMANCE_SCHEDULE_CASES, CONFORMANCE_TRANSITION_STEPS,
    DEFAULT_PRIORITY, DerivedState, EVIDENCE_REQUIRED_STATES, LEASE_TTL_DEFAULT_S, LEASE_TTL_MAX_S,
    LEASE_TTL_MIN_S, MAX_ATTEMPTS, MAX_DEPS, MAX_REJECTED, Priority, TASK_FSM_SPEC_SHA256,
    TASK_FSM_VERSION, TERMINAL_STATES, TaskEvent, TaskState, WIP_ACTIVE_STATES,
};

const DEFAULT_REPO: &str = "_default";
pub const MAX_LINE_BYTES: u64 = 64 * 1024;
pub const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_LEDGER_LINES: usize = 100_000;
pub const MAX_SRC_MSGS: usize = 64;
pub const MAX_ACCEPTANCE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceItem {
    pub text: String,
    pub done: bool,
}

/// Validates an ADR cross-reference (`ADR-0001`..`ADR-9999`, rejecting `ADR-0000`).
pub fn is_valid_adr_ref(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 8
        && b.starts_with(b"ADR-")
        && b[4..8].iter().all(u8::is_ascii_digit)
        && &b[4..8] != b"0000"
}

/// Returns `true` if `s` contains any C0 (`0x00..=0x1F`) or C1 (`0x7F..=0x9F`) control character.
pub fn has_disallowed_control_chars(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        u <= 0x1F || (0x7F..=0x9F).contains(&u)
    })
}

impl Default for Priority {
    fn default() -> Self {
        DEFAULT_PRIORITY
    }
}

impl fmt::Display for TaskState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TaskState {
    type Err = TaskFsmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for st in ALL_TASK_STATES {
            if st.as_str() == s {
                return Ok(st);
            }
        }
        Err(TaskFsmError::InvalidState(s.to_string()))
    }
}

impl fmt::Display for TaskEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TaskEvent {
    type Err = TaskFsmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for ev in ALL_TASK_EVENTS {
            if ev.as_str() == s {
                return Ok(ev);
            }
        }
        Err(TaskFsmError::InvalidEvent(s.to_string()))
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Priority {
    type Err = TaskFsmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for p in ALL_PRIORITIES {
            if p.as_str() == s {
                return Ok(p);
            }
        }
        Err(TaskFsmError::InvalidPriority(s.to_string()))
    }
}

impl fmt::Display for DerivedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskFsmError {
    InvalidTransition { from: TaskState, to: TaskState },
    InvalidEventForState { event: TaskEvent, from: TaskState },
    InvalidInitialState(TaskState),
    MissingEvidence(TaskState),
    WipConflict { repo: String, existing_id: String },
    LeaseNotExpired { lease_until: u64, now: u64 },
    NoActiveLease,
    InvalidLeaseTtl(u64),
    TooManyDeps { count: usize, max: usize },
    SelfDependency(String),
    InvalidTaskId(String),
    InvalidPriority(String),
    InvalidState(String),
    InvalidEvent(String),
    InvalidTimestamp(String),
    InvalidOwner,
    Io(String),
    LedgerError(String),
}

impl TaskFsmError {
    pub const fn kind(&self) -> &'static str {
        match self {
            TaskFsmError::InvalidTransition { .. } => "invalid_transition",
            TaskFsmError::InvalidEventForState { .. } => "invalid_event_for_state",
            TaskFsmError::InvalidInitialState(_) => "invalid_initial_state",
            TaskFsmError::MissingEvidence(_) => "missing_evidence",
            TaskFsmError::WipConflict { .. } => "wip_conflict",
            TaskFsmError::LeaseNotExpired { .. } => "lease_not_expired",
            TaskFsmError::NoActiveLease => "no_active_lease",
            TaskFsmError::InvalidLeaseTtl(_) => "invalid_lease_ttl",
            TaskFsmError::TooManyDeps { .. } => "too_many_deps",
            TaskFsmError::SelfDependency(_) => "self_dependency",
            TaskFsmError::InvalidTaskId(_) => "invalid_task_id",
            TaskFsmError::InvalidPriority(_) => "invalid_priority",
            TaskFsmError::InvalidState(_) => "invalid_state",
            TaskFsmError::InvalidEvent(_) => "invalid_event",
            TaskFsmError::InvalidTimestamp(_) => "invalid_timestamp",
            TaskFsmError::InvalidOwner => "invalid_owner",
            TaskFsmError::Io(_) => "io",
            TaskFsmError::LedgerError(_) => "ledger_error",
        }
    }
}

impl fmt::Display for TaskFsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaskFsmError::InvalidTransition { from, to } => {
                write!(f, "invalid task transition: {from} -> {to}")
            }
            TaskFsmError::InvalidEventForState { event, from } => {
                write!(f, "invalid task event '{event}' from state '{from}'")
            }
            TaskFsmError::InvalidInitialState(st) => {
                write!(f, "invalid initial task state '{st}'")
            }
            TaskFsmError::MissingEvidence(st) => {
                write!(f, "missing evidence for terminal state '{st}'")
            }
            TaskFsmError::WipConflict { repo, existing_id } => {
                write!(f, "WIP=1 conflict in repo '{repo}' with task '{existing_id}'")
            }
            TaskFsmError::LeaseNotExpired { lease_until, now } => {
                write!(f, "lease not expired: lease_until={lease_until} > now={now}")
            }
            TaskFsmError::NoActiveLease => f.write_str("task has no active lease"),
            TaskFsmError::InvalidLeaseTtl(ttl) => {
                write!(f, "lease_ttl_s {ttl} out of bounds [{LEASE_TTL_MIN_S}, {LEASE_TTL_MAX_S}]")
            }
            TaskFsmError::TooManyDeps { count, max } => {
                write!(f, "too many dependencies: {count} > {max}")
            }
            TaskFsmError::SelfDependency(id) => write!(f, "self dependency on task '{id}'"),
            TaskFsmError::InvalidTaskId(id) => write!(f, "invalid task id '{id}'"),
            TaskFsmError::InvalidPriority(p) => write!(f, "invalid priority '{p}'"),
            TaskFsmError::InvalidState(s) => write!(f, "invalid task state '{s}'"),
            TaskFsmError::InvalidEvent(e) => write!(f, "invalid task event '{e}'"),
            TaskFsmError::InvalidTimestamp(ts) => write!(f, "invalid RFC3339 timestamp '{ts}'"),
            TaskFsmError::InvalidOwner => f.write_str("owner must be non-empty"),
            TaskFsmError::Io(msg) => write!(f, "io error: {msg}"),
            TaskFsmError::LedgerError(msg) => write!(f, "ledger error: {msg}"),
        }
    }
}

impl Error for TaskFsmError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRecord {
    pub id: String,
    pub title: String,
    pub status: TaskState,
    pub repo: String,
    pub src_msg: String,
    pub src_msgs: Vec<String>,
    pub priority: Priority,
    pub depends_on: Vec<String>,
    pub attempts: u32,
    pub owner: Option<String>,
    pub lease_until: Option<u64>,
    pub retry_after: Option<u64>,
    pub evidence: String,
    pub note: String,
    pub why: String,
    pub falsification: String,
    pub rejected: Vec<String>,
    pub created_ts: String,
    pub updated_ts: String,
    pub goal: Option<String>,
    pub scope: Option<String>,
    pub acceptance: Vec<AcceptanceItem>,
    pub adr_ref: Option<String>,
    pub lease_invalid: bool,
    pub retry_after_invalid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionRequest<'a> {
    pub event: TaskEvent,
    pub target_state: Option<TaskState>,
    pub now_epoch_s: u64,
    pub owner: Option<&'a str>,
    pub lease_ttl_s: Option<u64>,
    pub evidence: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub note: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSchedulerDecision {
    pub next_ready: Option<String>,
    pub derived: BTreeMap<String, DerivedState>,
    pub wip_locked_repos: BTreeSet<String>,
    pub cycles: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerReport {
    pub ok: bool,
    pub total_lines: usize,
    pub task_count: usize,
    pub errors: Vec<String>,
    pub clock_skew: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub illegal_transitions: Vec<String>,
    pub wip_violations: Vec<String>,
    pub cycles: Vec<String>,
}

impl LedgerReport {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"clock_skew\":[");
        push_str_array(&mut out, &self.clock_skew);
        out.push_str("],\"cycles\":[");
        push_str_array(&mut out, &self.cycles);
        out.push_str("],\"errors\":[");
        push_str_array(&mut out, &self.errors);
        out.push_str("],\"illegal_transitions\":[");
        push_str_array(&mut out, &self.illegal_transitions);
        out.push_str("],\"missing_evidence\":[");
        push_str_array(&mut out, &self.missing_evidence);
        out.push_str("],\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"task_count\":");
        out.push_str(&self.task_count.to_string());
        out.push_str(",\"total_lines\":");
        out.push_str(&self.total_lines.to_string());
        out.push_str(",\"wip_violations\":[");
        push_str_array(&mut out, &self.wip_violations);
        out.push_str("]}\n");
        out
    }
}

fn push_str_array(out: &mut String, items: &[String]) {
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
}

#[inline]
pub fn normalize_repo(repo: &str) -> String {
    let clean = repo.trim();
    if clean.is_empty() {
        DEFAULT_REPO.to_string()
    } else {
        clean.to_ascii_lowercase()
    }
}

pub fn is_valid_task_id(id: &str) -> bool {
    let len = id.len();
    (1..=80).contains(&len)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Normalizes a single source message ID, stripping an optional leading `discord:`
/// prefix (case-insensitive) and rejecting empty, invalid, or sensitive/private-IP tokens.
pub fn normalize_src_msg_id(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"discord:") {
        s = s[8..].trim();
    }
    if s.is_empty() || !is_valid_task_id(s) {
        return None;
    }
    if redact_secrets(s) != s {
        return None;
    }
    Some(s.to_string())
}

/// Saturating exponential retry backoff capped at `BACKOFF_MAX_S`. Zero overflow.
pub fn compute_backoff_s(attempts: u32) -> u64 {
    if attempts == 0 {
        return 0;
    }
    let shift = attempts - 1;
    if shift >= 63 {
        return BACKOFF_MAX_S;
    }
    BACKOFF_BASE_S
        .saturating_mul(1u64 << shift)
        .min(BACKOFF_MAX_S)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse: exact Gregorian days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Strict ASCII-safe RFC3339 / ISO-8601 UTC timestamp parser (zero UTF-8 slicing panics).
pub fn parse_rfc3339_utc(raw: &str) -> Result<i64, TaskFsmError> {
    let err = || TaskFsmError::InvalidTimestamp(raw.to_string());
    if !raw.is_ascii() {
        return Err(err());
    }
    let b = raw.as_bytes();
    if b.len() < 20 {
        return Err(err());
    }
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return Err(err());
    }
    let year = parse_ascii_digits(&b[0..4]).ok_or_else(err)? as i64;
    let month = parse_ascii_digits(&b[5..7]).ok_or_else(err)?;
    let day = parse_ascii_digits(&b[8..10]).ok_or_else(err)?;
    let hour = parse_ascii_digits(&b[11..13]).ok_or_else(err)?;
    let minute = parse_ascii_digits(&b[14..16]).ok_or_else(err)?;
    let second = parse_ascii_digits(&b[17..19]).ok_or_else(err)?;

    if !(1..=12).contains(&month) {
        return Err(err());
    }
    let dim = days_in_month(year, month);
    if day < 1 || day > dim || hour > 23 || minute > 59 || second > 59 {
        return Err(err());
    }

    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_len = idx - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return Err(err());
        }
    }

    let offset_s: i64 = if idx < b.len() && (b[idx] == b'Z' || b[idx] == b'z') {
        idx += 1;
        0
    } else if idx + 6 == b.len() && (b[idx] == b'+' || b[idx] == b'-') && b[idx + 3] == b':' {
        let sign = if b[idx] == b'+' { 1i64 } else { -1i64 };
        let oh = parse_ascii_digits(&b[idx + 1..idx + 3]).ok_or_else(err)?;
        let om = parse_ascii_digits(&b[idx + 4..idx + 6]).ok_or_else(err)?;
        if oh > 23 || om > 59 {
            return Err(err());
        }
        idx += 6;
        sign * ((oh as i64) * 3600 + (om as i64) * 60)
    } else {
        return Err(err());
    };

    if idx != b.len() {
        return Err(err());
    }

    let days = days_from_civil(year, month, day);
    let local_s = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add((hour as i64) * 3600 + (minute as i64) * 60 + (second as i64)))
        .ok_or_else(err)?;
    local_s.checked_sub(offset_s).ok_or_else(err)
}

fn find_wip_conflict(
    all_tasks: &BTreeMap<String, TaskRecord>,
    repo: &str,
    exclude_id: &str,
) -> Option<String> {
    let norm = normalize_repo(repo);
    for (id, rec) in all_tasks {
        if id == exclude_id {
            continue;
        }
        if rec.status.is_wip_active() && normalize_repo(&rec.repo) == norm {
            return Some(id.clone());
        }
    }
    None
}

fn push_rejected_capped(list: &mut Vec<String>, reason: &str) {
    let clean = redact_secrets(reason.trim());
    if clean.is_empty() {
        return;
    }
    list.push(clean);
    if list.len() > MAX_REJECTED {
        let drop_n = list.len() - MAX_REJECTED;
        list.drain(0..drop_n);
    }
}

/// Evaluates a lifecycle event against `rec` and `all_tasks` without mutating inputs.
pub fn apply_transition(
    rec: &TaskRecord,
    req: &TransitionRequest<'_>,
    all_tasks: &BTreeMap<String, TaskRecord>,
) -> Result<TaskRecord, TaskFsmError> {
    let from = rec.status;
    let event = req.event;

    let (target, requires_evidence) = match event {
        TaskEvent::Promote => {
            if from != TaskState::Backlog {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (TaskState::Open, false)
        }
        TaskEvent::Claim => {
            if !matches!(from, TaskState::Backlog | TaskState::Open) {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            let owner = req.owner.unwrap_or("").trim();
            if owner.is_empty() {
                return Err(TaskFsmError::InvalidOwner);
            }
            let ttl = req.lease_ttl_s.unwrap_or(LEASE_TTL_DEFAULT_S);
            if !(LEASE_TTL_MIN_S..=LEASE_TTL_MAX_S).contains(&ttl) {
                return Err(TaskFsmError::InvalidLeaseTtl(ttl));
            }
            (TaskState::Open, false)
        }
        TaskEvent::SubmitReview => {
            if from != TaskState::Open {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (TaskState::Review, false)
        }
        TaskEvent::Approve => {
            if from != TaskState::Review {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (TaskState::Done, true)
        }
        TaskEvent::Reject => {
            if from != TaskState::Review {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            let next_attempts = rec.attempts.saturating_add(1);
            let dst = if next_attempts >= MAX_ATTEMPTS {
                TaskState::BlockedOwner
            } else {
                TaskState::Backlog
            };
            (dst, false)
        }
        TaskEvent::BlockOwner => {
            if !matches!(from, TaskState::Backlog | TaskState::Open | TaskState::Review) {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (TaskState::BlockedOwner, false)
        }
        TaskEvent::Unblock => {
            if from != TaskState::BlockedOwner {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            let dst = req.target_state.unwrap_or(TaskState::Backlog);
            if !matches!(dst, TaskState::Backlog | TaskState::Open) {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (dst, false)
        }
        TaskEvent::Complete => {
            if from.is_terminal() {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (TaskState::Done, true)
        }
        TaskEvent::Drop => {
            if from.is_terminal() {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (TaskState::Dropped, true)
        }
        TaskEvent::Reopen => {
            if !from.is_terminal() {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            let dst = req.target_state.unwrap_or(TaskState::Backlog);
            if !dst.is_allowed_initial() {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            (dst, false)
        }
        TaskEvent::ExpireLease => {
            if from != TaskState::Open {
                return Err(TaskFsmError::InvalidEventForState { event, from });
            }
            let lease_until = rec.lease_until.ok_or(TaskFsmError::NoActiveLease)?;
            if req.now_epoch_s < lease_until {
                return Err(TaskFsmError::LeaseNotExpired {
                    lease_until,
                    now: req.now_epoch_s,
                });
            }
            let next_attempts = rec.attempts.saturating_add(1);
            let dst = if next_attempts >= MAX_ATTEMPTS {
                TaskState::BlockedOwner
            } else {
                TaskState::Backlog
            };
            (dst, false)
        }
        TaskEvent::Create => {
            return Err(TaskFsmError::InvalidEventForState { event, from });
        }
    };

    if !from.is_allowed_transition(target) {
        return Err(TaskFsmError::InvalidTransition { from, to: target });
    }

    if target.is_wip_active()
        && let Some(existing_id) = find_wip_conflict(all_tasks, &rec.repo, &rec.id)
    {
        return Err(TaskFsmError::WipConflict {
            repo: normalize_repo(&rec.repo),
            existing_id,
        });
    }

    let req_ev = req.evidence.unwrap_or("").trim();
    if (requires_evidence || target.requires_evidence()) && req_ev.is_empty() {
        return Err(TaskFsmError::MissingEvidence(target));
    }

    let mut next = rec.clone();
    next.status = target;
    if let Some(note) = req.note {
        let trimmed = note.trim();
        if !trimmed.is_empty() {
            next.note = redact_secrets(trimmed);
        }
    }

    match event {
        TaskEvent::Claim => {
            let ttl = req.lease_ttl_s.unwrap_or(LEASE_TTL_DEFAULT_S);
            next.owner = Some(req.owner.unwrap_or("").trim().to_string());
            next.lease_until = Some(req.now_epoch_s.saturating_add(ttl));
            next.retry_after = None;
        }
        TaskEvent::SubmitReview => {
            next.owner = None;
            next.lease_until = None;
        }
        TaskEvent::Approve | TaskEvent::Complete | TaskEvent::Drop => {
            next.evidence = redact_secrets(req_ev);
            next.owner = None;
            next.lease_until = None;
            next.retry_after = None;
        }
        TaskEvent::Reopen => {
            next.evidence.clear();
            next.owner = None;
            next.lease_until = None;
            next.retry_after = None;
            next.attempts = 0;
        }
        TaskEvent::Reject => {
            next.attempts = next.attempts.saturating_add(1);
            next.owner = None;
            next.lease_until = None;
            if let Some(reason) = req.reason {
                push_rejected_capped(&mut next.rejected, reason);
            }
            next.retry_after = if target == TaskState::BlockedOwner {
                None
            } else {
                Some(req.now_epoch_s.saturating_add(compute_backoff_s(next.attempts)))
            };
        }
        TaskEvent::ExpireLease => {
            next.attempts = next.attempts.saturating_add(1);
            next.owner = None;
            next.lease_until = None;
            next.retry_after = if target == TaskState::BlockedOwner {
                None
            } else {
                Some(req.now_epoch_s.saturating_add(compute_backoff_s(next.attempts)))
            };
        }
        TaskEvent::BlockOwner => {
            next.owner = None;
            next.lease_until = None;
            next.retry_after = None;
        }
        TaskEvent::Unblock => {
            next.attempts = 0;
            next.retry_after = None;
        }
        TaskEvent::Promote | TaskEvent::Create => {}
    }

    Ok(next)
}

/// Iterative O(V+E) 3-color cycle detector (no recursion stack overflow).
/// Marks every task that lies on or transitively depends on a dependency cycle.
pub fn detect_cycles(tasks: &BTreeMap<String, TaskRecord>) -> BTreeSet<String> {
    // 0 = unvisited, 1 = visiting, 2 = safe, 3 = in cycle or reaches cycle
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    for start in tasks.keys() {
        if *color.get(start.as_str()).unwrap_or(&0) != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start.as_str(), 0)];
        color.insert(start.as_str(), 1);
        while let Some((node, idx)) = stack.last_mut() {
            let deps = tasks.get(*node).map(|t| t.depends_on.as_slice()).unwrap_or(&[]);
            if *idx < deps.len() {
                let dep = deps[*idx].as_str();
                *idx += 1;
                if !tasks.contains_key(dep) {
                    continue;
                }
                let dep_color = *color.get(dep).unwrap_or(&0);
                if dep_color == 0 {
                    color.insert(dep, 1);
                    stack.push((dep, 0));
                } else if dep_color == 1 || dep_color == 3 {
                    for &(sn, _) in stack.iter().rev() {
                        if *color.get(sn).unwrap_or(&0) == 3 {
                            break;
                        }
                        color.insert(sn, 3);
                    }
                }
            } else {
                let finished = *node;
                if *color.get(finished).unwrap_or(&0) == 1 {
                    color.insert(finished, 2);
                }
                stack.pop();
            }
        }
    }
    color
        .into_iter()
        .filter_map(|(id, c)| if c == 3 { Some(id.to_string()) } else { None })
        .collect()
}

/// Deterministic next-task scheduler respecting cycles, deps, retry backoff,
/// WIP=1 across `open`/`review`, optional repo filter, and `(priority.rank(), created_ts, id)` ordering.
pub fn pick_next_ready_filtered(
    tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
    repo_filter: Option<&str>,
) -> TaskSchedulerDecision {
    let cycles = detect_cycles(tasks);
    let wip_locked_repos: BTreeSet<String> = tasks
        .values()
        .filter(|t| t.status.is_wip_active())
        .map(|t| normalize_repo(&t.repo))
        .collect();
    let norm_filter = repo_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_repo);

    let mut derived: BTreeMap<String, DerivedState> = BTreeMap::new();
    let mut best: Option<(u8, i64, &str)> = None;

    for (id, rec) in tasks {
        if rec.status != TaskState::Backlog {
            continue;
        }
        if cycles.contains(id) {
            derived.insert(id.clone(), DerivedState::BlockedCycle);
            continue;
        }
        let dep_blocked = rec.depends_on.iter().any(|dep| match tasks.get(dep) {
            Some(dt) => dt.status != TaskState::Done,
            None => true,
        });
        if dep_blocked {
            derived.insert(id.clone(), DerivedState::BlockedDep);
            continue;
        }
        if rec.retry_after_invalid {
            derived.insert(id.clone(), DerivedState::RetryWait);
            continue;
        }
        if let Some(ra) = rec.retry_after
            && now_epoch_s < ra
        {
            derived.insert(id.clone(), DerivedState::RetryWait);
            continue;
        }
        derived.insert(id.clone(), DerivedState::Ready);

        let repo_norm = normalize_repo(&rec.repo);
        if wip_locked_repos.contains(&repo_norm) {
            continue;
        }
        if let Some(ref rf) = norm_filter
            && &repo_norm != rf
        {
            continue;
        }
        let epoch = parse_rfc3339_utc(&rec.created_ts).unwrap_or(i64::MAX);
        let key = (rec.priority.rank(), epoch, id.as_str());
        if best.is_none_or(|b| key < b) {
            best = Some(key);
        }
    }

    TaskSchedulerDecision {
        next_ready: best.map(|(_, _, id)| id.to_string()),
        derived,
        wip_locked_repos,
        cycles,
    }
}

/// Deterministic next-task scheduler respecting cycles, deps, retry backoff,
/// WIP=1 across `open`/`review`, and `(priority.rank(), created_ts, id)` ordering.
pub fn pick_next_ready(
    tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
) -> TaskSchedulerDecision {
    pick_next_ready_filtered(tasks, now_epoch_s, None)
}

// ---- Minimal zero-dep JSON object parser for bounded JSONL ledger replay ----

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_root(mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON value".to_string());
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        let &b = self.bytes.get(self.pos).ok_or_else(|| "unexpected EOF".to_string())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("unexpected token".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.checked_add(4).ok_or_else(|| "truncated unicode escape".to_string())?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| "truncated unicode escape".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid unicode escape".to_string())?;
        let val = u16::from_str_radix(s, 16).map_err(|_| "invalid hex escape".to_string())?;
        self.pos = end;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let &esc = self.bytes.get(self.pos).ok_or_else(|| "truncated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err("unpaired high surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp).ok_or_else(|| "invalid unicode scalar".to_string())?
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?
                        };
                        out.push(ch);
                    }
                    _ => return Err("invalid escape sequence".to_string()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character".to_string());
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let ch = self.input[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err("invalid number".to_string());
        }
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            let fs = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fs {
                return Err("invalid fractional number".to_string());
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let es = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == es {
                return Err("invalid exponent".to_string());
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number utf8".to_string())?;
        if is_float {
            let f = s.parse::<f64>().map_err(|_| "invalid float".to_string())?;
            if !f.is_finite() {
                return Err("non-finite float".to_string());
            }
            Ok(JsonVal::Float(f))
        } else {
            let i = s.parse::<i64>().map_err(|_| "integer out of range".to_string())?;
            Ok(JsonVal::Int(i))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut out = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(out));
        }
        loop {
            out.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(out));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key, val).is_some() {
                return Err("duplicate object key".to_string());
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

fn parse_opt_str_field(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    line_no: usize,
    errors: &mut Vec<String>,
) -> Option<String> {
    match obj.get(key) {
        None => None,
        Some(JsonVal::Null) => Some(String::new()),
        Some(JsonVal::Str(s)) => Some(s.clone()),
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field '{key}' must be string or null"
            )));
            None
        }
    }
}

fn parse_opt_u64_strict(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    tid: &str,
    line_no: usize,
    errors: &mut Vec<String>,
    clock_skew: &mut Vec<String>,
    flag_clock_skew: bool,
) -> (bool, Option<u64>, bool) {
    match obj.get(key) {
        None => (false, None, false),
        Some(JsonVal::Null) => (true, None, false),
        Some(JsonVal::Int(n)) if *n >= 0 => (true, Some(*n as u64), false),
        Some(_) => {
            let msg = redact_secrets(&format!(
                "line {line_no}: field '{key}' must be non-negative integer or null"
            ));
            errors.push(msg.clone());
            if flag_clock_skew {
                clock_skew.push(redact_secrets(&format!("{tid}:{msg}")));
            }
            (true, None, true)
        }
    }
}

fn parse_opt_u32_strict(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    line_no: usize,
    errors: &mut Vec<String>,
) -> (bool, Option<u32>) {
    match obj.get(key) {
        None => (false, None),
        Some(JsonVal::Null) => (true, Some(0)),
        Some(JsonVal::Int(n)) if *n >= 0 && *n <= u32::MAX as i64 => (true, Some(*n as u32)),
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field '{key}' must be uint32 or null"
            )));
            (false, None)
        }
    }
}

/// Strict parser for `retry_after` / `next_retry_at`; fails closed to `Some(u64::MAX)` + `invalid=true`
/// and records diagnostics in `clock_skew`.
fn parse_retry_after_strict(
    obj: &BTreeMap<String, JsonVal>,
    tid: &str,
    line_no: usize,
    clock_skew: &mut Vec<String>,
) -> (bool, Option<u64>, bool) {
    let parse_val = |key: &str, v: &JsonVal, skew: &mut Vec<String>| -> (Option<u64>, bool) {
        match v {
            JsonVal::Null => (None, false),
            JsonVal::Int(n) if *n >= 0 => (Some(*n as u64), false),
            JsonVal::Str(s) if s.is_empty() => (None, false),
            JsonVal::Str(s) => match parse_rfc3339_utc(s) {
                Ok(ep) if ep >= 0 => (Some(ep as u64), false),
                _ => {
                    skew.push(redact_secrets(&format!(
                        "{tid}:line {line_no}: malformed '{key}' timestamp (holding retry_wait)"
                    )));
                    (Some(u64::MAX), true)
                }
            },
            _ => {
                skew.push(redact_secrets(&format!(
                    "{tid}:line {line_no}: malformed '{key}' value (holding retry_wait)"
                )));
                (Some(u64::MAX), true)
            }
        }
    };

    let ra = obj
        .get("retry_after")
        .map(|v| parse_val("retry_after", v, clock_skew));
    let nra = obj
        .get("next_retry_at")
        .map(|v| parse_val("next_retry_at", v, clock_skew));

    match (ra, nra) {
        (Some((v, bad)), None) | (Some((v, bad)), Some(_)) => (true, v, bad),
        (None, Some((v, bad))) => (true, v, bad),
        (None, None) => (false, None, false),
    }
}

fn parse_opt_openspec_text(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    line_no: usize,
    errors: &mut Vec<String>,
) -> (bool, Option<String>) {
    match obj.get(key) {
        None => (false, None),
        Some(JsonVal::Null) => (true, None),
        Some(JsonVal::Str(s)) => {
            if has_disallowed_control_chars(s) {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: field '{key}' contains disallowed control characters"
                )));
                return (false, None);
            }
            let clean = redact_secrets(s.trim());
            if clean.is_empty() {
                (true, None)
            } else {
                (true, Some(clean))
            }
        }
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field '{key}' must be string or null"
            )));
            (false, None)
        }
    }
}

fn parse_opt_adr_ref(
    obj: &BTreeMap<String, JsonVal>,
    line_no: usize,
    errors: &mut Vec<String>,
) -> (bool, Option<String>) {
    match obj.get("adr_ref") {
        None => (false, None),
        Some(JsonVal::Null) => (true, None),
        Some(JsonVal::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                (true, None)
            } else if is_valid_adr_ref(trimmed) {
                (true, Some(trimmed.to_string()))
            } else {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: invalid adr_ref '{trimmed}' (expected ADR-0001..ADR-9999)"
                )));
                (false, None)
            }
        }
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field 'adr_ref' must be string or null"
            )));
            (false, None)
        }
    }
}

fn parse_acceptance_field(
    obj: &BTreeMap<String, JsonVal>,
    line_no: usize,
    errors: &mut Vec<String>,
) -> (bool, Vec<AcceptanceItem>) {
    match obj.get("acceptance") {
        None => (false, Vec::new()),
        Some(JsonVal::Null) => (true, Vec::new()),
        Some(JsonVal::Arr(arr)) => {
            if arr.len() > MAX_ACCEPTANCE {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: too many acceptance items ({} > {MAX_ACCEPTANCE})",
                    arr.len()
                )));
                return (false, Vec::new());
            }
            let mut items = Vec::with_capacity(arr.len());
            let mut ok = true;
            for item in arr {
                match item {
                    JsonVal::Str(s) => {
                        if has_disallowed_control_chars(s) {
                            errors.push(redact_secrets(&format!(
                                "line {line_no}: acceptance item contains disallowed control characters"
                            )));
                            ok = false;
                            continue;
                        }
                        let text = redact_secrets(s.trim());
                        if text.is_empty() {
                            errors.push(redact_secrets(&format!(
                                "line {line_no}: acceptance item text must be non-empty"
                            )));
                            ok = false;
                        } else {
                            items.push(AcceptanceItem { text, done: false });
                        }
                    }
                    JsonVal::Obj(m) => {
                        let raw_text = match m.get("text") {
                            Some(JsonVal::Str(s)) => s.as_str(),
                            _ => {
                                errors.push(redact_secrets(&format!(
                                    "line {line_no}: acceptance object requires string 'text'"
                                )));
                                ok = false;
                                continue;
                            }
                        };
                        if has_disallowed_control_chars(raw_text) {
                            errors.push(redact_secrets(&format!(
                                "line {line_no}: acceptance item contains disallowed control characters"
                            )));
                            ok = false;
                            continue;
                        }
                        let text = redact_secrets(raw_text.trim());
                        if text.is_empty() {
                            errors.push(redact_secrets(&format!(
                                "line {line_no}: acceptance item text must be non-empty"
                            )));
                            ok = false;
                            continue;
                        }
                        let done = match m.get("done") {
                            None => false,
                            Some(JsonVal::Bool(b)) => *b,
                            Some(_) => {
                                errors.push(redact_secrets(&format!(
                                    "line {line_no}: acceptance 'done' must be boolean"
                                )));
                                ok = false;
                                continue;
                            }
                        };
                        items.push(AcceptanceItem { text, done });
                    }
                    _ => {
                        errors.push(redact_secrets(&format!(
                            "line {line_no}: acceptance entry must be object or string"
                        )));
                        ok = false;
                    }
                }
            }
            (ok, items)
        }
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field 'acceptance' must be array or null"
            )));
            (false, Vec::new())
        }
    }
}

fn parse_deps_strict(
    obj: &BTreeMap<String, JsonVal>,
    owner_id: &str,
    line_no: usize,
    errors: &mut Vec<String>,
) -> Option<Vec<String>> {
    match obj.get("depends_on") {
        None => None,
        Some(JsonVal::Null) => Some(Vec::new()),
        Some(JsonVal::Arr(arr)) => {
            if arr.len() > MAX_DEPS {
                let err = TaskFsmError::TooManyDeps {
                    count: arr.len(),
                    max: MAX_DEPS,
                };
                errors.push(redact_secrets(&format!("line {line_no}: {err}")));
            }
            let mut deps = Vec::with_capacity(arr.len().min(MAX_DEPS));
            let mut ok = arr.len() <= MAX_DEPS;
            for item in arr {
                match item.as_str() {
                    Some(ds) if is_valid_task_id(ds) => {
                        if ds == owner_id {
                            let err = TaskFsmError::SelfDependency(owner_id.to_string());
                            errors.push(redact_secrets(&format!("line {line_no}: {err}")));
                            ok = false;
                        } else {
                            deps.push(ds.to_string());
                        }
                    }
                    Some(bad) => {
                        let err = TaskFsmError::InvalidTaskId(bad.to_string());
                        errors.push(redact_secrets(&format!("line {line_no}: {err}")));
                        ok = false;
                    }
                    None => {
                        errors.push(redact_secrets(&format!(
                            "line {line_no}: depends_on entry must be string"
                        )));
                        ok = false;
                    }
                }
            }
            if ok { Some(deps) } else { None }
        }
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field 'depends_on' must be array or null"
            )));
            None
        }
    }
}

fn parse_rejected_strict(
    obj: &BTreeMap<String, JsonVal>,
    line_no: usize,
    errors: &mut Vec<String>,
) -> Option<Vec<String>> {
    match obj.get("rejected") {
        None => None,
        Some(JsonVal::Null) => Some(Vec::new()),
        Some(JsonVal::Arr(arr)) => {
            let mut out = Vec::with_capacity(arr.len().min(MAX_REJECTED));
            let mut ok = true;
            for item in arr {
                match item.as_str() {
                    Some(rs) => push_rejected_capped(&mut out, rs),
                    None => {
                        errors.push(redact_secrets(&format!(
                            "line {line_no}: rejected entry must be string"
                        )));
                        ok = false;
                    }
                }
            }
            if ok { Some(out) } else { None }
        }
        Some(_) => {
            errors.push(redact_secrets(&format!(
                "line {line_no}: field 'rejected' must be array or null"
            )));
            None
        }
    }
}

fn parse_src_msgs_fields(
    obj: &BTreeMap<String, JsonVal>,
    line_no: usize,
    errors: &mut Vec<String>,
) -> (bool, Vec<String>) {
    let has_single = obj.contains_key("src_msg");
    let has_multi = obj.contains_key("src_msgs");
    if !has_single && !has_multi {
        return (false, Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(val) = obj.get("src_msg") {
        match val {
            JsonVal::Null => {}
            JsonVal::Str(raw) => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let parts: Vec<&str> = trimmed
                        .split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .collect();
                    if parts.is_empty() {
                        errors.push(redact_secrets(&format!(
                            "line {line_no}: invalid 'src_msg'"
                        )));
                    } else {
                        for part in parts {
                            match normalize_src_msg_id(part) {
                                Some(mid) => {
                                    if seen.insert(mid.clone()) {
                                        out.push(mid);
                                    }
                                }
                                None => {
                                    errors.push(redact_secrets(&format!(
                                        "line {line_no}: invalid src_msg id"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: field 'src_msg' must be string or null"
                )));
            }
        }
    }

    if let Some(val) = obj.get("src_msgs") {
        match val {
            JsonVal::Null => {}
            JsonVal::Arr(arr) => {
                if arr.len() > MAX_SRC_MSGS {
                    errors.push(redact_secrets(&format!(
                        "line {line_no}: too many src_msgs ({} > {MAX_SRC_MSGS})",
                        arr.len()
                    )));
                }
                for item in arr {
                    match item.as_str() {
                        Some(raw_id) => match normalize_src_msg_id(raw_id) {
                            Some(mid) => {
                                if seen.insert(mid.clone()) {
                                    out.push(mid);
                                }
                            }
                            None => {
                                errors.push(redact_secrets(&format!(
                                    "line {line_no}: invalid src_msgs id"
                                )));
                            }
                        },
                        None => {
                            errors.push(redact_secrets(&format!(
                                "line {line_no}: src_msgs entry must be string"
                            )));
                        }
                    }
                }
            }
            _ => {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: field 'src_msgs' must be array or null"
                )));
            }
        }
    }

    if out.len() > MAX_SRC_MSGS {
        errors.push(redact_secrets(&format!(
            "line {line_no}: too many src_msgs ({} > {MAX_SRC_MSGS})",
            out.len()
        )));
        out.truncate(MAX_SRC_MSGS);
    }
    (true, out)
}

fn replay_lines(
    lines: impl Iterator<Item = Result<String, String>>,
    now_opt: Option<u64>,
) -> (BTreeMap<String, TaskRecord>, LedgerReport) {
    let mut tasks: BTreeMap<String, TaskRecord> = BTreeMap::new();
    let mut total_lines = 0usize;
    let mut errors = Vec::new();
    let mut clock_skew = Vec::new();
    let mut missing_evidence = Vec::new();
    let mut illegal_transitions = Vec::new();

    for (idx, line_res) in lines.enumerate() {
        let line_no = idx + 1;
        if line_no > MAX_LEDGER_LINES {
            errors.push(redact_secrets(&format!(
                "line limit exceeded (max={MAX_LEDGER_LINES})"
            )));
            break;
        }
        let line = match line_res {
            Ok(l) => l,
            Err(msg) => {
                errors.push(redact_secrets(&format!("line {line_no}: {msg}")));
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total_lines += 1;

        // Enforce RFC 8259 strict JSON (duplicate key rejection at all depths, no NaN/Infinity).
        if let Err(err) = parse_strict(trimmed) {
            errors.push(redact_secrets(&format!(
                "line {line_no}: invalid JSON: {err}"
            )));
            continue;
        }

        let obj = match JsonParser::new(trimmed).parse_root() {
            Ok(JsonVal::Obj(m)) => m,
            Ok(_) => {
                errors.push(format!("line {line_no}: expected JSON object"));
                continue;
            }
            Err(msg) => {
                errors.push(redact_secrets(&format!("line {line_no}: invalid JSON: {msg}")));
                continue;
            }
        };

        let op = obj.get("op").and_then(JsonVal::as_str).unwrap_or("");
        let tid = obj.get("id").and_then(JsonVal::as_str).unwrap_or("").trim();
        if !is_valid_task_id(tid) {
            let err = TaskFsmError::InvalidTaskId(tid.to_string());
            errors.push(redact_secrets(&format!("line {line_no}: {err}")));
            continue;
        }
        let ts = parse_opt_str_field(&obj, "ts", line_no, &mut errors).unwrap_or_default();

        if op == "add" {
            if tasks.contains_key(tid) {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: duplicate task id '{tid}'"
                )));
                continue;
            }
            let raw_status = match obj.get("status") {
                None => "backlog",
                Some(JsonVal::Str(s)) => s.as_str(),
                Some(_) => {
                    errors.push(redact_secrets(&format!(
                        "line {line_no}: field 'status' must be string"
                    )));
                    continue;
                }
            };
            let status = match TaskState::from_str(raw_status) {
                Ok(s) => s,
                Err(e) => {
                    errors.push(redact_secrets(&format!("line {line_no}: {e}")));
                    continue;
                }
            };
            if !status.is_allowed_initial() {
                let err = TaskFsmError::InvalidInitialState(status);
                errors.push(redact_secrets(&format!("line {line_no}: {err}")));
                continue;
            }
            let priority = match obj.get("priority") {
                None | Some(JsonVal::Null) => DEFAULT_PRIORITY,
                Some(JsonVal::Str(p)) => match Priority::from_str(p) {
                    Ok(pr) => pr,
                    Err(e) => {
                        errors.push(redact_secrets(&format!("line {line_no}: {e}")));
                        continue;
                    }
                },
                Some(_) => {
                    errors.push(redact_secrets(&format!(
                        "line {line_no}: field 'priority' must be string"
                    )));
                    continue;
                }
            };
            let depends_on = parse_deps_strict(&obj, tid, line_no, &mut errors).unwrap_or_default();
            let rejected = parse_rejected_strict(&obj, line_no, &mut errors).unwrap_or_default();
            let (_has_att, att_opt) = parse_opt_u32_strict(&obj, "attempts", line_no, &mut errors);
            let (_has_lease, lease_until, lease_invalid) = parse_opt_u64_strict(
                &obj,
                "lease_until",
                tid,
                line_no,
                &mut errors,
                &mut clock_skew,
                true,
            );
            let (_has_retry, retry_after, retry_after_invalid) =
                parse_retry_after_strict(&obj, tid, line_no, &mut clock_skew);
            let owner = parse_opt_str_field(&obj, "owner", line_no, &mut errors)
                .filter(|s| !s.is_empty());
            let evidence =
                parse_opt_str_field(&obj, "evidence", line_no, &mut errors).unwrap_or_default();
            if status.requires_evidence() && evidence.trim().is_empty() {
                missing_evidence.push(redact_secrets(&format!("{tid}:{status}")));
            }
            let title = parse_opt_str_field(&obj, "title", line_no, &mut errors).unwrap_or_default();
            let repo = parse_opt_str_field(&obj, "repo", line_no, &mut errors).unwrap_or_default();
            let (_has_src, src_msgs) = parse_src_msgs_fields(&obj, line_no, &mut errors);
            let src_msg = src_msgs.first().cloned().unwrap_or_default();
            let note = parse_opt_str_field(&obj, "note", line_no, &mut errors).unwrap_or_default();
            let why = parse_opt_str_field(&obj, "why", line_no, &mut errors)
                .map(|s| redact_secrets(&s))
                .unwrap_or_default();
            let falsification = parse_opt_str_field(&obj, "falsification", line_no, &mut errors)
                .map(|s| redact_secrets(&s))
                .unwrap_or_default();
            let (_has_goal, goal) = parse_opt_openspec_text(&obj, "goal", line_no, &mut errors);
            let (_has_scope, scope) = parse_opt_openspec_text(&obj, "scope", line_no, &mut errors);
            let (_has_acc, acceptance) = parse_acceptance_field(&obj, line_no, &mut errors);
            let (_has_adr, adr_ref) = parse_opt_adr_ref(&obj, line_no, &mut errors);

            let rec = TaskRecord {
                id: tid.to_string(),
                title,
                status,
                repo,
                src_msg,
                src_msgs,
                priority,
                depends_on,
                attempts: att_opt.unwrap_or(0),
                owner,
                lease_until,
                retry_after,
                evidence,
                note,
                why,
                falsification,
                rejected,
                created_ts: ts.clone(),
                updated_ts: ts,
                goal,
                scope,
                acceptance,
                adr_ref,
                lease_invalid,
                retry_after_invalid,
            };
            tasks.insert(tid.to_string(), rec);
        } else if op == "set" {
            let Some(rec) = tasks.get_mut(tid) else {
                errors.push(redact_secrets(&format!(
                    "line {line_no}: unknown task id '{tid}'"
                )));
                continue;
            };
            let prev = rec.status;
            let new_status = match obj.get("status") {
                None | Some(JsonVal::Null) => prev,
                Some(JsonVal::Str(raw)) => match TaskState::from_str(raw) {
                    Ok(s) => s,
                    Err(e) => {
                        errors.push(redact_secrets(&format!("line {line_no}: {e}")));
                        continue;
                    }
                },
                Some(_) => {
                    errors.push(redact_secrets(&format!(
                        "line {line_no}: field 'status' must be string"
                    )));
                    continue;
                }
            };
            if new_status != prev && !prev.is_allowed_transition(new_status) {
                illegal_transitions.push(redact_secrets(&format!("{tid}:{prev}->{new_status}")));
            }
            rec.status = new_status;
            if let Some(ev) = parse_opt_str_field(&obj, "evidence", line_no, &mut errors)
                && !ev.trim().is_empty()
            {
                rec.evidence = ev;
            } else if new_status.is_allowed_initial() {
                rec.evidence.clear();
            }
            if new_status.requires_evidence() && rec.evidence.trim().is_empty() {
                missing_evidence.push(redact_secrets(&format!("{tid}:{new_status}")));
            }
            if let Some(note) = parse_opt_str_field(&obj, "note", line_no, &mut errors)
                && !note.is_empty()
            {
                rec.note = note;
            }
            if let Some(why) = parse_opt_str_field(&obj, "why", line_no, &mut errors) {
                rec.why = redact_secrets(&why);
            }
            if let Some(fals) = parse_opt_str_field(&obj, "falsification", line_no, &mut errors) {
                rec.falsification = redact_secrets(&fals);
            }
            let (has_goal, goal_opt) = parse_opt_openspec_text(&obj, "goal", line_no, &mut errors);
            if has_goal {
                rec.goal = goal_opt;
            }
            let (has_scope, scope_opt) =
                parse_opt_openspec_text(&obj, "scope", line_no, &mut errors);
            if has_scope {
                rec.scope = scope_opt;
            }
            let (has_acc, acc_items) = parse_acceptance_field(&obj, line_no, &mut errors);
            if has_acc {
                rec.acceptance = acc_items;
            }
            let (has_adr, adr_opt) = parse_opt_adr_ref(&obj, line_no, &mut errors);
            if has_adr {
                rec.adr_ref = adr_opt;
            }
            match obj.get("priority") {
                None => {}
                Some(JsonVal::Str(p)) => match Priority::from_str(p) {
                    Ok(pr) => rec.priority = pr,
                    Err(e) => errors.push(redact_secrets(&format!("line {line_no}: {e}"))),
                },
                Some(_) => errors.push(redact_secrets(&format!(
                    "line {line_no}: field 'priority' must be string"
                ))),
            }
            if let Some(deps) = parse_deps_strict(&obj, tid, line_no, &mut errors) {
                rec.depends_on = deps;
            }
            let (has_att, att_opt) = parse_opt_u32_strict(&obj, "attempts", line_no, &mut errors);
            if has_att && let Some(a) = att_opt {
                rec.attempts = a;
            }
            if let Some(owner_raw) = parse_opt_str_field(&obj, "owner", line_no, &mut errors) {
                rec.owner = if owner_raw.is_empty() {
                    None
                } else {
                    Some(owner_raw)
                };
            }
            let (has_lease, lease_opt, lease_bad) = parse_opt_u64_strict(
                &obj,
                "lease_until",
                tid,
                line_no,
                &mut errors,
                &mut clock_skew,
                true,
            );
            if has_lease {
                rec.lease_until = lease_opt;
                rec.lease_invalid = lease_bad;
            }
            let (has_retry, retry_opt, retry_bad) =
                parse_retry_after_strict(&obj, tid, line_no, &mut clock_skew);
            if has_retry {
                rec.retry_after = retry_opt;
                rec.retry_after_invalid = retry_bad;
            }
            if let Some(rej) = parse_rejected_strict(&obj, line_no, &mut errors) {
                rec.rejected = rej;
            }
            let (has_src, added_srcs) = parse_src_msgs_fields(&obj, line_no, &mut errors);
            if has_src && !added_srcs.is_empty() {
                let mut seen: BTreeSet<String> = rec.src_msgs.iter().cloned().collect();
                for mid in added_srcs {
                    if seen.insert(mid.clone()) {
                        rec.src_msgs.push(mid);
                    }
                }
                if rec.src_msgs.len() > MAX_SRC_MSGS {
                    errors.push(redact_secrets(&format!(
                        "line {line_no}: task '{tid}' exceeds max src_msgs ({} > {MAX_SRC_MSGS})",
                        rec.src_msgs.len()
                    )));
                    rec.src_msgs.truncate(MAX_SRC_MSGS);
                }
                rec.src_msg = rec.src_msgs.first().cloned().unwrap_or_default();
            }
            if !ts.is_empty() {
                rec.updated_ts = ts;
            }
        } else {
            errors.push(redact_secrets(&format!("line {line_no}: unknown op '{op}'")));
        }
    }

    let mut wip_by_repo: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, rec) in &tasks {
        if rec.status.is_wip_active() {
            wip_by_repo
                .entry(normalize_repo(&rec.repo))
                .or_default()
                .push(id.clone());
        }
        if let Some(now_epoch_s) = now_opt {
            if !rec.lease_invalid
                && let Some(lu) = rec.lease_until
                && lu > now_epoch_s.saturating_add(LEASE_TTL_MAX_S)
            {
                clock_skew.push(redact_secrets(&format!(
                    "{id}:lease_until={lu} exceeds max TTL horizon"
                )));
            }
            if !rec.retry_after_invalid
                && let Some(ra) = rec.retry_after
                && ra > now_epoch_s.saturating_add(BACKOFF_MAX_S)
            {
                clock_skew.push(redact_secrets(&format!(
                    "{id}:retry_after={ra} exceeds max backoff horizon"
                )));
            }
        }
    }
    let wip_violations: Vec<String> = wip_by_repo
        .into_iter()
        .filter_map(|(repo, ids)| {
            if ids.len() > 1 {
                Some(redact_secrets(&format!("{repo}:{}", ids.join(","))))
            } else {
                None
            }
        })
        .collect();

    let sched = pick_next_ready(&tasks, now_opt.unwrap_or(0));
    let cycles: Vec<String> = sched
        .cycles
        .into_iter()
        .map(|id| redact_secrets(&id))
        .collect();

    let ok = errors.is_empty()
        && clock_skew.is_empty()
        && missing_evidence.is_empty()
        && illegal_transitions.is_empty()
        && wip_violations.is_empty()
        && cycles.is_empty();

    let report = LedgerReport {
        ok,
        total_lines,
        task_count: tasks.len(),
        errors,
        clock_skew,
        missing_evidence,
        illegal_transitions,
        wip_violations,
        cycles,
    };
    (tasks, report)
}

/// Replays JSONL content in memory, checking missing trailing newline and splitting strictly on `\n`.
/// When `now_opt` is `Some(now)`, checks `lease_until`/`retry_after` horizons against `now`;
/// when `None`, omits wall-clock horizon checks while still flagging malformed timestamp fields.
pub fn replay_jsonl_str_opt(
    content: &str,
    now_opt: Option<u64>,
) -> (BTreeMap<String, TaskRecord>, LedgerReport) {
    let missing_nl = !content.is_empty() && !content.ends_with('\n');
    let body = content.strip_suffix('\n').unwrap_or(content);
    let lines = if body.is_empty() {
        Vec::new()
    } else {
        body.split('\n')
            .map(|l| {
                if l.len() as u64 > MAX_LINE_BYTES {
                    Err(format!("line exceeds {MAX_LINE_BYTES} bytes"))
                } else {
                    Ok(l.to_string())
                }
            })
            .collect()
    };
    let (tasks, mut rep) = replay_lines(lines.into_iter(), now_opt);
    if missing_nl {
        rep.errors
            .insert(0, "missing trailing newline (possible truncated tail)".to_string());
        rep.ok = false;
    }
    (tasks, rep)
}

/// Replays JSONL content in memory, checking missing trailing newline and splitting strictly on `\n`.
pub fn replay_jsonl_str(
    content: &str,
    now_epoch_s: u64,
) -> (BTreeMap<String, TaskRecord>, LedgerReport) {
    replay_jsonl_str_opt(content, Some(now_epoch_s))
}

/// Replays raw JSONL bytes in memory (validating UTF-8 and trailing newline fail-closed).
pub fn replay_jsonl_bytes(
    raw: &[u8],
    now_epoch_s: u64,
) -> (BTreeMap<String, TaskRecord>, LedgerReport) {
    if raw.len() as u64 > MAX_LEDGER_BYTES {
        let rep = LedgerReport {
            ok: false,
            total_lines: 0,
            task_count: 0,
            errors: vec![format!("ledger exceeds max size ({MAX_LEDGER_BYTES} bytes)")],
            clock_skew: Vec::new(),
            missing_evidence: Vec::new(),
            illegal_transitions: Vec::new(),
            wip_violations: Vec::new(),
            cycles: Vec::new(),
        };
        return (BTreeMap::new(), rep);
    }
    match std::str::from_utf8(raw) {
        Ok(text) => replay_jsonl_str(text, now_epoch_s),
        Err(err) => {
            let mut errors = Vec::new();
            if !raw.is_empty() && !raw.ends_with(b"\n") {
                errors.push("missing trailing newline (possible truncated tail)".to_string());
            }
            errors.push(redact_secrets(&format!("invalid UTF-8 sequence: {err}")));
            let rep = LedgerReport {
                ok: false,
                total_lines: 0,
                task_count: 0,
                errors,
                clock_skew: Vec::new(),
                missing_evidence: Vec::new(),
                illegal_transitions: Vec::new(),
                wip_violations: Vec::new(),
                cycles: Vec::new(),
            };
            (BTreeMap::new(), rep)
        }
    }
}

/// Verifies JSONL content in memory with optional wall-clock horizon checking.
pub fn verify_jsonl_str_opt(content: &str, now_opt: Option<u64>) -> LedgerReport {
    replay_jsonl_str_opt(content, now_opt).1
}

/// Verifies JSONL content in memory (accepts legacy `add`/`set` lines lacking new fields).
pub fn verify_jsonl_str(content: &str, now_epoch_s: u64) -> LedgerReport {
    replay_jsonl_str_opt(content, Some(now_epoch_s)).1
}

/// Streaming bounded JSONL reader: zero full-file buffering, exact `MAX_LEDGER_LINES` limit,
/// streaming `MAX_LEDGER_BYTES` enforcement, and missing trailing `\n` detection.
struct BoundedLineReader<R> {
    reader: R,
    buf: Vec<u8>,
    lines_read: usize,
    bytes_read: u64,
    exceeded_max_bytes: bool,
    done: bool,
    missing_trailing_nl: bool,
}

impl<R: BufRead> BoundedLineReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::new(),
            lines_read: 0,
            bytes_read: 0,
            exceeded_max_bytes: false,
            done: false,
            missing_trailing_nl: false,
        }
    }
}

impl<R: BufRead> Iterator for BoundedLineReader<R> {
    type Item = Result<String, String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        self.buf.clear();
        let read_res = (&mut self.reader)
            .take(MAX_LINE_BYTES + 1)
            .read_until(b'\n', &mut self.buf);
        match read_res {
            Err(e) => {
                self.done = true;
                Some(Err(redact_secrets(&format!("read error: {e}"))))
            }
            Ok(0) => {
                self.done = true;
                None
            }
            Ok(n) => {
                self.bytes_read = self.bytes_read.saturating_add(n as u64);
                if self.bytes_read > MAX_LEDGER_BYTES {
                    self.exceeded_max_bytes = true;
                    self.done = true;
                    return Some(Err(format!(
                        "ledger exceeds max size ({MAX_LEDGER_BYTES} bytes)"
                    )));
                }
                if self.lines_read >= MAX_LEDGER_LINES {
                    self.done = true;
                    return Some(Err(format!("line limit exceeded (max={MAX_LEDGER_LINES})")));
                }
                if self.buf.len() as u64 > MAX_LINE_BYTES && self.buf.last() != Some(&b'\n') {
                    self.done = true;
                    return Some(Err(format!("line exceeds {MAX_LINE_BYTES} bytes")));
                }
                if self.buf.last() != Some(&b'\n') {
                    self.missing_trailing_nl = true;
                }
                self.lines_read += 1;
                match std::str::from_utf8(&self.buf) {
                    Ok(s) => Some(Ok(s.to_string())),
                    Err(_) => Some(Err("invalid UTF-8 sequence".to_string())),
                }
            }
        }
    }
}

/// Bounded streaming JSONL reader + verifier refusing symlinks/non-regular files
/// (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` `S_ISREG`), canonicalizing
/// parent dir first for macOS `/var -> private/var` safety, bounding stream reads to
/// `MAX_LEDGER_BYTES + 1`, and redacting secrets/IPs in errors.
/// When `now_opt` is `Some(now)`, checks `lease_until`/`retry_after` horizons against `now`;
/// when `None`, omits wall-clock horizon checks while still reporting malformed timestamps.
pub fn replay_jsonl_file_opt(
    path: &Path,
    now_opt: Option<u64>,
) -> Result<(BTreeMap<String, TaskRecord>, LedgerReport), TaskFsmError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        TaskFsmError::Io(redact_secrets(&format!("cannot stat {}: {e}", path.display())))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(TaskFsmError::Io(redact_secrets(
            "refusing non-regular or symlink ledger",
        )));
    }
    let open_target = match (path.parent(), path.file_name()) {
        (Some(parent), Some(leaf)) if !parent.as_os_str().is_empty() => {
            fs::canonicalize(parent)
                .map(|cp| cp.join(leaf))
                .unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    };
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    let file = opts.open(&open_target).map_err(|e| {
        TaskFsmError::Io(redact_secrets(&format!("cannot open {}: {e}", path.display())))
    })?;
    let fmeta = file.metadata().map_err(|e| {
        TaskFsmError::Io(redact_secrets(&format!("cannot fstat {}: {e}", path.display())))
    })?;
    if !fmeta.is_file() {
        return Err(TaskFsmError::Io(redact_secrets(
            "refusing non-regular ledger file",
        )));
    }
    if fmeta.len() > MAX_LEDGER_BYTES {
        return Err(TaskFsmError::LedgerError(redact_secrets(&format!(
            "ledger exceeds max size ({MAX_LEDGER_BYTES} bytes)"
        ))));
    }
    let mut reader = BoundedLineReader::new(BufReader::new(file.take(MAX_LEDGER_BYTES + 1)));
    let (tasks, mut rep) = replay_lines(&mut reader, now_opt);
    if reader.exceeded_max_bytes {
        return Err(TaskFsmError::LedgerError(redact_secrets(&format!(
            "ledger exceeds max size ({MAX_LEDGER_BYTES} bytes)"
        ))));
    }
    if reader.missing_trailing_nl {
        rep.errors
            .insert(0, "missing trailing newline (possible truncated tail)".to_string());
        rep.ok = false;
    }
    Ok((tasks, rep))
}

/// Bounded streaming JSONL reader + verifier with mandatory wall-clock horizon checking.
pub fn replay_jsonl_file(
    path: &Path,
    now_epoch_s: u64,
) -> Result<(BTreeMap<String, TaskRecord>, LedgerReport), TaskFsmError> {
    replay_jsonl_file_opt(path, Some(now_epoch_s))
}

/// Bounded streaming JSONL verifier with optional wall-clock horizon checking.
pub fn verify_jsonl_opt(path: &Path, now_opt: Option<u64>) -> Result<LedgerReport, TaskFsmError> {
    replay_jsonl_file_opt(path, now_opt).map(|(_, rep)| rep)
}

/// Bounded streaming JSONL verifier refusing symlinks/non-regular files (with `O_NOFOLLOW | O_NONBLOCK`)
/// and redacting all secrets and private/CGNAT IPv4 addresses in errors.
pub fn verify_jsonl(path: &Path, now_epoch_s: u64) -> Result<LedgerReport, TaskFsmError> {
    replay_jsonl_file_opt(path, Some(now_epoch_s)).map(|(_, rep)| rep)
}

fn push_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_opt_u64(out: &mut String, val: Option<u64>) {
    match val {
        Some(n) => out.push_str(&n.to_string()),
        None => out.push_str("null"),
    }
}

/// Emits canonical sorted-key JSON for `pure-fsm task-conformance` verification.
pub fn task_conformance_report_json() -> Result<String, TaskFsmError> {
    let mut out = String::with_capacity(8192);

    out.push_str("{\"allowed_initial_states\":[");
    for (i, st) in ALLOWED_INITIAL_STATES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, st.as_str());
    }

    out.push_str("],\"backoff_cases\":[");
    for (i, bc) in CONFORMANCE_BACKOFF_CASES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let got = compute_backoff_s(bc.attempts);
        if got != bc.expected_s {
            return Err(TaskFsmError::LedgerError(format!(
                "backoff mismatch for attempts={}: got {got}, expected {}",
                bc.attempts, bc.expected_s
            )));
        }
        out.push_str("{\"attempts\":");
        out.push_str(&bc.attempts.to_string());
        out.push_str(",\"backoff_s\":");
        out.push_str(&got.to_string());
        out.push('}');
    }

    out.push_str("],\"derived_states\":[");
    for (i, ds) in ALL_DERIVED_STATES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, ds.as_str());
    }

    out.push_str("],\"events\":[");
    for (i, ev) in ALL_TASK_EVENTS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, ev.as_str());
    }

    out.push_str("],\"invalid_inputs\":{");
    let mut inv_sorted: Vec<&str> = CONFORMANCE_INVALID_INPUTS.to_vec();
    inv_sorted.sort_unstable();
    for (i, inp) in inv_sorted.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let verdict = if TaskState::from_str(inp).is_err() {
            "ERR"
        } else {
            "OK"
        };
        push_json_str(&mut out, inp);
        out.push(':');
        push_json_str(&mut out, verdict);
    }

    out.push_str("},\"legacy_replay_cases\":[");
    for (i, lc) in CONFORMANCE_LEGACY_REPLAY_CASES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let line_iter = lc.lines.iter().map(|s| Ok((*s).to_string()));
        let (tasks, rep) = replay_lines(line_iter, Some(1_800_000_000));
        if rep.ok != lc.expected_ok {
            return Err(TaskFsmError::LedgerError(format!(
                "legacy replay mismatch for {}: got {}, expected {}",
                lc.case_id, rep.ok, lc.expected_ok
            )));
        }
        out.push_str("{\"case_id\":");
        push_json_str(&mut out, lc.case_id);
        out.push_str(",\"ok\":");
        out.push_str(if rep.ok { "true" } else { "false" });
        out.push_str(",\"tasks\":{");
        for (ti, (tid, rec)) in tasks.iter().enumerate() {
            if ti > 0 {
                out.push(',');
            }
            push_json_str(&mut out, tid);
            out.push_str(":{\"attempts\":");
            out.push_str(&rec.attempts.to_string());
            out.push_str(",\"depends_on\":[");
            push_str_array(&mut out, &rec.depends_on);
            out.push_str("],\"evidence\":");
            push_json_str(&mut out, &rec.evidence);
            out.push_str(",\"lease_until\":");
            push_opt_u64(&mut out, rec.lease_until);
            out.push_str(",\"owner\":");
            push_opt_str(&mut out, rec.owner.as_deref());
            out.push_str(",\"priority\":");
            push_json_str(&mut out, rec.priority.as_str());
            out.push_str(",\"rejected\":[");
            push_str_array(&mut out, &rec.rejected);
            out.push_str("],\"repo\":");
            push_json_str(&mut out, &rec.repo);
            out.push_str(",\"retry_after\":");
            push_opt_u64(&mut out, rec.retry_after);
            out.push_str(",\"status\":");
            push_json_str(&mut out, rec.status.as_str());
            out.push('}');
        }
        out.push_str("}}");
    }

    out.push_str("],\"limits\":{");
    out.push_str(&format!(
        "\"backoff_base_s\":{BACKOFF_BASE_S},\"backoff_max_s\":{BACKOFF_MAX_S},\"lease_ttl_default_s\":{LEASE_TTL_DEFAULT_S},\"lease_ttl_max_s\":{LEASE_TTL_MAX_S},\"lease_ttl_min_s\":{LEASE_TTL_MIN_S},\"max_attempts\":{MAX_ATTEMPTS},\"max_deps\":{MAX_DEPS},\"max_rejected\":{MAX_REJECTED}"
    ));

    out.push_str("},\"priorities\":{");
    for (i, p) in ALL_PRIORITIES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, p.as_str());
        out.push(':');
        out.push_str(&p.rank().to_string());
    }

    out.push_str("},\"schedule_cases\":[");
    for (i, sc) in CONFORMANCE_SCHEDULE_CASES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let mut map = BTreeMap::new();
        for t in sc.tasks {
            map.insert(
                t.id.to_string(),
                TaskRecord {
                    id: t.id.to_string(),
                    title: String::new(),
                    status: t.status,
                    repo: t.repo.to_string(),
                    src_msg: String::new(),
                    src_msgs: Vec::new(),
                    priority: t.priority,
                    depends_on: t.depends_on.iter().map(|d| (*d).to_string()).collect(),
                    attempts: 0,
                    owner: None,
                    lease_until: None,
                    retry_after: t.retry_after,
                    evidence: String::new(),
                    note: String::new(),
                    why: String::new(),
                    falsification: String::new(),
                    rejected: Vec::new(),
                    created_ts: t.created_ts.to_string(),
                    updated_ts: t.created_ts.to_string(),
                    goal: None,
                    scope: None,
                    acceptance: Vec::new(),
                    adr_ref: None,
                    lease_invalid: false,
                    retry_after_invalid: false,
                },
            );
        }
        let decision = pick_next_ready(&map, sc.now_epoch_s);
        if decision.next_ready.as_deref() != sc.expected_next_ready {
            return Err(TaskFsmError::LedgerError(format!(
                "schedule mismatch for {}: got {:?}, expected {:?}",
                sc.case_id, decision.next_ready, sc.expected_next_ready
            )));
        }
        out.push_str("{\"case_id\":");
        push_json_str(&mut out, sc.case_id);
        out.push_str(",\"derived\":{");
        for (di, (tid, ds)) in decision.derived.iter().enumerate() {
            if di > 0 {
                out.push(',');
            }
            push_json_str(&mut out, tid);
            out.push(':');
            push_json_str(&mut out, ds.as_str());
        }
        out.push_str("},\"next_ready\":");
        push_opt_str(&mut out, decision.next_ready.as_deref());
        out.push_str(",\"wip_locked_repos\":[");
        let locked: Vec<String> = decision.wip_locked_repos.into_iter().collect();
        push_str_array(&mut out, &locked);
        out.push_str("]}");
    }

    out.push_str("],\"spec_sha256\":");
    push_json_str(&mut out, TASK_FSM_SPEC_SHA256);

    out.push_str(",\"states\":[");
    for (i, st) in ALL_TASK_STATES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, st.as_str());
    }

    out.push_str("],\"transition_matrix\":{");
    let mut matrix_keys: Vec<(TaskState, TaskState)> = Vec::with_capacity(36);
    for src in ALL_TASK_STATES {
        for dst in ALL_TASK_STATES {
            matrix_keys.push((src, dst));
        }
    }
    matrix_keys.sort_by_key(|(s, d)| (s.as_str(), d.as_str()));
    for (i, (src, dst)) in matrix_keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, &format!("{}->{}", src.as_str(), dst.as_str()));
        out.push(':');
        push_json_str(
            &mut out,
            if src.is_allowed_transition(*dst) {
                "ALLOW"
            } else {
                "DENY"
            },
        );
    }

    out.push_str("},\"transition_steps\":[");
    for (i, st) in CONFORMANCE_TRANSITION_STEPS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let rec = TaskRecord {
            id: "cv".to_string(),
            title: "conformance".to_string(),
            status: st.initial_status,
            repo: st.repo.to_string(),
            src_msg: String::new(),
            src_msgs: Vec::new(),
            priority: DEFAULT_PRIORITY,
            depends_on: Vec::new(),
            attempts: st.initial_attempts,
            owner: st.initial_owner.map(str::to_string),
            lease_until: st.initial_lease_until,
            retry_after: None,
            evidence: st.initial_evidence.to_string(),
            note: String::new(),
            why: String::new(),
            falsification: String::new(),
            rejected: Vec::new(),
            created_ts: "2026-12-30T00:00:00Z".to_string(),
            updated_ts: "2026-12-30T00:00:00Z".to_string(),
            goal: None,
            scope: None,
            acceptance: Vec::new(),
            adr_ref: None,
            lease_invalid: false,
            retry_after_invalid: false,
        };
        let mut all = BTreeMap::new();
        all.insert(rec.id.clone(), rec.clone());
        if let Some(wip_repo) = st.other_wip_repo {
            all.insert(
                "other-wip".to_string(),
                TaskRecord {
                    id: "other-wip".to_string(),
                    title: "other".to_string(),
                    status: TaskState::Review,
                    repo: wip_repo.to_string(),
                    src_msg: String::new(),
                    src_msgs: Vec::new(),
                    priority: DEFAULT_PRIORITY,
                    depends_on: Vec::new(),
                    attempts: 0,
                    owner: None,
                    lease_until: None,
                    retry_after: None,
                    evidence: String::new(),
                    note: String::new(),
                    why: String::new(),
                    falsification: String::new(),
                    rejected: Vec::new(),
                    created_ts: "2026-12-30T00:00:00Z".to_string(),
                    updated_ts: "2026-12-30T00:00:00Z".to_string(),
                    goal: None,
                    scope: None,
                    acceptance: Vec::new(),
                    adr_ref: None,
                    lease_invalid: false,
                    retry_after_invalid: false,
                },
            );
        }
        let req = TransitionRequest {
            event: st.event,
            target_state: st.target_state,
            now_epoch_s: st.now_epoch_s,
            owner: st.owner,
            lease_ttl_s: st.lease_ttl_s,
            evidence: st.evidence,
            reason: st.reason,
            note: None,
        };
        let (ok, err_kind, out_rec) = match apply_transition(&rec, &req, &all) {
            Ok(nxt) => (true, None, nxt),
            Err(e) => (false, Some(e.kind()), rec),
        };
        if ok != st.expected_ok
            || err_kind != st.expected_error_kind
            || out_rec.status != st.expected_status
            || out_rec.attempts != st.expected_attempts
            || out_rec.evidence != st.expected_evidence
            || out_rec.owner.as_deref() != st.expected_owner
            || out_rec.lease_until != st.expected_lease_until
            || out_rec.retry_after != st.expected_retry_after
            || out_rec.rejected.len() != st.expected_rejected_len
        {
            return Err(TaskFsmError::LedgerError(format!(
                "transition vector '{}' mismatch: got ok={ok} err={err_kind:?} status={} attempts={}",
                st.case_id, out_rec.status, out_rec.attempts
            )));
        }
        out.push_str("{\"attempts\":");
        out.push_str(&out_rec.attempts.to_string());
        out.push_str(",\"case_id\":");
        push_json_str(&mut out, st.case_id);
        out.push_str(",\"error_kind\":");
        push_opt_str(&mut out, err_kind);
        out.push_str(",\"event\":");
        push_json_str(&mut out, st.event.as_str());
        out.push_str(",\"evidence\":");
        push_json_str(&mut out, &out_rec.evidence);
        out.push_str(",\"lease_until\":");
        push_opt_u64(&mut out, out_rec.lease_until);
        out.push_str(",\"ok\":");
        out.push_str(if ok { "true" } else { "false" });
        out.push_str(",\"owner\":");
        push_opt_str(&mut out, out_rec.owner.as_deref());
        out.push_str(",\"rejected_len\":");
        out.push_str(&out_rec.rejected.len().to_string());
        out.push_str(",\"retry_after\":");
        push_opt_u64(&mut out, out_rec.retry_after);
        out.push_str(",\"status\":");
        push_json_str(&mut out, out_rec.status.as_str());
        out.push('}');
    }

    out.push_str("],\"version\":");
    out.push_str(&TASK_FSM_VERSION.to_string());

    out.push_str(",\"wip_active_states\":[");
    for (i, st) in WIP_ACTIVE_STATES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, st.as_str());
    }
    out.push_str("]}\n");
    Ok(out)
}
