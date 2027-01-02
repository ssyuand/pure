//! High-level task ledger commands, validation, inbox resolution, and redacted git mirror.

use crate::format::{
    age_hours, find_unmet_deps, iso_utc_from_epoch, push_opt_str_json, push_str_vec_json,
    push_task_json, render_list_json, render_list_table, render_show, render_show_json,
    render_tree, render_tree_json, round2, sanitize_terminal_text, status_rank, stdout_use_color,
};
use crate::storage::{
    LedgerLock, StorageError, append_blob_unlocked, ensure_regular_or_absent, read_bytes_strict,
    sha256_regular_file, validate_dst_path, write_atomic_0600,
};
use pure_common::cmd::run_cmd_timeout;
use pure_common::fs::{expand_tilde, home_dir};
use pure_common::json::{parse_strict, push_json_str};
use pure_common::sha256::sha256_hex;
use pure_common::time::parse_iso_epoch;
use pure_fsm::task_fsm::{
    AcceptanceItem, DEFAULT_PRIORITY, LEASE_TTL_DEFAULT_S, LEASE_TTL_MAX_S,
    LEASE_TTL_MIN_S, LedgerReport, MAX_ACCEPTANCE, MAX_ATTEMPTS, MAX_DEPS, MAX_LEDGER_BYTES,
    MAX_LEDGER_LINES, MAX_LINE_BYTES, MAX_REJECTED, MAX_SRC_MSGS, Priority, TaskEvent, TaskRecord,
    TaskState, compute_backoff_s, detect_cycles, has_disallowed_control_chars, is_valid_adr_ref,
    is_valid_task_id, normalize_repo, normalize_src_msg_id, parse_rfc3339_utc,
    pick_next_ready_filtered, replay_jsonl_bytes,
};
use pure_fsm::{has_pem_private_key_begin, redact_secrets};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_CALENDAR_EPOCH: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const GIT_COMMIT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn fail(exit_code: u8, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn with_stdout(exit_code: u8, stdout: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }
}

pub fn default_ledger_path() -> PathBuf {
    home_dir().join(".local/share/chief/tasks.jsonl")
}

pub fn default_inbox_path() -> PathBuf {
    home_dir().join(".local/share/chief-discord/inbox.jsonl")
}

pub fn resolve_ledger(cli_ledger: Option<&str>) -> PathBuf {
    if let Some(raw) = cli_ledger {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed);
        }
    }
    if let Ok(env_val) = env::var("PURE_TASKS_LEDGER") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed);
        }
    }
    default_ledger_path()
}

pub fn now_epoch_utc() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn parse_now_epoch(raw: Option<&str>) -> Result<u64, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(now_epoch_utc());
    };
    let ep = if s.is_ascii() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u64>()
            .map_err(|_| format!("--now timestamp out of range: '{s}'"))?
    } else {
        let parsed = parse_rfc3339_utc(s).map_err(|_| {
            format!("invalid --now value '{s}' (expected epoch seconds or RFC3339 UTC)")
        })?;
        if parsed < 0 {
            return Err(format!("--now timestamp out of range: '{s}'"));
        }
        parsed as u64
    };
    if ep > MAX_CALENDAR_EPOCH {
        return Err(format!("--now timestamp out of range: '{s}'"));
    }
    Ok(ep)
}

pub fn validate_id(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if !is_valid_task_id(clean) {
        return Err(format!(
            "invalid task id '{}' (expected [A-Za-z0-9._-]{{1,80}})",
            redact_secrets(raw)
        ));
    }
    Ok(clean.to_string())
}

pub fn parse_depends_on_args(
    values: Option<&[String]>,
    owner_id: &str,
) -> Result<Option<Vec<String>>, String> {
    let Some(vals) = values else {
        return Ok(None);
    };
    let mut deps = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in vals {
        for part in raw.split(',') {
            let clean = part.trim();
            if clean.is_empty() {
                continue;
            }
            let dep_id = validate_id(clean)?;
            if dep_id == owner_id {
                return Err(format!("self dependency on task '{owner_id}'"));
            }
            if seen.insert(dep_id.clone()) {
                deps.push(dep_id);
            }
        }
    }
    if deps.len() > MAX_DEPS {
        return Err(format!("too many dependencies: {} > {MAX_DEPS}", deps.len()));
    }
    Ok(Some(deps))
}

pub fn parse_src_msg_args(
    values: Option<&[String]>,
    allow_empty: bool,
) -> Result<Vec<String>, String> {
    let Some(vals) = values else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in vals {
        let s = raw.trim();
        if s.is_empty() {
            if !allow_empty {
                return Err("empty --src-msg value".to_string());
            }
            continue;
        }
        let parts: Vec<&str> = s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if parts.is_empty() {
            return Err(format!("invalid --src-msg value '{}'", redact_secrets(raw)));
        }
        for part in parts {
            let mid = normalize_src_msg_id(part).ok_or_else(|| {
                format!(
                    "invalid src_msg id '{}' (expected [A-Za-z0-9._-]{{1,80}})",
                    redact_secrets(part)
                )
            })?;
            if seen.insert(mid.clone()) {
                ids.push(mid);
            }
        }
    }
    if ids.is_empty() && !allow_empty {
        return Err("at least one valid --src-msg id is required".to_string());
    }
    if ids.len() > MAX_SRC_MSGS {
        return Err(format!("too many src_msgs: {} > {MAX_SRC_MSGS}", ids.len()));
    }
    Ok(ids)
}

pub fn parse_acceptance_add_args(values: &[String]) -> Result<Vec<AcceptanceItem>, String> {
    if values.len() > MAX_ACCEPTANCE {
        return Err(format!(
            "too many acceptance items: {} > {MAX_ACCEPTANCE}",
            values.len()
        ));
    }
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        if has_disallowed_control_chars(raw) {
            return Err("acceptance criterion must not contain control characters".to_string());
        }
        let text = redact_secrets(raw.trim());
        if text.is_empty() {
            return Err("acceptance criterion must be non-empty".to_string());
        }
        out.push(AcceptanceItem { text, done: false });
    }
    Ok(out)
}

pub fn parse_one_based_indices(values: &[String], flag: &str) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in values {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let idx = trimmed
                .parse::<usize>()
                .map_err(|_| format!("invalid {flag} index '{trimmed}' (expected 1-based integer)"))?;
            if idx == 0 {
                return Err(format!("invalid {flag} index 0 (indices are 1-based)"));
            }
            if seen.insert(idx) {
                out.push(idx);
            }
        }
    }
    Ok(out)
}

pub fn validate_adr_opt(raw: Option<&str>) -> Result<Option<Option<String>>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(Some(None));
    }
    if !is_valid_adr_ref(trimmed) {
        return Err(format!(
            "invalid --adr '{}' (expected ADR-0001..ADR-9999)",
            redact_secrets(trimmed)
        ));
    }
    Ok(Some(Some(trimmed.to_string())))
}

pub fn find_wip_conflict(
    tasks: &BTreeMap<String, TaskRecord>,
    repo: &str,
    exclude_id: &str,
) -> Option<String> {
    let norm = normalize_repo(repo);
    for (id, rec) in tasks {
        if id == exclude_id {
            continue;
        }
        if rec.status.is_wip_active() && normalize_repo(&rec.repo) == norm {
            return Some(id.clone());
        }
    }
    None
}

fn validate_cycle_free(
    tasks: &BTreeMap<String, TaskRecord>,
    tid: &str,
    deps: &[String],
) -> Result<(), String> {
    let mut sim = tasks.clone();
    if let Some(existing) = sim.get_mut(tid) {
        existing.depends_on = deps.to_vec();
    } else {
        sim.insert(
            tid.to_string(),
            TaskRecord {
                id: tid.to_string(),
                title: String::new(),
                status: TaskState::Backlog,
                repo: String::new(),
                src_msg: String::new(),
                src_msgs: Vec::new(),
                priority: DEFAULT_PRIORITY,
                depends_on: deps.to_vec(),
                attempts: 0,
                owner: None,
                lease_until: None,
                retry_after: None,
                evidence: String::new(),
                note: String::new(),
                why: String::new(),
                falsification: String::new(),
                rejected: Vec::new(),
                created_ts: String::new(),
                updated_ts: String::new(),
                goal: None,
                scope: None,
                acceptance: Vec::new(),
                adr_ref: None,
                lease_invalid: false,
                retry_after_invalid: false,
            },
        );
    }
    let cycles = detect_cycles(&sim);
    if cycles.contains(tid) {
        let list: Vec<String> = cycles.into_iter().collect();
        return Err(format!(
            "dependency cycle detected involving '{tid}' (cycle set: {})",
            list.join(",")
        ));
    }
    Ok(())
}

pub fn load_ledger(
    ledger: &Path,
    now_epoch_s: u64,
) -> Result<(BTreeMap<String, TaskRecord>, LedgerReport), StorageError> {
    match read_bytes_strict(ledger, MAX_LEDGER_BYTES as usize, "ledger")? {
        None => {
            let empty_rep = LedgerReport {
                ok: true,
                total_lines: 0,
                task_count: 0,
                errors: Vec::new(),
                clock_skew: Vec::new(),
                missing_evidence: Vec::new(),
                illegal_transitions: Vec::new(),
                wip_violations: Vec::new(),
                cycles: Vec::new(),
            };
            Ok((BTreeMap::new(), empty_rep))
        }
        Some(raw) => Ok(replay_jsonl_bytes(&raw, now_epoch_s)),
    }
}

fn check_corrupt_ledger(rep: &LedgerReport) -> Option<String> {
    if !rep.errors.is_empty() {
        Some(format!(
            "error: refusing append to corrupt ledger ({} issue(s)): {} | fix=inspect with 'pure-tasks check' and repair tail before retrying\n",
            rep.errors.len(),
            rep.errors[0]
        ))
    } else {
        None
    }
}

fn push_event_line_checked(lines_blob: &mut Vec<u8>, json_obj: &str) -> Result<(), String> {
    let total_len = json_obj.len() + 1;
    if total_len as u64 > MAX_LINE_BYTES {
        return Err(format!("serialized event exceeds {MAX_LINE_BYTES} bytes"));
    }
    parse_strict(json_obj).map_err(|e| format!("internal error: invalid event JSON: {e}"))?;
    lines_blob.extend_from_slice(json_obj.as_bytes());
    lines_blob.push(b'\n');
    Ok(())
}

fn push_acceptance_items_json(out: &mut String, items: &[AcceptanceItem]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"text\":");
        push_json_str(out, &item.text);
        out.push_str(",\"done\":");
        out.push_str(if item.done { "true" } else { "false" });
        out.push('}');
    }
    out.push(']');
}

fn check_event_allowed(event: TaskEvent, from: TaskState, to: TaskState) -> Result<(), String> {
    let allowed_from: &[TaskState] = match event {
        TaskEvent::Create => &[],
        TaskEvent::Promote => &[TaskState::Backlog],
        TaskEvent::Claim => &[TaskState::Backlog, TaskState::Open],
        TaskEvent::SubmitReview => &[TaskState::Open],
        TaskEvent::Approve => &[TaskState::Review],
        TaskEvent::Reject => &[TaskState::Review],
        TaskEvent::BlockOwner => &[TaskState::Backlog, TaskState::Open, TaskState::Review],
        TaskEvent::Unblock => &[TaskState::BlockedOwner],
        TaskEvent::Complete | TaskEvent::Drop => &[
            TaskState::Backlog,
            TaskState::BlockedOwner,
            TaskState::Open,
            TaskState::Review,
        ],
        TaskEvent::Reopen => &[TaskState::Done, TaskState::Dropped],
        TaskEvent::ExpireLease => &[TaskState::Open],
    };
    let allowed_to: &[TaskState] = match event {
        TaskEvent::Create | TaskEvent::Reopen => {
            &[TaskState::Backlog, TaskState::BlockedOwner, TaskState::Open]
        }
        TaskEvent::Promote | TaskEvent::Claim => &[TaskState::Open],
        TaskEvent::SubmitReview => &[TaskState::Review],
        TaskEvent::Approve | TaskEvent::Complete => &[TaskState::Done],
        TaskEvent::Reject | TaskEvent::ExpireLease => {
            &[TaskState::Backlog, TaskState::BlockedOwner]
        }
        TaskEvent::BlockOwner => &[TaskState::BlockedOwner],
        TaskEvent::Unblock => &[TaskState::Backlog, TaskState::Open],
        TaskEvent::Drop => &[TaskState::Dropped],
    };
    if !allowed_from.contains(&from) {
        return Err(format!("invalid task event '{event}' from state '{from}'"));
    }
    if !allowed_to.contains(&to) {
        return Err(format!("invalid target state '{to}' for event '{event}'"));
    }
    if !from.is_allowed_transition(to) {
        return Err(format!("invalid task transition: {from} -> {to}"));
    }
    Ok(())
}

// --- Command structs ---

#[derive(Debug, Clone)]
pub struct AddArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub title: String,
    pub src_msg: Option<Vec<String>>,
    pub repo: String,
    pub status: String,
    pub priority: String,
    pub depends_on: Option<Vec<String>>,
    pub why: String,
    pub falsification: String,
    pub note: String,
    pub goal: Option<String>,
    pub scope: Option<String>,
    pub acceptance: Vec<String>,
    pub adr: Option<String>,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_add(args: &AddArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let status = match TaskState::from_str(&args.status) {
        Ok(st) if st.is_allowed_initial() => st,
        _ => {
            return CmdOutput::fail(
                2,
                format!("error: invalid initial status '{}' (expected backlog|open|blocked_owner)\n", redact_secrets(&args.status)),
            );
        }
    };
    let priority = match Priority::from_str(&args.priority) {
        Ok(p) => p,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let deps = match parse_depends_on_args(args.depends_on.as_deref(), &tid) {
        Ok(d) => d.unwrap_or_default(),
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let src_msgs = match parse_src_msg_args(args.src_msg.as_deref(), true) {
        Ok(s) => s,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let acceptance = match parse_acceptance_add_args(&args.acceptance) {
        Ok(a) => a,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let adr_ref = match validate_adr_opt(args.adr.as_deref()) {
        Ok(Some(v)) => v,
        Ok(None) => None,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let title = redact_secrets(args.title.trim());
    if title.is_empty() {
        return CmdOutput::fail(2, "error: --title must be non-empty\n");
    }
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let repo = redact_secrets(args.repo.trim());
    let src_msg = src_msgs.first().cloned().unwrap_or_default();
    let why = redact_secrets(args.why.trim());
    let falsification = redact_secrets(args.falsification.trim());
    let note = redact_secrets(args.note.trim());
    if let Some(raw_goal) = args.goal.as_deref()
        && has_disallowed_control_chars(raw_goal)
    {
        return CmdOutput::fail(2, "error: --goal must not contain control characters\n");
    }
    if let Some(raw_scope) = args.scope.as_deref()
        && has_disallowed_control_chars(raw_scope)
    {
        return CmdOutput::fail(2, "error: --scope must not contain control characters\n");
    }
    let goal = args
        .goal
        .as_deref()
        .map(|s| redact_secrets(s.trim()))
        .filter(|s| !s.is_empty());
    let scope = args
        .scope
        .as_deref()
        .map(|s| redact_secrets(s.trim()))
        .filter(|s| !s.is_empty());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    if let Some(existing) = tasks.get(&tid) {
        return CmdOutput::fail(
            1,
            format!(
                "error: task '{tid}' already exists (status={}) | fix=use 'set --id' to update or choose a new id\n",
                existing.status
            ),
        );
    }
    if !deps.is_empty()
        && let Err(e) = validate_cycle_free(&tasks, &tid, &deps)
    {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if status.is_wip_active() {
        let unmet = find_unmet_deps(&tasks, &deps);
        if !unmet.is_empty() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: unmet dependencies for '{tid}': {} | fix=use --status backlog or complete prerequisite task(s) with --evidence first\n",
                    unmet.join(",")
                ),
            );
        }
        let norm_repo = normalize_repo(&repo);
        if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
            return CmdOutput::fail(
                2,
                format!(
                    "error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}' | fix=use --status backlog or close the active task first\n"
                ),
            );
        }
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"add\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"title\":");
    push_json_str(&mut ev, &title);
    ev.push_str(",\"status\":");
    push_json_str(&mut ev, status.as_str());
    ev.push_str(",\"src_msg\":");
    push_json_str(&mut ev, &src_msg);
    ev.push_str(",\"src_msgs\":[");
    push_str_vec_json(&mut ev, &src_msgs);
    ev.push_str("],\"repo\":");
    push_json_str(&mut ev, &repo);
    ev.push_str(",\"priority\":");
    push_json_str(&mut ev, priority.as_str());
    ev.push_str(",\"depends_on\":[");
    push_str_vec_json(&mut ev, &deps);
    ev.push_str("],\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !why.is_empty() {
        ev.push_str(",\"why\":");
        push_json_str(&mut ev, &why);
    }
    if !falsification.is_empty() {
        ev.push_str(",\"falsification\":");
        push_json_str(&mut ev, &falsification);
    }
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if let Some(ref g) = goal {
        ev.push_str(",\"goal\":");
        push_json_str(&mut ev, g);
    }
    if let Some(ref s) = scope {
        ev.push_str(",\"scope\":");
        push_json_str(&mut ev, s);
    }
    if !acceptance.is_empty() {
        ev.push_str(",\"acceptance\":");
        push_acceptance_items_json(&mut ev, &acceptance);
    }
    if let Some(ref adr) = adr_ref {
        ev.push_str(",\"adr_ref\":");
        push_json_str(&mut ev, adr);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("ADDED {tid} status={status}\n"))
}

#[derive(Debug, Clone)]
pub struct SetArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub status: Option<String>,
    pub src_msg: Option<Vec<String>>,
    pub evidence: String,
    pub note: String,
    pub priority: Option<String>,
    pub depends_on: Option<Vec<String>>,
    pub why: Option<String>,
    pub falsification: Option<String>,
    pub goal: Option<String>,
    pub scope: Option<String>,
    pub acceptance_add: Vec<String>,
    pub accept_done: Vec<String>,
    pub accept_undone: Vec<String>,
    pub adr: Option<String>,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_set(args: &SetArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let explicit_status = match args.status.as_deref() {
        Some(s) => match TaskState::from_str(s) {
            Ok(st) => Some(st),
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        },
        None => None,
    };
    let priority = match args.priority.as_deref() {
        Some(p) => match Priority::from_str(p) {
            Ok(pr) => Some(pr),
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        },
        None => None,
    };
    let deps = match parse_depends_on_args(args.depends_on.as_deref(), &tid) {
        Ok(d) => d,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let req_srcs = match args.src_msg.as_deref() {
        Some(v) => match parse_src_msg_args(Some(v), false) {
            Ok(s) => Some(s),
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        },
        None => None,
    };
    let add_acc = match parse_acceptance_add_args(&args.acceptance_add) {
        Ok(a) => a,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let done_idxs = match parse_one_based_indices(&args.accept_done, "--accept-done") {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let undone_idxs = match parse_one_based_indices(&args.accept_undone, "--accept-undone") {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    for &idx in &done_idxs {
        if undone_idxs.contains(&idx) {
            return CmdOutput::fail(
                2,
                format!("error: conflicting --accept-done and --accept-undone for index {idx}\n"),
            );
        }
    }
    let adr_update = match validate_adr_opt(args.adr.as_deref()) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let evidence = redact_secrets(args.evidence.trim());
    let note = redact_secrets(args.note.trim());
    let why = args.why.as_deref().map(|s| redact_secrets(s.trim()));
    let falsification = args
        .falsification
        .as_deref()
        .map(|s| redact_secrets(s.trim()));
    if let Some(raw_goal) = args.goal.as_deref()
        && has_disallowed_control_chars(raw_goal)
    {
        return CmdOutput::fail(2, "error: --goal must not contain control characters\n");
    }
    if let Some(raw_scope) = args.scope.as_deref()
        && has_disallowed_control_chars(raw_scope)
    {
        return CmdOutput::fail(2, "error: --scope must not contain control characters\n");
    }
    let goal_update = args.goal.as_deref().map(|s| {
        let clean = redact_secrets(s.trim());
        if clean.is_empty() { None } else { Some(clean) }
    });
    let scope_update = args.scope.as_deref().map(|s| {
        let clean = redact_secrets(s.trim());
        if clean.is_empty() { None } else { Some(clean) }
    });
    let event_id = redact_secrets(args.event_id.trim());

    let has_any_update = explicit_status.is_some()
        || req_srcs.is_some()
        || !evidence.is_empty()
        || !note.is_empty()
        || priority.is_some()
        || deps.is_some()
        || why.is_some()
        || falsification.is_some()
        || goal_update.is_some()
        || scope_update.is_some()
        || !add_acc.is_empty()
        || !done_idxs.is_empty()
        || !undone_idxs.is_empty()
        || adr_update.is_some();
    if !has_any_update {
        return CmdOutput::fail(
            2,
            "error: 'set' requires --status or at least one field update flag\n",
        );
    }

    if let Some(st) = explicit_status
        && st.requires_evidence()
        && evidence.is_empty()
    {
        return CmdOutput::fail(
            2,
            format!("error: status '{st}' requires non-empty --evidence | fix=pass --evidence '<sha|cmd|msg_id>'\n"),
        );
    }

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(
            1,
            format!("error: task '{tid}' not found | fix=run 'add --id {tid} --title ...' first\n"),
        );
    };
    let prev = rec.status;
    let target_status = explicit_status.unwrap_or(prev);
    if target_status != prev && !prev.is_allowed_transition(target_status) {
        return CmdOutput::fail(
            2,
            format!("error: invalid task transition: {prev} -> {target_status}\n"),
        );
    }
    if let Some(ref new_deps) = deps
        && let Err(e) = validate_cycle_free(&tasks, &tid, new_deps)
    {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if explicit_status.is_some()
        && (target_status.is_wip_active() || target_status == TaskState::Done)
    {
        let eff_deps = deps.as_deref().unwrap_or(&rec.depends_on);
        let unmet = find_unmet_deps(&tasks, eff_deps);
        if !unmet.is_empty() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                    unmet.join(",")
                ),
            );
        }
    }
    if explicit_status.is_some() && target_status.is_wip_active() {
        let norm_repo = normalize_repo(&rec.repo);
        if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
            return CmdOutput::fail(
                2,
                format!(
                    "error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}' | fix=use --status backlog or close the active task first\n"
                ),
            );
        }
    }

    let mut added_srcs = Vec::new();
    if let Some(ref req) = req_srcs {
        let existing_set: BTreeSet<&str> = rec.src_msgs.iter().map(String::as_str).collect();
        for m in req {
            if !existing_set.contains(m.as_str()) {
                added_srcs.push(m.clone());
            }
        }
        if rec.src_msgs.len() + added_srcs.len() > MAX_SRC_MSGS {
            return CmdOutput::fail(
                2,
                format!(
                    "error: too many src_msgs for task '{tid}': {} > {MAX_SRC_MSGS}\n",
                    rec.src_msgs.len() + added_srcs.len()
                ),
            );
        }
    }

    let acc_changed = !add_acc.is_empty() || !done_idxs.is_empty() || !undone_idxs.is_empty();
    let mut next_acc = rec.acceptance.clone();
    if acc_changed {
        if next_acc.len() + add_acc.len() > MAX_ACCEPTANCE {
            return CmdOutput::fail(
                2,
                format!(
                    "error: too many acceptance items for task '{tid}': {} > {MAX_ACCEPTANCE}\n",
                    next_acc.len() + add_acc.len()
                ),
            );
        }
        next_acc.extend(add_acc);
        for &idx in &done_idxs {
            if idx > next_acc.len() {
                return CmdOutput::fail(
                    2,
                    format!(
                        "error: acceptance index {idx} out of range (1..={})\n",
                        next_acc.len()
                    ),
                );
            }
            next_acc[idx - 1].done = true;
        }
        for &idx in &undone_idxs {
            if idx > next_acc.len() {
                return CmdOutput::fail(
                    2,
                    format!(
                        "error: acceptance index {idx} out of range (1..={})\n",
                        next_acc.len()
                    ),
                );
            }
            next_acc[idx - 1].done = false;
        }
    }

    let is_reopen = explicit_status.is_some_and(|st| prev.is_terminal() && st.is_allowed_initial());
    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"id\":");
    push_json_str(&mut ev, &tid);
    if let Some(st) = explicit_status {
        ev.push_str(",\"status\":");
        push_json_str(&mut ev, st.as_str());
    }
    ev.push_str(",\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !evidence.is_empty() && !is_reopen {
        ev.push_str(",\"evidence\":");
        push_json_str(&mut ev, &evidence);
    }
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if let Some(ref w) = why {
        ev.push_str(",\"why\":");
        push_json_str(&mut ev, w);
    }
    if let Some(ref f) = falsification {
        ev.push_str(",\"falsification\":");
        push_json_str(&mut ev, f);
    }
    if let Some(p) = priority {
        ev.push_str(",\"priority\":");
        push_json_str(&mut ev, p.as_str());
    }
    if let Some(ref d) = deps {
        ev.push_str(",\"depends_on\":[");
        push_str_vec_json(&mut ev, d);
        ev.push(']');
    }
    if !added_srcs.is_empty() {
        ev.push_str(",\"src_msgs\":[");
        push_str_vec_json(&mut ev, &added_srcs);
        ev.push(']');
    }
    if let Some(ref g_opt) = goal_update {
        ev.push_str(",\"goal\":");
        push_opt_str_json(&mut ev, g_opt.as_deref());
    }
    if let Some(ref s_opt) = scope_update {
        ev.push_str(",\"scope\":");
        push_opt_str_json(&mut ev, s_opt.as_deref());
    }
    if acc_changed {
        ev.push_str(",\"acceptance\":");
        push_acceptance_items_json(&mut ev, &next_acc);
    }
    if let Some(ref a_opt) = adr_update {
        ev.push_str(",\"adr_ref\":");
        push_opt_str_json(&mut ev, a_opt.as_deref());
    }
    if let Some(st) = explicit_status {
        if prev.is_terminal() && st.is_allowed_initial() {
            ev.push_str(
                ",\"evidence\":\"\",\"owner\":null,\"lease_until\":null,\"retry_after\":null,\"attempts\":0",
            );
        } else if prev == TaskState::BlockedOwner
            && matches!(st, TaskState::Backlog | TaskState::Open)
        {
            ev.push_str(",\"attempts\":0,\"retry_after\":null");
            if st != TaskState::Open {
                ev.push_str(",\"owner\":null,\"lease_until\":null");
            }
        } else if st.is_terminal() || st == TaskState::BlockedOwner {
            ev.push_str(",\"owner\":null,\"lease_until\":null,\"retry_after\":null");
        } else if st != TaskState::Open {
            ev.push_str(",\"owner\":null,\"lease_until\":null");
        }
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("SET {tid} status={target_status}\n"))
}

#[derive(Debug, Clone)]
pub struct AcceptArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub done: Vec<String>,
    pub undone: Vec<String>,
    pub add: Vec<String>,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
    pub json: bool,
}

pub fn cmd_accept(args: &AcceptArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let done_idxs = match parse_one_based_indices(&args.done, "--done") {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let undone_idxs = match parse_one_based_indices(&args.undone, "--undone") {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let add_items = match parse_acceptance_add_args(&args.add) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if done_idxs.is_empty() && undone_idxs.is_empty() && add_items.is_empty() {
        return CmdOutput::fail(
            2,
            "error: 'accept' requires at least one of --done, --undone, or --add\n",
        );
    }
    for &idx in &done_idxs {
        if undone_idxs.contains(&idx) {
            return CmdOutput::fail(
                2,
                format!("error: conflicting --done and --undone for index {idx}\n"),
            );
        }
    }
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };

    let mut next_acc = rec.acceptance.clone();
    if next_acc.len() + add_items.len() > MAX_ACCEPTANCE {
        return CmdOutput::fail(
            2,
            format!(
                "error: too many acceptance items for task '{tid}': {} > {MAX_ACCEPTANCE}\n",
                next_acc.len() + add_items.len()
            ),
        );
    }
    next_acc.extend(add_items);
    for &idx in &done_idxs {
        if idx > next_acc.len() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: acceptance index {idx} out of range (1..={})\n",
                    next_acc.len()
                ),
            );
        }
        next_acc[idx - 1].done = true;
    }
    for &idx in &undone_idxs {
        if idx > next_acc.len() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: acceptance index {idx} out of range (1..={})\n",
                    next_acc.len()
                ),
            );
        }
        next_acc[idx - 1].done = false;
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"event\":\"accept\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"acceptance\":");
    push_acceptance_items_json(&mut ev, &next_acc);
    ev.push_str(",\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }

    let done_cnt = next_acc.iter().filter(|a| a.done).count();
    let total_cnt = next_acc.len();
    if args.json {
        let mut out = String::with_capacity(256);
        out.push_str("{\"id\":");
        push_json_str(&mut out, &tid);
        let _ = write!(out, ",\"done\":{done_cnt},\"total\":{total_cnt},\"acceptance\":");
        push_acceptance_items_json(&mut out, &next_acc);
        out.push_str("}\n");
        CmdOutput::ok(out)
    } else {
        CmdOutput::ok(format!("ACCEPTED {tid} done={done_cnt}/{total_cnt}\n"))
    }
}

// --- Inbox parsing & link-msg ---

fn exact_obj_get<'a>(entries: &'a [(String, ExactVal)], key: &str) -> Option<&'a ExactVal> {
    entries
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn extract_inbox_msg_id(entries: &[(String, ExactVal)]) -> Option<String> {
    let raw = exact_obj_get(entries, "id")?;
    match raw {
        ExactVal::Str(s) => normalize_src_msg_id(s),
        ExactVal::Int(n) if *n >= 0 => normalize_src_msg_id(&n.to_string()),
        ExactVal::BigInt(s) if !s.starts_with('-') => normalize_src_msg_id(s),
        _ => None,
    }
}

fn parse_inbox_ts_epoch_val(val: Option<&ExactVal>) -> Option<f64> {
    let v = val?;
    match v {
        ExactVal::Int(n) if *n > 0 && (*n as u64) < (i64::MAX as u64) => Some(*n as f64),
        ExactVal::Float(n) if n.is_finite() && *n > 0.0 && *n < (i64::MAX as f64) => Some(*n),
        ExactVal::Str(s) => parse_inbox_ts_str(s),
        ExactVal::BigInt(_) => None,
        _ => None,
    }
}

fn parse_inbox_ts_str(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    // Require explicit timezone (`Z`/`z` or `+HH:MM`/`-HH:MM`/`+HHMM`/`-HHMM`) like `_INBOX_ISO_RE`.
    let has_tz = s.ends_with('Z')
        || s.ends_with('z')
        || (b.len() >= 25
            && (b[b.len() - 6] == b'+' || b[b.len() - 6] == b'-')
            && b[b.len() - 3] == b':')
        || (b.len() >= 24 && (b[b.len() - 5] == b'+' || b[b.len() - 5] == b'-'));
    if !has_tz {
        return None;
    }
    let ep = parse_iso_epoch(s)?;
    if ep.is_finite() && ep > 0.0 && ep < (i64::MAX as f64) {
        Some(ep)
    } else {
        None
    }
}

fn resolve_inbox_range_ids(
    inbox_path: &Path,
    since_raw: &str,
    until_raw: &str,
) -> Result<Vec<String>, String> {
    let raw = match read_bytes_strict(inbox_path, MAX_LEDGER_BYTES as usize, "inbox") {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(format!(
                "inbox not found: {}",
                redact_secrets(&inbox_path.display().to_string())
            ));
        }
        Err(e) => return Err(e.to_string()),
    };
    let text = String::from_utf8_lossy(&raw);
    let body = text.strip_suffix('\n').unwrap_or(&text);

    let mut entries: Vec<(String, Option<f64>, usize)> = Vec::new();
    let mut by_id: BTreeMap<String, (Option<f64>, usize)> = BTreeMap::new();
    for (idx, line) in body.split('\n').enumerate() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let Ok(ExactVal::Obj(rec)) = ExactJsonParser::new_lenient(s).parse_root() else {
            continue;
        };
        let Some(mid) = extract_inbox_msg_id(&rec) else {
            continue;
        };
        if by_id.contains_key(&mid) {
            continue;
        }
        let ep = parse_inbox_ts_epoch_val(exact_obj_get(&rec, "ts"));
        by_id.insert(mid.clone(), (ep, idx));
        entries.push((mid, ep, idx));
    }

    enum Bound {
        Ts(f64),
        Id(Option<f64>, usize),
    }

    let resolve_bound = |raw_val: &str, flag: &str| -> Result<Bound, String> {
        if let Some(ep) = parse_inbox_ts_str(raw_val) {
            return Ok(Bound::Ts(ep));
        }
        let mid = normalize_src_msg_id(raw_val).ok_or_else(|| {
            format!("invalid {flag} id '{}'", redact_secrets(raw_val))
        })?;
        let Some(&(ep, idx)) = by_id.get(&mid) else {
            return Err(format!(
                "{flag} message id '{}' not found in inbox",
                redact_secrets(&mid)
            ));
        };
        Ok(Bound::Id(ep, idx))
    };

    let s_bound = resolve_bound(since_raw, "--since")?;
    let u_bound = resolve_bound(until_raw, "--until")?;

    let mut matched: Vec<(f64, usize, String)> = Vec::new();
    match (s_bound, u_bound) {
        (Bound::Id(s_ep, s_idx), Bound::Id(u_ep, u_idx)) if s_ep.is_none() || u_ep.is_none() => {
            if s_idx > u_idx {
                return Err("--since message occurs after --until message in inbox".to_string());
            }
            for (mid, _, idx) in &entries {
                if *idx >= s_idx && *idx <= u_idx {
                    matched.push((0.0, *idx, mid.clone()));
                }
            }
        }
        (sb, ub) => {
            let (s_ep, s_idx_opt) = match sb {
                Bound::Ts(e) => (e, None),
                Bound::Id(Some(e), i) => (e, Some(i)),
                Bound::Id(None, _) => {
                    return Err(
                        "cannot compare --since/--until bounds without valid inbox timestamps"
                            .to_string(),
                    );
                }
            };
            let (u_ep, u_idx_opt) = match ub {
                Bound::Ts(e) => (e, None),
                Bound::Id(Some(e), i) => (e, Some(i)),
                Bound::Id(None, _) => {
                    return Err(
                        "cannot compare --since/--until bounds without valid inbox timestamps"
                            .to_string(),
                    );
                }
            };
            if s_ep > u_ep
                || (s_ep == u_ep
                    && s_idx_opt.is_some()
                    && u_idx_opt.is_some()
                    && s_idx_opt > u_idx_opt)
            {
                return Err("--since must be <= --until".to_string());
            }
            for (mid, ep_opt, idx) in &entries {
                let Some(ep) = ep_opt else {
                    continue;
                };
                if *ep < s_ep || *ep > u_ep {
                    continue;
                }
                if let Some(si) = s_idx_opt
                    && *ep == s_ep
                    && *idx < si
                {
                    continue;
                }
                if let Some(ui) = u_idx_opt
                    && *ep == u_ep
                    && *idx > ui
                {
                    continue;
                }
                matched.push((*ep, *idx, mid.clone()));
            }
        }
    }

    matched.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let ids: Vec<String> = matched.into_iter().map(|(_, _, id)| id).collect();
    if ids.is_empty() {
        return Err("no inbox messages matched --since/--until range".to_string());
    }
    if ids.len() > MAX_SRC_MSGS {
        return Err(format!(
            "range matched too many messages: {} > {MAX_SRC_MSGS}",
            ids.len()
        ));
    }
    Ok(ids)
}

#[derive(Debug, Clone)]
pub struct LinkMsgArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub src_msg: Option<Vec<String>>,
    pub since: String,
    pub until: String,
    pub inbox: String,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
    pub json: bool,
}

pub fn cmd_link_msg(args: &LinkMsgArgs) -> CmdOutput {
    let since_raw = args.since.trim();
    let until_raw = args.until.trim();
    if since_raw.is_empty() != until_raw.is_empty() {
        return CmdOutput::fail(2, "error: --since and --until must be provided together\n");
    }
    if args.src_msg.is_none() && since_raw.is_empty() {
        return CmdOutput::fail(2, "error: provide --src-msg and/or --since + --until\n");
    }
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let explicit_ids = match args.src_msg.as_deref() {
        Some(v) => match parse_src_msg_args(Some(v), false) {
            Ok(ids) => ids,
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        },
        None => Vec::new(),
    };
    let range_ids = if !since_raw.is_empty() {
        let inbox_path = if args.inbox.trim().is_empty() {
            default_inbox_path()
        } else {
            expand_tilde(&args.inbox)
        };
        match resolve_inbox_range_ids(&inbox_path, since_raw, until_raw) {
            Ok(ids) => ids,
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        }
    } else {
        Vec::new()
    };

    let mut target_ids = Vec::new();
    let mut seen = BTreeSet::new();
    for mid in explicit_ids.into_iter().chain(range_ids) {
        if seen.insert(mid.clone()) {
            target_ids.push(mid);
        }
    }
    if target_ids.is_empty() {
        return CmdOutput::fail(2, "error: at least one valid message id is required\n");
    }
    if target_ids.len() > MAX_SRC_MSGS {
        return CmdOutput::fail(
            2,
            format!("error: too many src_msgs: {} > {MAX_SRC_MSGS}\n", target_ids.len()),
        );
    }
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(
            1,
            format!("error: task '{tid}' not found | fix=run 'add --id {tid} --title ...' first\n"),
        );
    };

    let existing_set: BTreeSet<&str> = rec.src_msgs.iter().map(String::as_str).collect();
    let added: Vec<String> = target_ids
        .into_iter()
        .filter(|m| !existing_set.contains(m.as_str()))
        .collect();
    let mut merged = rec.src_msgs.clone();
    merged.extend(added.iter().cloned());
    if merged.len() > MAX_SRC_MSGS {
        return CmdOutput::fail(
            2,
            format!(
                "error: too many src_msgs for task '{tid}': {} > {MAX_SRC_MSGS}\n",
                merged.len()
            ),
        );
    }

    if !added.is_empty() || !note.is_empty() {
        let ts_str = iso_utc_from_epoch(now_ep);
        let mut ev = String::with_capacity(256);
        ev.push_str("{\"op\":\"set\",\"event\":\"link_msg\",\"id\":");
        push_json_str(&mut ev, &tid);
        ev.push_str(",\"src_msgs\":[");
        push_str_vec_json(&mut ev, &added);
        ev.push_str("],\"ts\":");
        push_json_str(&mut ev, &ts_str);
        if !note.is_empty() {
            ev.push_str(",\"note\":");
            push_json_str(&mut ev, &note);
        }
        if !event_id.is_empty() {
            ev.push_str(",\"event_id\":");
            push_json_str(&mut ev, &event_id);
        }
        ev.push('}');
        let mut blob = Vec::new();
        if let Err(e) = push_event_line_checked(&mut blob, &ev) {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
    }

    if args.json {
        let mut out = String::with_capacity(256);
        out.push_str("{\"id\":");
        push_json_str(&mut out, &tid);
        out.push_str(",\"added\":[");
        push_str_vec_json(&mut out, &added);
        out.push_str("],\"src_msgs\":[");
        push_str_vec_json(&mut out, &merged);
        let _ = writeln!(out, "],\"total\":{}}}", merged.len());
        CmdOutput::ok(out)
    } else {
        CmdOutput::ok(format!(
            "LINKED {tid} added={} total={}\n",
            added.len(),
            merged.len()
        ))
    }
}

// --- Lifecycle Event Commands ---

#[derive(Debug, Clone)]
pub struct ClaimArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub owner: String,
    pub ttl: i64,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_claim(args: &ClaimArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let owner = redact_secrets(args.owner.trim());
    if owner.is_empty() {
        return CmdOutput::fail(2, "error: --owner must be non-empty\n");
    }
    if args.ttl < LEASE_TTL_MIN_S as i64 || args.ttl > LEASE_TTL_MAX_S as i64 {
        return CmdOutput::fail(
            2,
            format!(
                "error: lease_ttl_s {} out of bounds [{LEASE_TTL_MIN_S}, {LEASE_TTL_MAX_S}]\n",
                args.ttl
            ),
        );
    }
    let ttl = args.ttl as u64;
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(TaskEvent::Claim, rec.status, TaskState::Open) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    let unmet = find_unmet_deps(&tasks, &rec.depends_on);
    if !unmet.is_empty() {
        return CmdOutput::fail(
            2,
            format!(
                "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                unmet.join(",")
            ),
        );
    }
    let norm_repo = normalize_repo(&rec.repo);
    if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
        return CmdOutput::fail(
            2,
            format!("error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'\n"),
        );
    }
    if rec.status == TaskState::Open
        && let Some(ref cur_owner) = rec.owner
        && cur_owner != &owner
        && let Some(cur_lease) = rec.lease_until
        && cur_lease > now_ep
    {
        return CmdOutput::fail(
            2,
            format!("error: task '{tid}' already leased by '{cur_owner}' until {cur_lease}\n"),
        );
    }

    let lease_until = now_ep.saturating_add(ttl);
    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"event\":\"claim\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":\"open\",\"owner\":");
    push_json_str(&mut ev, &owner);
    let _ = write!(ev, ",\"lease_until\":{lease_until},\"retry_after\":null,\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!(
        "CLAIMED {tid} owner={} lease_until={lease_until}\n",
        sanitize_terminal_text(&owner)
    ))
}

#[derive(Debug, Clone)]
pub struct SimpleEventArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_promote(args: &SimpleEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(TaskEvent::Promote, rec.status, TaskState::Open) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    let unmet = find_unmet_deps(&tasks, &rec.depends_on);
    if !unmet.is_empty() {
        return CmdOutput::fail(
            2,
            format!(
                "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                unmet.join(",")
            ),
        );
    }
    let norm_repo = normalize_repo(&rec.repo);
    if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
        return CmdOutput::fail(
            2,
            format!("error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'\n"),
        );
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(192);
    ev.push_str("{\"op\":\"set\",\"event\":\"promote\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":\"open\",\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("PROMOTED {tid} status=open\n"))
}

pub fn cmd_submit_review(args: &SimpleEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(TaskEvent::SubmitReview, rec.status, TaskState::Review) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    let unmet = find_unmet_deps(&tasks, &rec.depends_on);
    if !unmet.is_empty() {
        return CmdOutput::fail(
            2,
            format!(
                "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                unmet.join(",")
            ),
        );
    }
    let norm_repo = normalize_repo(&rec.repo);
    if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
        return CmdOutput::fail(
            2,
            format!("error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'\n"),
        );
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(224);
    ev.push_str("{\"op\":\"set\",\"event\":\"submit_review\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":\"review\",\"owner\":null,\"lease_until\":null,\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("REVIEW {tid} status=review\n"))
}

#[derive(Debug, Clone)]
pub struct TerminalEventArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub evidence: String,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_terminal_event(
    args: &TerminalEventArgs,
    event: TaskEvent,
    target: TaskState,
    label: &str,
) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let evidence = redact_secrets(args.evidence.trim());
    if evidence.is_empty() {
        return CmdOutput::fail(
            2,
            format!("error: event '{event}' requires non-empty --evidence | fix=pass --evidence '<sha|cmd|pr|msg_id>'\n"),
        );
    }
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(event, rec.status, target) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if target == TaskState::Done {
        let unmet = find_unmet_deps(&tasks, &rec.depends_on);
        if !unmet.is_empty() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                    unmet.join(",")
                ),
            );
        }
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"event\":");
    push_json_str(&mut ev, event.as_str());
    ev.push_str(",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":");
    push_json_str(&mut ev, target.as_str());
    ev.push_str(",\"evidence\":");
    push_json_str(&mut ev, &evidence);
    ev.push_str(",\"owner\":null,\"lease_until\":null,\"retry_after\":null,\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("{label} {tid} status={target}\n"))
}

#[derive(Debug, Clone)]
pub struct ReasonEventArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub reason: String,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_reject(args: &ReasonEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let reason = redact_secrets(args.reason.trim());
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    let next_attempts = rec.attempts.saturating_add(1);
    let target = if next_attempts >= MAX_ATTEMPTS {
        TaskState::BlockedOwner
    } else {
        TaskState::Backlog
    };
    if let Err(e) = check_event_allowed(TaskEvent::Reject, rec.status, target) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    let mut rejected = rec.rejected.clone();
    if !reason.is_empty() {
        rejected.push(reason);
        if rejected.len() > MAX_REJECTED {
            let drop_n = rejected.len() - MAX_REJECTED;
            rejected.drain(0..drop_n);
        }
    }
    let retry_after = if target == TaskState::BlockedOwner {
        None
    } else {
        Some(now_ep.saturating_add(compute_backoff_s(next_attempts)))
    };

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"event\":\"reject\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":");
    push_json_str(&mut ev, target.as_str());
    let _ = write!(
        ev,
        ",\"attempts\":{next_attempts},\"owner\":null,\"lease_until\":null,\"retry_after\":"
    );
    match retry_after {
        Some(ra) => {
            let _ = write!(ev, "{ra}");
        }
        None => ev.push_str("null"),
    }
    ev.push_str(",\"rejected\":[");
    push_str_vec_json(&mut ev, &rejected);
    ev.push_str("],\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!(
        "REJECTED {tid} status={target} attempts={next_attempts}\n"
    ))
}

pub fn cmd_block_owner(args: &ReasonEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let reason = redact_secrets(args.reason.trim());
    let note_raw = redact_secrets(args.note.trim());
    let note = if note_raw.is_empty() { reason } else { note_raw };
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(TaskEvent::BlockOwner, rec.status, TaskState::BlockedOwner)
    {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(224);
    ev.push_str("{\"op\":\"set\",\"event\":\"block_owner\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":\"blocked_owner\",\"owner\":null,\"lease_until\":null,\"retry_after\":null,\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("BLOCKED_OWNER {tid} status=blocked_owner\n"))
}

#[derive(Debug, Clone)]
pub struct TargetEventArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub to: String,
    pub reason: String,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
}

pub fn cmd_unblock(args: &TargetEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let target = match TaskState::from_str(&args.to) {
        Ok(st) if matches!(st, TaskState::Backlog | TaskState::Open) => st,
        _ => {
            return CmdOutput::fail(
                2,
                format!("error: invalid --to '{}' for unblock (expected backlog|open)\n", redact_secrets(&args.to)),
            );
        }
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(TaskEvent::Unblock, rec.status, target) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if target.is_wip_active() {
        let unmet = find_unmet_deps(&tasks, &rec.depends_on);
        if !unmet.is_empty() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                    unmet.join(",")
                ),
            );
        }
        let norm_repo = normalize_repo(&rec.repo);
        if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
            return CmdOutput::fail(
                2,
                format!("error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'\n"),
            );
        }
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(224);
    ev.push_str("{\"op\":\"set\",\"event\":\"unblock\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":");
    push_json_str(&mut ev, target.as_str());
    ev.push_str(",\"attempts\":0,\"retry_after\":null,\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("UNBLOCKED {tid} status={target}\n"))
}

pub fn cmd_reopen(args: &TargetEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let target = match TaskState::from_str(&args.to) {
        Ok(st) if st.is_allowed_initial() => st,
        _ => {
            return CmdOutput::fail(
                2,
                format!("error: invalid --to '{}' for reopen (expected backlog|open|blocked_owner)\n", redact_secrets(&args.to)),
            );
        }
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let reason = redact_secrets(args.reason.trim());
    let note_raw = redact_secrets(args.note.trim());
    let note = if note_raw.is_empty() { reason } else { note_raw };
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if let Err(e) = check_event_allowed(TaskEvent::Reopen, rec.status, target) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if target.is_wip_active() {
        let unmet = find_unmet_deps(&tasks, &rec.depends_on);
        if !unmet.is_empty() {
            return CmdOutput::fail(
                2,
                format!(
                    "error: unmet dependencies for '{tid}': {} | fix=complete prerequisite task(s) with --evidence first\n",
                    unmet.join(",")
                ),
            );
        }
        let norm_repo = normalize_repo(&rec.repo);
        if let Some(conflict) = find_wip_conflict(&tasks, &norm_repo, &tid) {
            return CmdOutput::fail(
                2,
                format!("error: WIP=1 lock: repo '{norm_repo}' already has active task '{conflict}'\n"),
            );
        }
    }

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"event\":\"reopen\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":");
    push_json_str(&mut ev, target.as_str());
    ev.push_str(",\"evidence\":\"\",\"owner\":null,\"lease_until\":null,\"retry_after\":null,\"attempts\":0,\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!("REOPENED {tid} status={target}\n"))
}

pub fn cmd_expire_lease(args: &SimpleEventArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let note = redact_secrets(args.note.trim());
    let event_id = redact_secrets(args.event_id.trim());

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if rec.status != TaskState::Open {
        return CmdOutput::fail(
            2,
            format!(
                "error: invalid task event 'expire_lease' from state '{}'\n",
                rec.status
            ),
        );
    }
    let Some(lease_until) = rec.lease_until else {
        return CmdOutput::fail(2, format!("error: task '{tid}' has no active lease\n"));
    };
    if now_ep < lease_until {
        return CmdOutput::fail(
            2,
            format!("error: lease not expired: lease_until={lease_until} > now={now_ep}\n"),
        );
    }
    let next_attempts = rec.attempts.saturating_add(1);
    let target = if next_attempts >= MAX_ATTEMPTS {
        TaskState::BlockedOwner
    } else {
        TaskState::Backlog
    };
    let retry_after = if target == TaskState::BlockedOwner {
        None
    } else {
        Some(now_ep.saturating_add(compute_backoff_s(next_attempts)))
    };

    let ts_str = iso_utc_from_epoch(now_ep);
    let mut ev = String::with_capacity(256);
    ev.push_str("{\"op\":\"set\",\"event\":\"expire_lease\",\"id\":");
    push_json_str(&mut ev, &tid);
    ev.push_str(",\"status\":");
    push_json_str(&mut ev, target.as_str());
    let _ = write!(
        ev,
        ",\"attempts\":{next_attempts},\"owner\":null,\"lease_until\":null,\"retry_after\":"
    );
    match retry_after {
        Some(ra) => {
            let _ = write!(ev, "{ra}");
        }
        None => ev.push_str("null"),
    }
    ev.push_str(",\"ts\":");
    push_json_str(&mut ev, &ts_str);
    if !note.is_empty() {
        ev.push_str(",\"note\":");
        push_json_str(&mut ev, &note);
    }
    if !event_id.is_empty() {
        ev.push_str(",\"event_id\":");
        push_json_str(&mut ev, &event_id);
    }
    ev.push('}');

    let mut blob = Vec::new();
    if let Err(e) = push_event_line_checked(&mut blob, &ev) {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    CmdOutput::ok(format!(
        "LEASE_EXPIRED {tid} status={target} attempts={next_attempts}\n"
    ))
}

// --- plan-waves ---

#[derive(Debug, Clone)]
pub struct PlanWavesArgs {
    pub ledger: PathBuf,
    pub prefix: String,
    pub repo: String,
    pub src_msg: Option<Vec<String>>,
    pub priority: String,
    pub waves: Vec<String>,
    pub backlog_all: bool,
    pub falsification: String,
    pub note: String,
    pub event_id: String,
    pub now: Option<String>,
    pub json: bool,
}

fn parse_wave_specs(raw_waves: &[String]) -> Result<Vec<(String, String)>, String> {
    if raw_waves.len() < 2 {
        return Err("plan-waves requires at least 2 --wave entries".to_string());
    }
    if raw_waves.len() > 26 {
        return Err(format!("too many waves: {} > 26", raw_waves.len()));
    }
    let mut parsed = Vec::with_capacity(raw_waves.len());
    for (idx, raw) in raw_waves.iter().enumerate() {
        let Some((rt, rw)) = raw.split_once("::") else {
            return Err(format!(
                "malformed --wave #{} (expected '<title>::<why>')",
                idx + 1
            ));
        };
        let title = redact_secrets(rt.trim());
        let why = redact_secrets(rw.trim());
        if title.is_empty() || why.is_empty() {
            return Err(format!(
                "--wave #{} must have non-empty title and why",
                idx + 1
            ));
        }
        parsed.push((title, why));
    }
    Ok(parsed)
}

pub fn cmd_plan_waves(args: &PlanWavesArgs) -> CmdOutput {
    let prefix = match validate_id(&args.prefix) {
        Ok(p) => p,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    if redact_secrets(&prefix) != prefix {
        return CmdOutput::fail(
            2,
            "error: prefix contains sensitive token or private IP\n",
        );
    }
    let priority = match Priority::from_str(&args.priority) {
        Ok(p) => p,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let wave_specs = match parse_wave_specs(&args.waves) {
        Ok(w) => w,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let src_msgs = match args.src_msg.as_deref() {
        Some(v) => match parse_src_msg_args(Some(v), false) {
            Ok(s) => s,
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        },
        None => Vec::new(),
    };
    let mut wave_ids = Vec::with_capacity(wave_specs.len());
    for idx in 0..wave_specs.len() {
        let label = (b'a' + idx as u8) as char;
        match validate_id(&format!("{prefix}-wave-{label}")) {
            Ok(wid) => wave_ids.push(wid),
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        }
    }
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let repo = redact_secrets(args.repo.trim());
    let norm_repo = normalize_repo(&repo);
    let src_msg = src_msgs.first().cloned().unwrap_or_default();
    let falsification = redact_secrets(args.falsification.trim());
    let note = redact_secrets(args.note.trim());
    let base_event_id = redact_secrets(args.event_id.trim());
    let ts_str = iso_utc_from_epoch(now_ep);

    let _lock = match LedgerLock::acquire(&args.ledger, "ledger") {
        Ok(l) => l,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let raw_bytes = match read_bytes_strict(&args.ledger, MAX_LEDGER_BYTES as usize, "ledger") {
        Ok(b) => b,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let existing_lines = match &raw_bytes {
        None => 0usize,
        Some(b) if b.is_empty() => 0usize,
        Some(b) => {
            b.iter().filter(|&&c| c == b'\n').count() + usize::from(!b.ends_with(b"\n"))
        }
    };
    let (tasks, rep) = match &raw_bytes {
        None => (
            BTreeMap::new(),
            LedgerReport {
                ok: true,
                total_lines: 0,
                task_count: 0,
                errors: Vec::new(),
                clock_skew: Vec::new(),
                missing_evidence: Vec::new(),
                illegal_transitions: Vec::new(),
                wip_violations: Vec::new(),
                cycles: Vec::new(),
            },
        ),
        Some(b) => replay_jsonl_bytes(b, now_ep),
    };
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }
    let collisions: Vec<&str> = wave_ids
        .iter()
        .filter(|wid| tasks.contains_key(wid.as_str()))
        .map(String::as_str)
        .collect();
    if !collisions.is_empty() {
        return CmdOutput::fail(
            1,
            format!(
                "error: wave id collision ({}); aborted atomically with zero writes | fix=choose a unique --prefix\n",
                collisions.join(",")
            ),
        );
    }

    let existing_wip = find_wip_conflict(&tasks, &norm_repo, "");
    let first_status = if args.backlog_all || existing_wip.is_some() {
        TaskState::Backlog
    } else {
        TaskState::Open
    };

    if existing_lines + wave_specs.len() > MAX_LEDGER_LINES {
        return CmdOutput::fail(
            2,
            format!("error: ledger line limit exceeded (max={MAX_LEDGER_LINES})\n"),
        );
    }

    let mut blob = Vec::new();
    let mut summary: Vec<(String, TaskState, Vec<String>, String, String)> = Vec::new();
    for (idx, (wid, (title, why))) in wave_ids.iter().zip(wave_specs.iter()).enumerate() {
        let status = if idx == 0 {
            first_status
        } else {
            TaskState::Backlog
        };
        let deps = if idx == 0 {
            Vec::new()
        } else {
            vec![wave_ids[idx - 1].clone()]
        };
        let mut ev = String::with_capacity(256);
        ev.push_str("{\"op\":\"add\",\"id\":");
        push_json_str(&mut ev, wid);
        ev.push_str(",\"title\":");
        push_json_str(&mut ev, title);
        ev.push_str(",\"status\":");
        push_json_str(&mut ev, status.as_str());
        ev.push_str(",\"src_msg\":");
        push_json_str(&mut ev, &src_msg);
        ev.push_str(",\"src_msgs\":[");
        push_str_vec_json(&mut ev, &src_msgs);
        ev.push_str("],\"repo\":");
        push_json_str(&mut ev, &repo);
        ev.push_str(",\"priority\":");
        push_json_str(&mut ev, priority.as_str());
        ev.push_str(",\"depends_on\":[");
        push_str_vec_json(&mut ev, &deps);
        ev.push_str("],\"why\":");
        push_json_str(&mut ev, why);
        ev.push_str(",\"ts\":");
        push_json_str(&mut ev, &ts_str);
        if !falsification.is_empty() {
            ev.push_str(",\"falsification\":");
            push_json_str(&mut ev, &falsification);
        }
        if !note.is_empty() {
            ev.push_str(",\"note\":");
            push_json_str(&mut ev, &note);
        }
        if !base_event_id.is_empty() {
            ev.push_str(",\"event_id\":");
            push_json_str(&mut ev, &format!("{base_event_id}-w{}", idx + 1));
        }
        ev.push('}');
        if let Err(e) = push_event_line_checked(&mut blob, &ev) {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        summary.push((wid.clone(), status, deps, title.clone(), why.clone()));
    }

    if let Err(e) = append_blob_unlocked(&args.ledger, &blob, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }

    if args.json {
        let mut out = String::with_capacity(512);
        out.push_str("{\"prefix\":");
        push_json_str(&mut out, &prefix);
        out.push_str(",\"repo\":");
        push_json_str(&mut out, &repo);
        out.push_str(",\"norm_repo\":");
        push_json_str(&mut out, &norm_repo);
        out.push_str(",\"wip_conflict\":");
        push_opt_str_json(&mut out, existing_wip.as_deref());
        out.push_str(",\"waves\":[");
        for (i, (wid, st, deps, title, why)) in summary.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            push_json_str(&mut out, wid);
            out.push_str(",\"status\":");
            push_json_str(&mut out, st.as_str());
            out.push_str(",\"depends_on\":[");
            push_str_vec_json(&mut out, deps);
            out.push_str("],\"title\":");
            push_json_str(&mut out, title);
            out.push_str(",\"why\":");
            push_json_str(&mut out, why);
            out.push('}');
        }
        out.push_str("]}\n");
        CmdOutput::ok(out)
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "PLANNED_WAVES prefix={prefix} repo={} count={} first_status={first_status}",
            sanitize_terminal_text(&norm_repo),
            summary.len()
        );
        for (wid, st, deps, title, _) in &summary {
            let dep_s = if deps.is_empty() {
                "-".to_string()
            } else {
                deps.join(",")
            };
            let _ = writeln!(
                out,
                "  - {wid} status={st} depends_on={dep_s}: {}",
                sanitize_terminal_text(title)
            );
        }
        CmdOutput::ok(out)
    }
}

// --- Read-Only Query Commands: next, list, tree, show, check ---

#[derive(Debug, Clone)]
pub struct NextArgs {
    pub ledger: PathBuf,
    pub repo: String,
    pub now: Option<String>,
    pub json: bool,
}

pub fn cmd_next(args: &NextArgs) -> CmdOutput {
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, _) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let repo_opt = if args.repo.trim().is_empty() {
        None
    } else {
        Some(args.repo.as_str())
    };
    let dec = pick_next_ready_filtered(&tasks, now_ep, repo_opt);
    if args.json {
        let mut out = String::with_capacity(512);
        out.push_str("{\"next_ready\":");
        push_opt_str_json(&mut out, dec.next_ready.as_deref());
        out.push_str(",\"task\":");
        match dec.next_ready.as_deref().and_then(|id| tasks.get(id)) {
            Some(rec) => push_task_json(&mut out, rec, &tasks, &dec, now_ep, false, false),
            None => out.push_str("null"),
        }
        out.push_str(",\"derived\":{");
        for (i, (k, v)) in dec.derived.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, k);
            out.push(':');
            push_json_str(&mut out, v.as_str());
        }
        out.push_str("},\"wip_locked_repos\":[");
        let locked: Vec<String> = dec.wip_locked_repos.iter().cloned().collect();
        push_str_vec_json(&mut out, &locked);
        out.push_str("],\"cycles\":[");
        let cycs: Vec<String> = dec.cycles.iter().cloned().collect();
        push_str_vec_json(&mut out, &cycs);
        out.push_str("]}\n");
        return CmdOutput::ok(out);
    }
    let Some(next_id) = dec.next_ready else {
        return CmdOutput::ok("NEXT NONE\n");
    };
    let rec = &tasks[&next_id];
    CmdOutput::ok(format!(
        "NEXT {next_id} priority={} repo={} title={}\n",
        rec.priority,
        sanitize_terminal_text(&normalize_repo(&rec.repo)),
        sanitize_terminal_text(&rec.title)
    ))
}

#[derive(Debug, Clone)]
pub struct ListArgs {
    pub ledger: PathBuf,
    pub show_all: bool,
    pub repo: Option<String>,
    pub status: Option<String>,
    pub tree: bool,
    pub verbose: bool,
    pub json: bool,
    pub now: Option<String>,
    pub force_color: Option<bool>,
}

fn filter_and_sort_tasks<'a>(
    tasks: &'a BTreeMap<String, TaskRecord>,
    show_all: bool,
    repo_filter: Option<&str>,
    status_filter: Option<TaskState>,
) -> Vec<&'a TaskRecord> {
    let norm_repo = repo_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_repo);
    let mut rows: Vec<&TaskRecord> = tasks
        .values()
        .filter(|rec| {
            if let Some(st) = status_filter {
                if rec.status != st {
                    return false;
                }
            } else if !show_all && rec.status.is_terminal() {
                return false;
            }
            if let Some(ref rf) = norm_repo
                && &normalize_repo(&rec.repo) != rf
            {
                return false;
            }
            true
        })
        .collect();
    rows.sort_by(|a, b| {
        status_rank(a.status)
            .cmp(&status_rank(b.status))
            .then_with(|| a.priority.rank().cmp(&b.priority.rank()))
            .then_with(|| a.created_ts.cmp(&b.created_ts))
            .then_with(|| a.id.cmp(&b.id))
    });
    rows
}

pub fn cmd_list(args: &ListArgs) -> CmdOutput {
    let status_filter = match args.status.as_deref() {
        Some(s) => match TaskState::from_str(s) {
            Ok(st) => Some(st),
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        },
        None => None,
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, _) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let rows = filter_and_sort_tasks(&tasks, args.show_all, args.repo.as_deref(), status_filter);
    let use_color = args.force_color.unwrap_or_else(stdout_use_color);

    if args.tree {
        if args.json {
            return CmdOutput::ok(render_tree_json(&rows, &tasks, now_ep));
        }
        return CmdOutput::ok(render_tree(&rows, &tasks, now_ep, args.verbose, use_color));
    }
    if args.json {
        return CmdOutput::ok(render_list_json(&rows, &tasks, now_ep));
    }
    CmdOutput::ok(render_list_table(
        &rows,
        &tasks,
        now_ep,
        args.show_all || status_filter.is_some_and(TaskState::is_terminal),
        args.verbose,
        use_color,
    ))
}

#[derive(Debug, Clone)]
pub struct ShowArgs {
    pub ledger: PathBuf,
    pub id: String,
    pub json: bool,
    pub now: Option<String>,
    pub force_color: Option<bool>,
}

pub fn cmd_show(args: &ShowArgs) -> CmdOutput {
    let tid = match validate_id(&args.id) {
        Ok(id) => id,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, _) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let Some(rec) = tasks.get(&tid) else {
        return CmdOutput::fail(1, format!("error: task '{tid}' not found\n"));
    };
    if args.json {
        return CmdOutput::ok(render_show_json(rec, &tasks, now_ep));
    }
    let use_color = args.force_color.unwrap_or_else(stdout_use_color);
    CmdOutput::ok(render_show(rec, &tasks, now_ep, use_color))
}

#[derive(Debug, Clone)]
pub struct CheckArgs {
    pub ledger: PathBuf,
    pub stale_hours: f64,
    pub inbox: String,
    pub now: Option<String>,
    pub json: bool,
}

pub fn cmd_check(args: &CheckArgs) -> CmdOutput {
    let now_ep = match parse_now_epoch(args.now.as_deref()) {
        Ok(n) => n,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let (tasks, rep) = match load_ledger(&args.ledger, now_ep) {
        Ok(v) => v,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };

    let mut corrupt_lines = rep.errors;
    let clock_skew = rep.clock_skew;
    let illegal_transitions = rep.illegal_transitions;
    let mut missing_evidence = rep.missing_evidence;

    let mut inbox_ids = BTreeSet::new();
    let mut inbox_checked = false;
    if !args.inbox.trim().is_empty() {
        let ip = expand_tilde(&args.inbox);
        match read_bytes_strict(&ip, MAX_LEDGER_BYTES as usize, "inbox") {
            Ok(Some(raw)) => {
                let text = String::from_utf8_lossy(&raw);
                let body = text.strip_suffix('\n').unwrap_or(&text);
                for line in body.split('\n') {
                    let s = line.trim();
                    if s.is_empty() {
                        continue;
                    }
                    if let Ok(ExactVal::Obj(rec)) = ExactJsonParser::new_lenient(s).parse_root()
                        && let Some(mid) = extract_inbox_msg_id(&rec)
                    {
                        inbox_ids.insert(mid);
                    }
                }
                inbox_checked = true;
            }
            Ok(None) => {}
            Err(StorageError::SizeLimit(msg)) => {
                corrupt_lines.push(redact_secrets(&format!("inbox error: {msg}")));
            }
            Err(e) => {
                return CmdOutput::fail(2, format!("error: {e}\n"));
            }
        }
    }

    let mut stale_open: Vec<(String, f64, String)> = Vec::new();
    let mut open_count = 0usize;
    let mut review_count = 0usize;
    let mut backlog_count = 0usize;
    let mut blocked_count = 0usize;
    let mut wip_by_repo: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut missing_src: Vec<String> = Vec::new();
    let mut expired_leases: Vec<(String, Option<String>, u64)> = Vec::new();

    for (tid, rec) in &tasks {
        match rec.status {
            TaskState::BlockedOwner => blocked_count += 1,
            TaskState::Backlog => backlog_count += 1,
            TaskState::Review => {
                review_count += 1;
                wip_by_repo
                    .entry(normalize_repo(&rec.repo))
                    .or_default()
                    .push(tid.clone());
            }
            TaskState::Open => {
                open_count += 1;
                wip_by_repo
                    .entry(normalize_repo(&rec.repo))
                    .or_default()
                    .push(tid.clone());
                let ts_ref = if !rec.updated_ts.is_empty() {
                    rec.updated_ts.as_str()
                } else {
                    rec.created_ts.as_str()
                };
                if let Some(ah) = age_hours(ts_ref, now_ep)
                    && ah >= args.stale_hours
                {
                    stale_open.push((tid.clone(), round2(ah), rec.title.clone()));
                }
            }
            TaskState::Done | TaskState::Dropped => {
                if rec.evidence.trim().is_empty() {
                    let entry = format!("{tid}:{}", rec.status);
                    if !missing_evidence.contains(&entry) {
                        missing_evidence.push(entry);
                    }
                }
            }
        }

        if !rec.status.is_terminal() && inbox_checked {
            for mid in &rec.src_msgs {
                if !inbox_ids.contains(mid) {
                    missing_src.push(format!("{tid}:{mid}"));
                }
            }
        }

        if !rec.lease_invalid
            && let Some(lu) = rec.lease_until
            && lu <= now_ep.saturating_add(LEASE_TTL_MAX_S)
            && rec.status == TaskState::Open
            && lu <= now_ep
        {
            expired_leases.push((tid.clone(), rec.owner.clone(), lu));
        }
    }

    let wip_violations: Vec<(String, Vec<String>)> = wip_by_repo
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(repo, mut ids)| {
            ids.sort();
            (repo, ids)
        })
        .collect();
    let dep_cycles: Vec<String> = detect_cycles(&tasks).into_iter().collect();

    let ok = stale_open.is_empty()
        && missing_src.is_empty()
        && missing_evidence.is_empty()
        && wip_violations.is_empty()
        && dep_cycles.is_empty()
        && corrupt_lines.is_empty()
        && expired_leases.is_empty()
        && clock_skew.is_empty()
        && illegal_transitions.is_empty();

    let code = if ok { 0 } else { 1 };
    if args.json {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"ok\":{},\"open\":{open_count},\"review\":{review_count},\"backlog\":{backlog_count},\"blocked_owner\":{blocked_count},\"stale_hours_threshold\":{},\"stale_open\":[",
            if ok { "true" } else { "false" },
            args.stale_hours
        );
        for (i, (id, ah, title)) in stale_open.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            push_json_str(&mut out, id);
            let _ = write!(out, ",\"age_hours\":{ah},\"title\":");
            push_json_str(&mut out, title);
            out.push('}');
        }
        let _ = write!(
            out,
            "],\"inbox_checked\":{},\"missing_src_msg\":[",
            if inbox_checked { "true" } else { "false" }
        );
        push_str_vec_json(&mut out, &missing_src);
        out.push_str("],\"missing_evidence\":[");
        push_str_vec_json(&mut out, &missing_evidence);
        out.push_str("],\"wip_violations\":[");
        for (i, (repo, ids)) in wip_violations.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"repo\":");
            push_json_str(&mut out, repo);
            out.push_str(",\"ids\":[");
            push_str_vec_json(&mut out, ids);
            out.push_str("]}");
        }
        out.push_str("],\"dep_cycles\":[");
        push_str_vec_json(&mut out, &dep_cycles);
        out.push_str("],\"corrupt_lines\":[");
        push_str_vec_json(&mut out, &corrupt_lines);
        out.push_str("],\"expired_leases\":[");
        for (i, (id, owner, lu)) in expired_leases.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            push_json_str(&mut out, id);
            out.push_str(",\"owner\":");
            push_opt_str_json(&mut out, owner.as_deref());
            let _ = write!(out, ",\"lease_until\":{lu}}}");
        }
        out.push_str("],\"clock_skew\":[");
        push_str_vec_json(&mut out, &clock_skew);
        out.push_str("],\"illegal_transitions\":[");
        push_str_vec_json(&mut out, &illegal_transitions);
        out.push_str("]}\n");
        return CmdOutput::with_stdout(code, out);
    }

    let tag = if ok { "PASS" } else { "FAIL" };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "TASKS_CHECK {tag} open={open_count} review={review_count} backlog={backlog_count} blocked_owner={blocked_count} stale_open={} missing_src={} missing_evidence={} wip_violations={} dep_cycles={} corrupt_lines={} expired_leases={} clock_skew={} illegal_transitions={}",
        stale_open.len(),
        missing_src.len(),
        missing_evidence.len(),
        wip_violations.len(),
        dep_cycles.len(),
        corrupt_lines.len(),
        expired_leases.len(),
        clock_skew.len(),
        illegal_transitions.len()
    );
    for (id, ah, title) in &stale_open {
        let _ = writeln!(out, "  STALE {id} ({ah}h): {}", sanitize_terminal_text(title));
    }
    for m in &missing_src {
        let _ = writeln!(out, "  MISSING_SRC {}", sanitize_terminal_text(m));
    }
    for me in &missing_evidence {
        let _ = writeln!(out, "  MISSING_EVIDENCE {}", sanitize_terminal_text(me));
    }
    for (repo, ids) in &wip_violations {
        let _ = writeln!(
            out,
            "  WIP_VIOLATION {}: {}",
            sanitize_terminal_text(repo),
            ids.join(",")
        );
    }
    for c in &dep_cycles {
        let _ = writeln!(out, "  DEP_CYCLE {}", sanitize_terminal_text(c));
    }
    for cl in &corrupt_lines {
        let _ = writeln!(out, "  CORRUPT_LINE {}", sanitize_terminal_text(cl));
    }
    for (id, owner, lu) in &expired_leases {
        let o = owner.as_deref().unwrap_or("None");
        let _ = writeln!(
            out,
            "  EXPIRED_LEASE {id} owner={} lease_until={lu}",
            sanitize_terminal_text(o)
        );
    }
    for cs in &clock_skew {
        let _ = writeln!(out, "  CLOCK_SKEW {}", sanitize_terminal_text(cs));
    }
    for it in &illegal_transitions {
        let _ = writeln!(out, "  ILLEGAL_TRANSITION {}", sanitize_terminal_text(it));
    }
    CmdOutput::with_stdout(code, out)
}

// --- Redacted Mirror with exact integer preservation & safe git containment ---

#[derive(Debug, Clone)]
pub struct MirrorArgs {
    pub ledger: PathBuf,
    pub dst: PathBuf,
    pub redact_home: bool,
    pub check_only: bool,
    pub commit: bool,
    pub repo_dir: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone)]
enum ExactVal {
    Null,
    Bool(bool),
    Int(i64),
    BigInt(String),
    Float(f64),
    Str(String),
    Arr(Vec<ExactVal>),
    Obj(Vec<(String, ExactVal)>),
}

struct ExactJsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    allow_dup_keys: bool,
}

impl<'a> ExactJsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            allow_dup_keys: false,
        }
    }

    fn new_lenient(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            allow_dup_keys: true,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_root(mut self) -> Result<ExactVal, String> {
        self.skip_ws();
        let v = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters".to_string());
        }
        Ok(v)
    }

    fn parse_value(&mut self, depth: usize) -> Result<ExactVal, String> {
        if depth > 64 {
            return Err("nesting depth exceeded".to_string());
        }
        self.skip_ws();
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF".to_string())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(ExactVal::Str),
            b't' => self.expect(b"true", ExactVal::Bool(true)),
            b'f' => self.expect(b"false", ExactVal::Bool(false)),
            b'n' => self.expect(b"null", ExactVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("unexpected token".to_string()),
        }
    }

    fn expect(&mut self, lit: &[u8], v: ExactVal) -> Result<ExactVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(v)
        } else {
            Err("invalid literal".to_string())
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| "truncated escape".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated escape".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex".to_string())?;
        let v = u16::from_str_radix(s, 16).map_err(|_| "invalid hex".to_string())?;
        self.pos = end;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected quote".to_string());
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
                let &esc = self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "truncated escape".to_string())?;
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
                                return Err("unpaired surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp).ok_or_else(|| "invalid scalar".to_string())?
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid scalar".to_string())?
                        };
                        out.push(ch);
                    }
                    _ => return Err("invalid escape".to_string()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in string".to_string());
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let ch = self.input[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid utf-8".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<ExactVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let dstart = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == dstart {
            return Err("invalid number".to_string());
        }
        if self.pos - dstart > 1 && self.bytes[dstart] == b'0' {
            return Err("leading zero in number".to_string());
        }
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            let fstart = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fstart {
                return Err("invalid fraction".to_string());
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let estart = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == estart {
                return Err("invalid exponent".to_string());
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        if is_float {
            let f = s.parse::<f64>().map_err(|_| "invalid float".to_string())?;
            if !f.is_finite() {
                return Err("non-finite float".to_string());
            }
            Ok(ExactVal::Float(f))
        } else if let Ok(i) = s.parse::<i64>() {
            Ok(ExactVal::Int(i))
        } else {
            Ok(ExactVal::BigInt(s.to_string()))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<ExactVal, String> {
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(ExactVal::Arr(out));
        }
        loop {
            out.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ExactVal::Arr(out));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<ExactVal, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(ExactVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let v = self.parse_value(depth)?;
            if !self.allow_dup_keys && !seen.insert(k.clone()) {
                return Err("duplicate object key".to_string());
            }
            entries.push((k, v));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(ExactVal::Obj(entries));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

fn push_exact_val(out: &mut String, val: &ExactVal) {
    match val {
        ExactVal::Null => out.push_str("null"),
        ExactVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ExactVal::Int(i) => {
            let _ = write!(out, "{i}");
        }
        ExactVal::BigInt(s) => out.push_str(s),
        ExactVal::Float(f) => {
            let _ = write!(out, "{f}");
        }
        ExactVal::Str(s) => push_json_str(out, s),
        ExactVal::Arr(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_exact_val(out, item);
            }
            out.push(']');
        }
        ExactVal::Obj(entries) => {
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(out, k);
                out.push(':');
                push_exact_val(out, v);
            }
            out.push('}');
        }
    }
}

fn is_home_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'/' | b'\\' | b':' | b'"' | b'\'' | b'`' | b',' | b';' | b')' | b']' | b'}' | b'>'
        )
}

fn replace_home_path(input: &str, home_prefix: &str) -> String {
    if home_prefix.is_empty() {
        return input.to_string();
    }
    let hb = home_prefix.as_bytes();
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(hb) {
            let after = i + hb.len();
            if after == bytes.len() || is_home_delim(bytes[after]) {
                out.push(b'~');
                i = after;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("home path boundary replacement preserves UTF-8")
}

fn contains_home_path(input: &str, home_prefix: &str) -> bool {
    if home_prefix.is_empty() {
        return false;
    }
    let hb = home_prefix.as_bytes();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i + hb.len() <= bytes.len() {
        if bytes[i..].starts_with(hb) {
            let after = i + hb.len();
            if after == bytes.len() || is_home_delim(bytes[after]) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn sanitize_exact_val(val: ExactVal, home_prefix: Option<&str>) -> ExactVal {
    match val {
        ExactVal::Str(s) => {
            let mut red = redact_secrets(&s);
            if let Some(hp) = home_prefix {
                red = replace_home_path(&red, hp);
            }
            ExactVal::Str(red)
        }
        ExactVal::Arr(arr) => ExactVal::Arr(
            arr.into_iter()
                .map(|item| sanitize_exact_val(item, home_prefix))
                .collect(),
        ),
        ExactVal::Obj(entries) => ExactVal::Obj(
            entries
                .into_iter()
                .map(|(k, v)| (k, sanitize_exact_val(v, home_prefix)))
                .collect(),
        ),
        other => other,
    }
}

fn scan_exact_val_for_leak(val: &ExactVal, home_prefix: Option<&str>) -> Option<&'static str> {
    match val {
        ExactVal::Str(s) => {
            if has_pem_private_key_begin(s) {
                return Some("truncated_pem_header");
            }
            if redact_secrets(s) != *s {
                return Some("unredacted_secret_or_ip");
            }
            if let Some(hp) = home_prefix
                && contains_home_path(s, hp)
            {
                return Some("unredacted_home_path");
            }
            None
        }
        ExactVal::Arr(arr) => {
            for item in arr {
                if let Some(found) = scan_exact_val_for_leak(item, home_prefix) {
                    return Some(found);
                }
            }
            None
        }
        ExactVal::Obj(entries) => {
            for (k, v) in entries {
                if has_pem_private_key_begin(k) {
                    return Some("truncated_pem_header");
                }
                if redact_secrets(k) != *k {
                    return Some("unredacted_secret_or_ip");
                }
                if let Some(hp) = home_prefix
                    && contains_home_path(k, hp)
                {
                    return Some("unredacted_home_path");
                }
                if let Some(found) = scan_exact_val_for_leak(v, home_prefix) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_mirror_leak(serialized: &str, home_prefix: Option<&str>) -> Option<&'static str> {
    if has_pem_private_key_begin(serialized) {
        return Some("truncated_pem_header");
    }
    if serialized.is_empty() {
        return None;
    }
    let body = serialized.strip_suffix('\n').unwrap_or(serialized);
    for line in body.split('\n') {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        if parse_strict(s).is_err() {
            return Some("invalid_serialized_jsonl");
        }
        let Ok(val) = ExactJsonParser::new(s).parse_root() else {
            return Some("invalid_serialized_jsonl");
        };
        if let Some(found) = scan_exact_val_for_leak(&val, home_prefix) {
            return Some(found);
        }
    }
    None
}

fn path_has_parent_dir(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn to_lexical_abs(path: &Path) -> Result<PathBuf, String> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
        cwd.join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

fn resolve_closest_canonical(path: &Path) -> Result<PathBuf, String> {
    if let Ok(c) = fs::canonicalize(path) {
        return Ok(c);
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() && p != cur => {
                if let Ok(cp) = fs::canonicalize(p) {
                    let mut out = cp;
                    for comp in suffix.into_iter().rev() {
                        out.push(comp);
                    }
                    return Ok(out);
                }
                cur = p;
            }
            _ => return Ok(path.to_path_buf()),
        }
    }
}

fn resolve_git_mirror_target(
    dst: &Path,
    repo_dir_arg: Option<&str>,
) -> Result<(PathBuf, String), String> {
    if path_has_parent_dir(dst) {
        return Err(format!(
            "--dst must not contain '..' segments with --commit: {}",
            redact_secrets(&dst.display().to_string())
        ));
    }
    let dst_abs = to_lexical_abs(dst)?;
    let repo_abs = if let Some(raw_repo_str) = repo_dir_arg.map(str::trim).filter(|s| !s.is_empty())
    {
        let raw_repo = expand_tilde(raw_repo_str);
        if path_has_parent_dir(&raw_repo) {
            return Err(format!(
                "--repo-dir must not contain '..' segments: {}",
                redact_secrets(&raw_repo.display().to_string())
            ));
        }
        to_lexical_abs(&raw_repo)?
    } else {
        let mut cur = dst_abs
            .parent()
            .ok_or_else(|| "cannot locate git repo containing --dst (missing .git)".to_string())?;
        let mut found = None;
        loop {
            if cur.join(".git").exists() {
                found = Some(cur.to_path_buf());
                break;
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        found.ok_or_else(|| "cannot locate git repo containing --dst (missing .git)".to_string())?
    };

    let st = fs::symlink_metadata(&repo_abs).map_err(|e| {
        format!(
            "cannot stat --repo-dir {}: {e}",
            redact_secrets(&repo_abs.display().to_string())
        )
    })?;
    if st.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink repo-dir: {}",
            redact_secrets(&repo_abs.display().to_string())
        ));
    }
    if !st.is_dir() {
        return Err(format!(
            "--repo-dir is not a directory: {}",
            redact_secrets(&repo_abs.display().to_string())
        ));
    }
    if !repo_abs.join(".git").exists() {
        return Err(format!(
            "--repo-dir does not contain .git: {}",
            redact_secrets(&repo_abs.display().to_string())
        ));
    }

    let repo_real = fs::canonicalize(&repo_abs).map_err(|e| {
        format!(
            "cannot canonicalize --repo-dir {}: {e}",
            redact_secrets(&repo_abs.display().to_string())
        )
    })?;

    if let Some(dst_parent) = dst_abs.parent() {
        let dst_parent_real = resolve_closest_canonical(dst_parent)?;
        if !dst_parent_real.starts_with(&repo_real) {
            return Err(format!(
                "--dst escapes --repo-dir after symlink resolution: {}",
                redact_secrets(&dst_abs.display().to_string())
            ));
        }
    }
    if let Ok(dst_meta) = fs::symlink_metadata(&dst_abs) {
        if dst_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink path inside repo-dir: {}",
                redact_secrets(&dst_abs.display().to_string())
            ));
        }
        let dst_real = resolve_closest_canonical(&dst_abs)?;
        if !dst_real.starts_with(&repo_real) {
            return Err(format!(
                "--dst escapes --repo-dir after symlink resolution: {}",
                redact_secrets(&dst_abs.display().to_string())
            ));
        }
    }

    let (walk_base, rel_path_owned) = if let Ok(rel) = dst_abs.strip_prefix(&repo_abs) {
        (repo_abs.clone(), rel.to_path_buf())
    } else {
        // Mixed-prefix path (e.g., `/tmp/...` vs `/private/tmp/...`): find the shallowest lexical
        // ancestor prefix `p` of `dst_abs` whose canonical path equals `repo_real`, then walk the
        // lexical components beneath `p` via `symlink_metadata` so internal symlinks (including
        // self-links to `.`) are always caught and rejected.
        let mut matched_prefix: Option<PathBuf> = None;
        let mut anc = dst_abs.parent();
        while let Some(p) = anc {
            if let Ok(canon_p) = fs::canonicalize(p)
                && canon_p == repo_real
            {
                matched_prefix = Some(p.to_path_buf());
            }
            anc = p.parent();
        }
        let p = matched_prefix.ok_or_else(|| {
            format!(
                "--dst escapes --repo-dir: {}",
                redact_secrets(&dst_abs.display().to_string())
            )
        })?;
        let rel = dst_abs.strip_prefix(&p).map_err(|_| {
            format!(
                "--dst escapes --repo-dir: {}",
                redact_secrets(&dst_abs.display().to_string())
            )
        })?;
        (p, rel.to_path_buf())
    };
    let rel_path = rel_path_owned.as_path();
    if rel_path.as_os_str().is_empty() || path_has_parent_dir(rel_path) {
        return Err(format!(
            "--dst escapes --repo-dir: {}",
            redact_secrets(&dst_abs.display().to_string())
        ));
    }
    for comp in rel_path.components() {
        if let Component::Normal(c) = comp
            && c == ".git"
        {
            return Err(format!(
                "--dst must not target .git directory: {}",
                redact_secrets(&dst_abs.display().to_string())
            ));
        }
    }

    let mut cur = walk_base;
    for comp in rel_path.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(cst) => {
                if cst.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink path inside repo-dir: {}",
                        redact_secrets(&cur.display().to_string())
                    ));
                }
            }
            Err(_) => break,
        }
    }

    let rel_posix = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if rel_posix.is_empty() {
        return Err(format!(
            "--dst escapes --repo-dir: {}",
            redact_secrets(&dst_abs.display().to_string())
        ));
    }
    Ok((repo_real, rel_posix))
}

fn git_commit_mirror(repo_dir: &Path, rel: &str, sha12: &str) -> Result<bool, String> {
    let add_out = run_cmd_timeout("git", &["add", "--", rel], Some(repo_dir), GIT_COMMIT_TIMEOUT)
        .map_err(|e| format!("git add failed: {e}"))?;
    if add_out.timed_out {
        return Err("git add timed out after 20s".to_string());
    }
    if add_out.code != 0 {
        let detail = String::from_utf8_lossy(&add_out.stderr);
        return Err(format!(
            "git add failed (rc={}): {}",
            add_out.code,
            redact_secrets(detail.trim())
        ));
    }
    let diff_out = run_cmd_timeout(
        "git",
        &["diff", "--cached", "--quiet", "--", rel],
        Some(repo_dir),
        GIT_COMMIT_TIMEOUT,
    )
    .map_err(|e| format!("git diff --cached failed: {e}"))?;
    if diff_out.timed_out {
        return Err("git diff --cached timed out after 20s".to_string());
    }
    match diff_out.code {
        0 => return Ok(false),
        1 => {}
        other => {
            let detail = String::from_utf8_lossy(&diff_out.stderr);
            return Err(format!(
                "git diff --cached failed (rc={other}): {}",
                redact_secrets(detail.trim())
            ));
        }
    }
    let msg = format!("chore(tasks): mirror snapshot {sha12}");
    let commit_out = run_cmd_timeout(
        "git",
        &["commit", "-m", &msg, "--", rel],
        Some(repo_dir),
        GIT_COMMIT_TIMEOUT,
    )
    .map_err(|e| format!("git commit failed: {e}"))?;
    if commit_out.timed_out {
        return Err("git commit timed out after 20s".to_string());
    }
    if commit_out.code != 0 {
        let detail = String::from_utf8_lossy(&commit_out.stderr);
        return Err(format!(
            "git commit failed (rc={}): {}",
            commit_out.code,
            redact_secrets(detail.trim())
        ));
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn format_mirror_output(
    as_json: bool,
    ok: bool,
    check_only: bool,
    changed: bool,
    lines: usize,
    sha256: &str,
    committed: bool,
    dst: &Path,
    redact_home: bool,
    home_prefix: Option<&str>,
) -> String {
    let sha12 = &sha256[..12.min(sha256.len())];
    if as_json {
        let mut dst_out = redact_secrets(&dst.display().to_string());
        if let Some(hp) = home_prefix {
            dst_out = replace_home_path(&dst_out, hp);
        }
        let mut out = String::with_capacity(256);
        let _ = write!(
            out,
            "{{\"ok\":{},\"check_only\":{},\"changed\":{},\"lines\":{lines},\"sha256\":",
            if ok { "true" } else { "false" },
            if check_only { "true" } else { "false" },
            if changed { "true" } else { "false" }
        );
        push_json_str(&mut out, sha256);
        out.push_str(",\"sha256_short\":");
        push_json_str(&mut out, sha12);
        let _ = write!(
            out,
            ",\"committed\":{},\"dst\":",
            if committed { "true" } else { "false" }
        );
        push_json_str(&mut out, &dst_out);
        let _ = writeln!(
            out,
            ",\"redact_home\":{}}}",
            if redact_home { "true" } else { "false" }
        );
        return out;
    }
    let tag = if check_only && changed {
        "MIRROR_DRIFT"
    } else {
        "MIRROR_OK"
    };
    format!(
        "{tag} changed={} lines={lines} sha256={sha12} committed={}\n",
        if changed { "true" } else { "false" },
        if committed { "true" } else { "false" }
    )
}

pub fn cmd_mirror(args: &MirrorArgs) -> CmdOutput {
    if args.check_only && args.commit {
        return CmdOutput::fail(
            2,
            "error: --check-only and --commit are mutually exclusive\n",
        );
    }
    if let Err(e) = validate_dst_path(&args.dst, "mirror destination") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }

    let mut dst = args.dst.clone();
    let mut repo_target: Option<(PathBuf, String)> = None;
    if args.commit {
        match resolve_git_mirror_target(&dst, args.repo_dir.as_deref()) {
            Ok((repo_dir, rel)) => {
                dst = repo_dir.join(&rel);
                if let Err(e) = validate_dst_path(&dst, "mirror destination") {
                    return CmdOutput::fail(2, format!("error: {e}\n"));
                }
                repo_target = Some((repo_dir, rel));
            }
            Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
        }
    }

    if let Err(e) = ensure_regular_or_absent(&args.ledger, "ledger") {
        return CmdOutput::fail(2, format!("error: {e}\n"));
    }
    let raw = match read_bytes_strict(&args.ledger, MAX_LEDGER_BYTES as usize, "ledger") {
        Ok(Some(b)) => b,
        Ok(None) => {
            return CmdOutput::fail(
                2,
                format!(
                    "error: ledger not found: {}\n",
                    redact_secrets(&args.ledger.display().to_string())
                ),
            );
        }
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };

    let (_, rep) = replay_jsonl_bytes(&raw, now_epoch_utc());
    if let Some(err_msg) = check_corrupt_ledger(&rep) {
        return CmdOutput::fail(2, err_msg);
    }

    let home_str = home_dir().display().to_string();
    let home_trimmed = home_str.trim_end_matches('/');
    let home_prefix = if args.redact_home && !home_trimmed.is_empty() {
        Some(home_trimmed)
    } else {
        None
    };

    let text = match std::str::from_utf8(&raw) {
        Ok(t) => t,
        Err(e) => return CmdOutput::fail(2, format!("error: invalid UTF-8 in ledger: {e}\n")),
    };
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut sanitized_lines = Vec::new();
    for line in body.split('\n') {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        if let Err(e) = parse_strict(s) {
            return CmdOutput::fail(2, format!("error: invalid JSON in ledger: {e}\n"));
        }
        let val = match ExactJsonParser::new(s).parse_root() {
            Ok(v) => v,
            Err(e) => return CmdOutput::fail(2, format!("error: invalid JSON in ledger: {e}\n")),
        };
        let san = sanitize_exact_val(val, home_prefix);
        let mut out_line = String::with_capacity(s.len());
        push_exact_val(&mut out_line, &san);
        sanitized_lines.push(out_line);
    }

    let serialized = if sanitized_lines.is_empty() {
        String::new()
    } else {
        let mut s = sanitized_lines.join("\n");
        s.push('\n');
        s
    };

    if let Some(leak) = find_mirror_leak(&serialized, home_prefix) {
        return CmdOutput::fail(
            2,
            format!("error: mirror post-scan aborted ({leak}); destination was not modified\n"),
        );
    }

    let data = serialized.as_bytes();
    let sha256 = sha256_hex(data);
    let existing_sha = match sha256_regular_file(&dst, "mirror destination") {
        Ok(s) => s,
        Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
    };
    let changed = existing_sha.as_deref() != Some(sha256.as_str());

    if args.check_only {
        let out = format_mirror_output(
            args.json,
            !changed,
            true,
            changed,
            sanitized_lines.len(),
            &sha256,
            false,
            &dst,
            args.redact_home,
            home_prefix,
        );
        return CmdOutput::with_stdout(if changed { 1 } else { 0 }, out);
    }

    let mut committed = false;
    if changed {
        if let Err(e) = write_atomic_0600(&dst, data, "mirror destination", true) {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        if let Some((ref repo_dir, ref rel)) = repo_target {
            match git_commit_mirror(repo_dir, rel, &sha256[..12]) {
                Ok(c) => committed = c,
                Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
            }
        }
    }

    let out = format_mirror_output(
        args.json,
        true,
        false,
        changed,
        sanitized_lines.len(),
        &sha256,
        committed,
        &dst,
        args.redact_home,
        home_prefix,
    );
    CmdOutput::ok(out)
}

/// Default TTL constant re-exported for CLI defaults.
pub const DEFAULT_LEASE_TTL: i64 = LEASE_TTL_DEFAULT_S as i64;
