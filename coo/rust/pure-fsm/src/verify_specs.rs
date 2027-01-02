//! Native Rust verifier for `coo/specs/chat-fsm.v2.json` and `coo/specs/task-fsm.v1.json`.
//!
//! Reads both JSON specs strictly via `pure_common::json::parse_strict`, checks exact SHA-256
//! digests against compiled constants, verifies exact state/event/transition/limit/alias parity
//! against compiled `spec_gen.rs` and `task_spec_gen.rs`, and runs graph reachability +
//! deadlock-freedom + conformance checks.

use crate::task_fsm::{
    ALL_DERIVED_STATES, ALL_PRIORITIES, ALL_TASK_EVENTS, ALL_TASK_STATES, ALLOWED_INITIAL_STATES,
    BACKOFF_BASE_S, BACKOFF_MAX_S, DEFAULT_PRIORITY, EVIDENCE_REQUIRED_STATES, LEASE_TTL_DEFAULT_S,
    LEASE_TTL_MAX_S, LEASE_TTL_MIN_S, MAX_ATTEMPTS, MAX_DEPS, MAX_REJECTED, TASK_FSM_SPEC_SHA256,
    TASK_FSM_VERSION, TERMINAL_STATES, TaskState, WIP_ACTIVE_STATES, task_conformance_report_json,
};
use crate::{
    ALL_STATES, CHAT_FSM_SPEC_SHA256, CHAT_STATE_ACTIVE_TASKS_MAX, CHAT_STATE_EVENT_ID_MAX_LEN,
    CHAT_STATE_HISTORY_MAX, CHAT_STATE_MESSAGE_ID_MAX_LEN, CHAT_STATE_REASON_MAX_LEN,
    CHAT_STATE_SEEN_EVENT_IDS_MAX, CHAT_STATE_TASK_ID_MAX_LEN, CHAT_STATE_VERSION, ChatState,
    EVENT_ALIASES, INITIAL_STATE, TASK_PRIORITY, conformance_report_json, verify_model,
};
use pure_common::json::{JsonValue, parse_strict};
use pure_common::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const CHAT_SPEC_REL: &str = "coo/specs/chat-fsm.v2.json";
const TASK_SPEC_REL: &str = "coo/specs/task-fsm.v1.json";
const MAX_SPEC_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifySpecsReport {
    pub chat_sha256: String,
    pub task_sha256: String,
    pub chat_states: usize,
    pub task_states: usize,
}

impl VerifySpecsReport {
    pub fn summary_line(&self) -> String {
        let chat12 = &self.chat_sha256[..12.min(self.chat_sha256.len())];
        let task12 = &self.task_sha256[..12.min(self.task_sha256.len())];
        format!(
            "FSM_SPECS_OK chat_sha256={chat12} task_sha256={task12} chat_states={} task_states={}",
            self.chat_states, self.task_states
        )
    }
}

fn has_both_specs(dir: &Path) -> bool {
    dir.join(CHAT_SPEC_REL).is_file() && dir.join(TASK_SPEC_REL).is_file()
}

pub fn detect_repo_root(explicit_repo: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit_repo {
        if has_both_specs(p) {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "missing spec files under explicit --repo '{}'",
            p.display()
        ));
    }

    if let Ok(env_repo) = env::var("PURE_REPO") {
        let trimmed = env_repo.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if has_both_specs(&p) {
                return Ok(p);
            }
        }
    }

    let mut roots_to_walk = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        roots_to_walk.push(cwd);
    }
    if let Ok(exe) = env::current_exe()
        && let Some(parent) = exe.parent()
    {
        roots_to_walk.push(parent.to_path_buf());
    }
    for start in roots_to_walk {
        let mut cur = start.as_path();
        loop {
            if has_both_specs(cur) {
                return Ok(cur.to_path_buf());
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
    }

    Err(format!(
        "cannot locate repo root containing {CHAT_SPEC_REL} and {TASK_SPEC_REL} (pass --repo <path>)"
    ))
}

fn read_spec_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let target = match (path.parent(), path.file_name()) {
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
    opts.custom_flags(
        pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK | pure_common::fs::O_CLOEXEC,
    );
    let file = opts
        .open(&target)
        .map_err(|e| format!("cannot open spec {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot fstat spec {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("refusing non-regular spec file: {}", path.display()));
    }
    if meta.len() > MAX_SPEC_BYTES as u64 {
        return Err(format!(
            "spec file exceeds {MAX_SPEC_BYTES} bytes: {}",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_SPEC_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read spec {}: {e}", path.display()))?;
    if buf.len() > MAX_SPEC_BYTES {
        return Err(format!(
            "spec file exceeds {MAX_SPEC_BYTES} bytes: {}",
            path.display()
        ));
    }
    Ok(buf)
}

fn get_obj<'a>(val: &'a JsonValue, ctx: &str) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    val.as_object()
        .ok_or_else(|| format!("{ctx}: expected JSON object"))
}

fn get_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str, ctx: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("{ctx}: missing or non-string field '{key}'"))
}

fn get_u64(obj: &BTreeMap<String, JsonValue>, key: &str, ctx: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(JsonValue::as_u64_exact)
        .ok_or_else(|| format!("{ctx}: missing or non-uint field '{key}'"))
}

fn get_str_vec(obj: &BTreeMap<String, JsonValue>, key: &str, ctx: &str) -> Result<Vec<String>, String> {
    let arr = obj
        .get(key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("{ctx}: missing or non-array field '{key}'"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{ctx}: '{key}' contains non-string element"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn push_ascii_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) <= 0x7F => out.push(c),
            c => {
                use std::fmt::Write as _;
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

#[derive(Debug, Clone)]
enum ExactJson {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<ExactJson>),
    Obj(BTreeMap<String, ExactJson>),
}

struct ExactParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ExactParser<'a> {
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

    fn parse_root(mut self) -> Result<ExactJson, String> {
        self.skip_ws();
        let v = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters".to_string());
        }
        Ok(v)
    }

    fn parse_value(&mut self, depth: usize) -> Result<ExactJson, String> {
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
            b'"' => self.parse_string().map(ExactJson::Str),
            b't' => self.expect_lit(b"true", ExactJson::Bool(true)),
            b'f' => self.expect_lit(b"false", ExactJson::Bool(false)),
            b'n' => self.expect_lit(b"null", ExactJson::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("unexpected token".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: ExactJson) -> Result<ExactJson, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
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
                return Err("unescaped control character".to_string());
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

    fn parse_number(&mut self) -> Result<ExactJson, String> {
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
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        if is_float {
            let f = s.parse::<f64>().map_err(|_| "invalid float".to_string())?;
            if !f.is_finite() {
                return Err("non-finite float".to_string());
            }
            Ok(ExactJson::Float(f))
        } else {
            let i = s.parse::<i64>().map_err(|_| "invalid int".to_string())?;
            Ok(ExactJson::Int(i))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<ExactJson, String> {
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(ExactJson::Arr(out));
        }
        loop {
            out.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ExactJson::Arr(out));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<ExactJson, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(ExactJson::Obj(map));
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
            if map.insert(k, v).is_some() {
                return Err("duplicate object key".to_string());
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(ExactJson::Obj(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

fn push_canonical_json(out: &mut String, val: &ExactJson) {
    match val {
        ExactJson::Null => out.push_str("null"),
        ExactJson::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ExactJson::Int(i) => out.push_str(&i.to_string()),
        ExactJson::Float(f) => {
            if f.fract() == 0.0 {
                use std::fmt::Write as _;
                let _ = write!(out, "{f:.1}");
            } else {
                out.push_str(&f.to_string());
            }
        }
        ExactJson::Str(s) => push_ascii_json_str(out, s),
        ExactJson::Arr(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_canonical_json(out, item);
            }
            out.push(']');
        }
        ExactJson::Obj(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_ascii_json_str(out, k);
                out.push(':');
                push_canonical_json(out, v);
            }
            out.push('}');
        }
    }
}

/// Computes canonical spec SHA-256 matching `json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"`.
pub fn canonical_spec_sha256(text: &str) -> Result<String, String> {
    let val = ExactParser::new(text).parse_root()?;
    let mut canonical = String::with_capacity(text.len());
    push_canonical_json(&mut canonical, &val);
    canonical.push('\n');
    Ok(sha256_hex(canonical.as_bytes()))
}

fn verify_chat_spec_bytes(bytes: &[u8], check_sha: bool) -> Result<(String, usize), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| format!("chat-fsm spec invalid UTF-8: {e}"))?;
    let root_val = parse_strict(text)
        .map_err(|e| format!("chat-fsm spec invalid strict JSON: {e}"))?;
    let sha = canonical_spec_sha256(text)
        .map_err(|e| format!("chat-fsm spec canonicalization failed: {e}"))?;
    if check_sha && sha != CHAT_FSM_SPEC_SHA256 {
        return Err(format!(
            "chat-fsm spec SHA-256 drift: file={sha} compiled={CHAT_FSM_SPEC_SHA256}"
        ));
    }
    let root = get_obj(&root_val, "chat-fsm")?;

    let schema_ver = get_u64(root, "schema_version", "chat-fsm")?;
    if schema_ver != 1 {
        return Err(format!(
            "chat-fsm schema_version mismatch: spec={schema_ver} expected=1"
        ));
    }

    let ver = get_u64(root, "version", "chat-fsm")?;
    if ver != CHAT_STATE_VERSION as u64 {
        return Err(format!(
            "chat-fsm version mismatch: spec={ver} compiled={CHAT_STATE_VERSION}"
        ));
    }

    let initial = get_str(root, "initial_state", "chat-fsm")?;
    if initial != INITIAL_STATE.as_str() {
        return Err(format!(
            "chat-fsm initial_state mismatch: spec={initial} compiled={}",
            INITIAL_STATE.as_str()
        ));
    }

    let states = get_str_vec(root, "states", "chat-fsm")?;
    let expected_states: Vec<String> = ALL_STATES.iter().map(|s| s.as_str().to_string()).collect();
    if states != expected_states {
        return Err(format!(
            "chat-fsm states mismatch: spec={states:?} compiled={expected_states:?}"
        ));
    }
    let state_set: BTreeSet<String> = states.iter().cloned().collect();

    let task_prio = get_str_vec(root, "task_priority", "chat-fsm")?;
    let expected_prio: Vec<String> = TASK_PRIORITY.iter().map(|s| s.as_str().to_string()).collect();
    if task_prio != expected_prio {
        return Err(format!(
            "chat-fsm task_priority mismatch: spec={task_prio:?} compiled={expected_prio:?}"
        ));
    }

    let limits = get_obj(
        root.get("limits")
            .ok_or_else(|| "chat-fsm: missing 'limits'".to_string())?,
        "chat-fsm.limits",
    )?;
    for (key, expected) in [
        ("active_tasks_max", CHAT_STATE_ACTIVE_TASKS_MAX as u64),
        ("event_id_max_len", CHAT_STATE_EVENT_ID_MAX_LEN as u64),
        ("history_max", CHAT_STATE_HISTORY_MAX as u64),
        ("message_id_max_len", CHAT_STATE_MESSAGE_ID_MAX_LEN as u64),
        ("reason_max_len", CHAT_STATE_REASON_MAX_LEN as u64),
        ("seen_event_ids_max", CHAT_STATE_SEEN_EVENT_IDS_MAX as u64),
        ("task_id_max_len", CHAT_STATE_TASK_ID_MAX_LEN as u64),
    ] {
        let actual = get_u64(limits, key, "chat-fsm.limits")?;
        if actual != expected {
            return Err(format!(
                "chat-fsm limit '{key}' mismatch: spec={actual} compiled={expected}"
            ));
        }
    }

    let trans_obj = get_obj(
        root.get("transitions")
            .ok_or_else(|| "chat-fsm: missing 'transitions'".to_string())?,
        "chat-fsm.transitions",
    )?;
    let trans_keys: BTreeSet<String> = trans_obj.keys().cloned().collect();
    if trans_keys != state_set {
        return Err(format!(
            "chat-fsm transitions keys mismatch: spec={trans_keys:?} states={state_set:?}"
        ));
    }
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for st in ALL_STATES {
        let src = st.as_str();
        let targets = get_str_vec(trans_obj, src, "chat-fsm.transitions")?;
        let target_set: BTreeSet<String> = targets.iter().cloned().collect();
        if target_set.len() != targets.len() {
            return Err(format!("chat-fsm transitions[{src}] contains duplicate targets"));
        }
        for t in &target_set {
            if !state_set.contains(t) {
                return Err(format!("chat-fsm transitions[{src}] references unknown state '{t}'"));
            }
        }
        let compiled_targets: BTreeSet<String> = st
            .allowed_targets()
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
        if target_set != compiled_targets {
            return Err(format!(
                "chat-fsm transitions[{src}] mismatch: spec={target_set:?} compiled={compiled_targets:?}"
            ));
        }
        graph.insert(src.to_string(), target_set);
    }

    let aliases_obj = get_obj(
        root.get("event_aliases")
            .ok_or_else(|| "chat-fsm: missing 'event_aliases'".to_string())?,
        "chat-fsm.event_aliases",
    )?;
    let mut spec_aliases: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in aliases_obj {
        let target = v
            .as_str()
            .ok_or_else(|| format!("chat-fsm.event_aliases['{k}'] must be string"))?;
        if !state_set.contains(target) {
            return Err(format!(
                "chat-fsm.event_aliases['{k}'] targets unknown state '{target}'"
            ));
        }
        spec_aliases.insert(k.clone(), target.to_string());
    }
    let compiled_aliases: BTreeMap<String, String> = EVENT_ALIASES
        .iter()
        .map(|(k, st)| ((*k).to_string(), st.as_str().to_string()))
        .collect();
    if spec_aliases != compiled_aliases {
        return Err(format!(
            "chat-fsm event_aliases mismatch: spec={spec_aliases:?} compiled={compiled_aliases:?}"
        ));
    }

    // Graph checks on parsed chat spec: all states reachable from initial, no deadlock sinks.
    check_graph_reachability(&state_set, &graph, initial, "chat-fsm")?;
    check_graph_returns_to(&state_set, &graph, initial, "chat-fsm")?;

    // Verify compiled chat model + conformance invariants.
    verify_model().map_err(|e| format!("chat-fsm verify_model failed: {e}"))?;
    let _ = conformance_report_json()
        .map_err(|e| format!("chat-fsm conformance_report_json failed: {e}"))?;

    // Ensure ChatState enum round-trip agrees with spec states.
    for s in &states {
        s.parse::<ChatState>()
            .map_err(|e| format!("chat-fsm state parse failed for '{s}': {e}"))?;
    }

    Ok((sha, states.len()))
}

fn verify_task_spec_bytes(bytes: &[u8], check_sha: bool) -> Result<(String, usize), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| format!("task-fsm spec invalid UTF-8: {e}"))?;
    let root_val = parse_strict(text)
        .map_err(|e| format!("task-fsm spec invalid strict JSON: {e}"))?;
    let sha = canonical_spec_sha256(text)
        .map_err(|e| format!("task-fsm spec canonicalization failed: {e}"))?;
    if check_sha && sha != TASK_FSM_SPEC_SHA256 {
        return Err(format!(
            "task-fsm spec SHA-256 drift: file={sha} compiled={TASK_FSM_SPEC_SHA256}"
        ));
    }
    let root = get_obj(&root_val, "task-fsm")?;

    let schema_ver = get_u64(root, "schema_version", "task-fsm")?;
    if schema_ver != 1 {
        return Err(format!(
            "task-fsm schema_version mismatch: spec={schema_ver} expected=1"
        ));
    }

    let ver = get_u64(root, "version", "task-fsm")?;
    if ver != TASK_FSM_VERSION as u64 {
        return Err(format!(
            "task-fsm version mismatch: spec={ver} compiled={TASK_FSM_VERSION}"
        ));
    }

    let initial = get_str(root, "initial_state", "task-fsm")?;
    if initial != TaskState::Backlog.as_str() {
        return Err(format!(
            "task-fsm initial_state mismatch: spec={initial} compiled=backlog"
        ));
    }

    let states = get_str_vec(root, "states", "task-fsm")?;
    let expected_states: Vec<String> = ALL_TASK_STATES.iter().map(|s| s.as_str().to_string()).collect();
    if states != expected_states {
        return Err(format!(
            "task-fsm states mismatch: spec={states:?} compiled={expected_states:?}"
        ));
    }
    let state_set: BTreeSet<String> = states.iter().cloned().collect();

    let allowed_init = get_str_vec(root, "allowed_initial_states", "task-fsm")?;
    let expected_init: Vec<String> = ALLOWED_INITIAL_STATES
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    if allowed_init != expected_init {
        return Err(format!(
            "task-fsm allowed_initial_states mismatch: spec={allowed_init:?} compiled={expected_init:?}"
        ));
    }

    let terminals = get_str_vec(root, "terminal_states", "task-fsm")?;
    let expected_terms: Vec<String> = TERMINAL_STATES
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    if terminals != expected_terms {
        return Err(format!(
            "task-fsm terminal_states mismatch: spec={terminals:?} compiled={expected_terms:?}"
        ));
    }
    let terminal_set: BTreeSet<String> = terminals.iter().cloned().collect();

    let ev_req = get_str_vec(root, "evidence_required_states", "task-fsm")?;
    let expected_ev_req: Vec<String> = EVIDENCE_REQUIRED_STATES
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    if ev_req != expected_ev_req {
        return Err(format!(
            "task-fsm evidence_required_states mismatch: spec={ev_req:?} compiled={expected_ev_req:?}"
        ));
    }
    let ev_req_set: BTreeSet<String> = ev_req.iter().cloned().collect();

    let wip = get_str_vec(root, "wip_active_states", "task-fsm")?;
    let expected_wip: Vec<String> = WIP_ACTIVE_STATES
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    if wip != expected_wip {
        return Err(format!(
            "task-fsm wip_active_states mismatch: spec={wip:?} compiled={expected_wip:?}"
        ));
    }

    let derived = get_str_vec(root, "derived_states", "task-fsm")?;
    let expected_derived: Vec<String> = ALL_DERIVED_STATES
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    if derived != expected_derived {
        return Err(format!(
            "task-fsm derived_states mismatch: spec={derived:?} compiled={expected_derived:?}"
        ));
    }

    let prios_obj = get_obj(
        root.get("priorities")
            .ok_or_else(|| "task-fsm: missing 'priorities'".to_string())?,
        "task-fsm.priorities",
    )?;
    let mut spec_prios: BTreeMap<String, u64> = BTreeMap::new();
    for (k, v) in prios_obj {
        let rank = v
            .as_u64_exact()
            .ok_or_else(|| format!("task-fsm.priorities['{k}'] must be uint"))?;
        spec_prios.insert(k.clone(), rank);
    }
    let compiled_prios: BTreeMap<String, u64> = ALL_PRIORITIES
        .iter()
        .map(|p| (p.as_str().to_string(), p.rank() as u64))
        .collect();
    if spec_prios != compiled_prios {
        return Err(format!(
            "task-fsm priorities mismatch: spec={spec_prios:?} compiled={compiled_prios:?}"
        ));
    }
    let def_prio = get_str(root, "default_priority", "task-fsm")?;
    if def_prio != DEFAULT_PRIORITY.as_str() {
        return Err(format!(
            "task-fsm default_priority mismatch: spec={def_prio} compiled={}",
            DEFAULT_PRIORITY.as_str()
        ));
    }

    let limits = get_obj(
        root.get("limits")
            .ok_or_else(|| "task-fsm: missing 'limits'".to_string())?,
        "task-fsm.limits",
    )?;
    for (key, expected) in [
        ("max_attempts", MAX_ATTEMPTS as u64),
        ("backoff_base_s", BACKOFF_BASE_S),
        ("backoff_max_s", BACKOFF_MAX_S),
        ("lease_ttl_default_s", LEASE_TTL_DEFAULT_S),
        ("lease_ttl_min_s", LEASE_TTL_MIN_S),
        ("lease_ttl_max_s", LEASE_TTL_MAX_S),
        ("max_deps", MAX_DEPS as u64),
        ("max_rejected", MAX_REJECTED as u64),
    ] {
        let actual = get_u64(limits, key, "task-fsm.limits")?;
        if actual != expected {
            return Err(format!(
                "task-fsm limit '{key}' mismatch: spec={actual} compiled={expected}"
            ));
        }
    }

    let matrix_obj = get_obj(
        root.get("transition_matrix")
            .ok_or_else(|| "task-fsm: missing 'transition_matrix'".to_string())?,
        "task-fsm.transition_matrix",
    )?;
    let matrix_keys: BTreeSet<String> = matrix_obj.keys().cloned().collect();
    if matrix_keys != state_set {
        return Err(format!(
            "task-fsm transition_matrix keys mismatch: spec={matrix_keys:?} states={state_set:?}"
        ));
    }
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for st in ALL_TASK_STATES {
        let src = st.as_str();
        let targets = get_str_vec(matrix_obj, src, "task-fsm.transition_matrix")?;
        let target_set: BTreeSet<String> = targets.iter().cloned().collect();
        if target_set.len() != targets.len() {
            return Err(format!(
                "task-fsm transition_matrix[{src}] contains duplicate targets"
            ));
        }
        for t in &target_set {
            if !state_set.contains(t) {
                return Err(format!(
                    "task-fsm transition_matrix[{src}] references unknown state '{t}'"
                ));
            }
        }
        let compiled_targets: BTreeSet<String> = st
            .allowed_targets()
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
        if target_set != compiled_targets {
            return Err(format!(
                "task-fsm transition_matrix[{src}] mismatch: spec={target_set:?} compiled={compiled_targets:?}"
            ));
        }
        graph.insert(src.to_string(), target_set);
    }

    let events_obj = get_obj(
        root.get("events")
            .ok_or_else(|| "task-fsm: missing 'events'".to_string())?,
        "task-fsm.events",
    )?;
    let spec_event_names: BTreeSet<String> = events_obj.keys().cloned().collect();
    let compiled_event_names: BTreeSet<String> = ALL_TASK_EVENTS
        .iter()
        .map(|e| e.as_str().to_string())
        .collect();
    if spec_event_names != compiled_event_names {
        return Err(format!(
            "task-fsm events mismatch: spec={spec_event_names:?} compiled={compiled_event_names:?}"
        ));
    }
    let init_set: BTreeSet<String> = allowed_init.iter().cloned().collect();
    for (ev_name, ev_val) in events_obj {
        let ev_map = get_obj(ev_val, &format!("task-fsm.events.{ev_name}"))?;
        let allowed_from = get_str_vec(ev_map, "allowed_from", &format!("task-fsm.events.{ev_name}"))?;
        let allowed_to = get_str_vec(ev_map, "allowed_to", &format!("task-fsm.events.{ev_name}"))?;
        let req_ev = ev_map
            .get("requires_evidence")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| format!("task-fsm.events.{ev_name}: missing bool 'requires_evidence'"))?;
        let clears_ev = ev_map
            .get("clears_evidence")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| format!("task-fsm.events.{ev_name}: missing bool 'clears_evidence'"))?;
        let expected_clears = ev_name == "reopen";
        if clears_ev != expected_clears {
            return Err(format!(
                "task-fsm.events.{ev_name}: clears_evidence={clears_ev} expected={expected_clears}"
            ));
        }
        if allowed_to.is_empty() {
            return Err(format!("task-fsm.events.{ev_name}: allowed_to must not be empty"));
        }
        for t in &allowed_to {
            if !state_set.contains(t) {
                return Err(format!("task-fsm.events.{ev_name}: unknown allowed_to state '{t}'"));
            }
            if ev_req_set.contains(t) && !req_ev {
                return Err(format!(
                    "task-fsm.events.{ev_name}: targets evidence-required state '{t}' with requires_evidence=false"
                ));
            }
        }
        if ev_name == "create" {
            if !allowed_from.is_empty() {
                return Err(format!(
                    "task-fsm.events.create: allowed_from must be empty, got {allowed_from:?}"
                ));
            }
            for t in &allowed_to {
                if !init_set.contains(t) {
                    return Err(format!(
                        "task-fsm.events.create: target '{t}' not in allowed_initial_states"
                    ));
                }
            }
        } else {
            if allowed_from.is_empty() {
                return Err(format!("task-fsm.events.{ev_name}: allowed_from must not be empty"));
            }
            for f in &allowed_from {
                let targets = graph
                    .get(f)
                    .ok_or_else(|| format!("task-fsm.events.{ev_name}: unknown allowed_from '{f}'"))?;
                for t in &allowed_to {
                    if !targets.contains(t) {
                        return Err(format!(
                            "task-fsm.events.{ev_name}: edge {f}->{t} not permitted by transition_matrix"
                        ));
                    }
                }
            }
        }
    }

    // Graph checks:
    // 1. All states reachable from initial (`backlog`).
    check_graph_reachability(&state_set, &graph, initial, "task-fsm")?;
    // 2. Non-terminal states must have outgoing edges AND a directed path to a terminal state (no deadlock sinks).
    for st in &state_set {
        let targets = graph.get(st).expect("validated keys");
        if targets.is_empty() {
            return Err(format!("task-fsm deadlock sink: state '{st}' has no outgoing transitions"));
        }
        if !terminal_set.contains(st) {
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            let mut q = VecDeque::new();
            visited.insert(st.as_str());
            q.push_back(st.as_str());
            let mut reaches_terminal = false;
            while let Some(cur) = q.pop_front() {
                if terminal_set.contains(cur) {
                    reaches_terminal = true;
                    break;
                }
                if let Some(nxts) = graph.get(cur) {
                    for nxt in nxts {
                        if visited.insert(nxt.as_str()) {
                            q.push_back(nxt.as_str());
                        }
                    }
                }
            }
            if !reaches_terminal {
                return Err(format!(
                    "task-fsm deadlock: non-terminal state '{st}' has no path to any terminal state"
                ));
            }
        }
    }

    // Verify compiled task conformance vectors pass.
    let _ = task_conformance_report_json()
        .map_err(|e| format!("task-fsm task_conformance_report_json failed: {e}"))?;

    Ok((sha, states.len()))
}

fn check_graph_reachability(
    states: &BTreeSet<String>,
    graph: &BTreeMap<String, BTreeSet<String>>,
    initial: &str,
    label: &str,
) -> Result<(), String> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert(initial.to_string());
    q.push_back(initial.to_string());
    while let Some(cur) = q.pop_front() {
        if let Some(nxts) = graph.get(&cur) {
            for nxt in nxts {
                if visited.insert(nxt.clone()) {
                    q.push_back(nxt.clone());
                }
            }
        }
    }
    let unreach: Vec<&String> = states.difference(&visited).collect();
    if !unreach.is_empty() {
        return Err(format!(
            "{label}: unreachable state(s) from '{initial}': {unreach:?}"
        ));
    }
    Ok(())
}

fn check_graph_returns_to(
    states: &BTreeSet<String>,
    graph: &BTreeMap<String, BTreeSet<String>>,
    target: &str,
    label: &str,
) -> Result<(), String> {
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (src, dsts) in graph {
        for dst in dsts {
            rev.entry(dst.as_str()).or_default().push(src.as_str());
        }
    }
    let mut can_reach: BTreeSet<String> = BTreeSet::new();
    let mut q = VecDeque::new();
    can_reach.insert(target.to_string());
    q.push_back(target);
    while let Some(cur) = q.pop_front() {
        if let Some(preds) = rev.get(cur) {
            for &p in preds {
                if can_reach.insert(p.to_string()) {
                    q.push_back(p);
                }
            }
        }
    }
    let stuck: Vec<&String> = states.difference(&can_reach).collect();
    if !stuck.is_empty() {
        return Err(format!(
            "{label}: deadlock state(s) with no path back to '{target}': {stuck:?}"
        ));
    }
    Ok(())
}

/// Verifies raw spec bytes (primarily for unit testing mutated specs both with and without SHA check).
pub fn verify_specs_bytes(
    chat_bytes: &[u8],
    task_bytes: &[u8],
    check_sha: bool,
) -> Result<VerifySpecsReport, String> {
    let (chat_sha256, chat_states) = verify_chat_spec_bytes(chat_bytes, check_sha)?;
    let (task_sha256, task_states) = verify_task_spec_bytes(task_bytes, check_sha)?;
    Ok(VerifySpecsReport {
        chat_sha256,
        task_sha256,
        chat_states,
        task_states,
    })
}

/// Reads and verifies both `coo/specs/chat-fsm.v2.json` and `coo/specs/task-fsm.v1.json`
/// under `repo_root` (or auto-detected repo root when `None`).
pub fn verify_specs(explicit_repo: Option<&Path>) -> Result<VerifySpecsReport, String> {
    let root = detect_repo_root(explicit_repo)?;
    let chat_bytes = read_spec_bytes(&root.join(CHAT_SPEC_REL))?;
    let task_bytes = read_spec_bytes(&root.join(TASK_SPEC_REL))?;
    verify_specs_bytes(&chat_bytes, &task_bytes, true)
}
