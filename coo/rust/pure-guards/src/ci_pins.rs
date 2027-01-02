//! Native zero-dependency Rust verifier for reproducible GitHub Actions CI pins
//! (100% parity with `coo/scripts/check-ci-pins.py`).
//!
//! Enforces:
//! - External `uses:` actions pinned to lowercase 40-hex commit SHAs
//!   (local `./...` exempted; `docker://...` requires `@sha256:<64-hex>`).
//! - No mutable `*-latest` runner labels in `runs-on:`.
//! - `dtolnay/rust-toolchain` specifies an explicit semver `with.toolchain` (`X.Y.Z`).
//! - `actions/setup-python` specifies an explicit `with.python-version` (`X.Y` or `X.Y.Z`).
//! - `cargo test` / `cargo clippy` / `cargo build` commands include `--locked`
//!   before any `--` separator.
//! - Fail-closed if `.github/workflows/` is missing, empty, unreadable, non-UTF-8,
//!   contains NUL bytes, exceeds the regular-file size cap, or escapes the repo via symlink.

use crate::pre_tool_guard::paths::read_regular_file_bounded;
use crate::pre_tool_guard::shell::shlex_split;
use pure_common::json::push_json_str;
use pure_common::regex::Regex;
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on individual workflow file size to prevent memory exhaustion / pseudo-file hangs.
pub const MAX_WORKFLOW_BYTES: usize = 4 * 1024 * 1024;

const CARGO_SUBCOMMANDS: &[&str] = &["test", "clippy", "build"];
const CARGO_VALUE_FLAGS: &[&str] = &[
    "-C",
    "-Z",
    "--color",
    "--config",
    "--explain",
    "--manifest-path",
    "--target-dir",
];
const SHELL_WRAPPERS: &[&str] = &["env", "sudo", "command", "exec", "time"];
const SHELL_PREFIX_KEYWORDS: &[&str] = &["if", "then", "elif", "else", "do", "!", "{", "("];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub filename: String,
    pub line: usize,
    pub rule: String,
    pub message: String,
}

impl Violation {
    pub fn new(
        filename: impl Into<String>,
        line: usize,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            filename: filename.into(),
            line,
            rule: rule.into(),
            message: message.into(),
        }
    }

    pub fn format_line(&self) -> String {
        format!("{}:{}: {}: {}", self.filename, self.line, self.rule, self.message)
    }
}

fn sha40_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^@\s]+@[0-9a-f]{40}$").expect("valid SHA40_RE"))
}

fn docker_pin_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$").expect("valid DOCKER_PIN_RE")
    })
}

fn latest_runner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:^|-)latest(?:-|$)").expect("valid LATEST_RUNNER_RE"))
}

fn semver3_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+\.\d+\.\d+$").expect("valid SEMVER_3_RE"))
}

fn pyver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+\.\d+(?:\.\d+)?$").expect("valid PYVER_RE"))
}

fn env_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").expect("valid ENV_ASSIGN_RE"))
}

fn block_scalar_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[|>](?:[+-]?\d+|\d+[+-]?|[+-]?)$").expect("valid BLOCK_SCALAR_RE")
    })
}

/// Formats a string identically to Python `repr()` for violation message parity.
fn py_repr(s: &str) -> String {
    let use_double = s.contains('\'') && !s.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Strips an unquoted YAML `# ...` comment (character-indexed for UTF-8 safety).
fn strip_yaml_comment(text: &str) -> &str {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut in_quote: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let (byte_idx, ch) = chars[i];
        if let Some(q) = in_quote {
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_quote = None;
            }
        } else if ch == '\'' || ch == '"' {
            in_quote = Some(ch);
        } else if ch == '#' && (i == 0 || chars[i - 1].1.is_whitespace()) {
            return text[..byte_idx].trim_end();
        }
        i += 1;
    }
    text.trim_end()
}

fn unquote(val: &str) -> &str {
    let v = val.trim();
    if v.len() >= 2
        && ((v.starts_with('\'') && v.ends_with('\''))
            || (v.starts_with('"') && v.ends_with('"')))
    {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

/// Strips an unquoted, unescaped shell `# ...` comment.
fn strip_shell_comment(line: &str) -> &str {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut in_quote: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let (byte_idx, ch) = chars[i];
        if let Some(q) = in_quote {
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_quote = None;
            }
        } else if ch == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        } else if ch == '\'' || ch == '"' {
            in_quote = Some(ch);
        } else if ch == '#' && (i == 0 || chars[i - 1].1.is_whitespace()) {
            return line[..byte_idx].trim_end();
        }
        i += 1;
    }
    line.trim_end()
}

/// Joins line continuations, strips shell comments, and splits chained commands (`&&`, `||`, `;`, `|`).
fn split_shell_commands(script_lines: &[(usize, String)]) -> Vec<(usize, String)> {
    let mut joined: Vec<(usize, String)> = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    for (lineno, raw) in script_lines {
        let cleaned = strip_shell_comment(raw).trim();
        if cleaned.is_empty() {
            if !buf.is_empty() {
                joined.push((start_line, std::mem::take(&mut buf)));
            }
            continue;
        }
        if buf.is_empty() {
            start_line = *lineno;
        }
        if let Some(prefix) = cleaned.strip_suffix('\\') {
            buf.push_str(prefix);
            buf.push(' ');
        } else {
            buf.push_str(cleaned);
            joined.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        joined.push((start_line, buf));
    }

    let mut commands: Vec<(usize, String)> = Vec::new();
    for (lineno, cmd) in joined {
        let chars: Vec<char> = cmd.chars().collect();
        let n = chars.len();
        let mut in_quote: Option<char> = None;
        let mut cur = String::new();
        let mut i = 0usize;
        while i < n {
            let ch = chars[i];
            let nxt = chars.get(i + 1).copied();
            if let Some(q) = in_quote {
                cur.push(ch);
                if ch == '\\' && q == '"'
                    && let Some(nc) = nxt
                {
                    cur.push(nc);
                    i += 2;
                    continue;
                }
                if ch == q {
                    in_quote = None;
                }
                i += 1;
                continue;
            }
            if ch == '\\'
                && let Some(nc) = nxt
            {
                cur.push(ch);
                cur.push(nc);
                i += 2;
                continue;
            }
            if ch == '\'' || ch == '"' {
                in_quote = Some(ch);
                cur.push(ch);
                i += 1;
                continue;
            }
            if (ch == '&' && nxt == Some('&')) || (ch == '|' && nxt == Some('|')) {
                let seg = cur.trim();
                if !seg.is_empty() {
                    commands.push((lineno, seg.to_string()));
                }
                cur.clear();
                i += 2;
                continue;
            }
            if ch == ';' || ch == '|' {
                let seg = cur.trim();
                if !seg.is_empty() {
                    commands.push((lineno, seg.to_string()));
                }
                cur.clear();
                i += 1;
                continue;
            }
            cur.push(ch);
            i += 1;
        }
        let seg = cur.trim();
        if !seg.is_empty() {
            commands.push((lineno, seg.to_string()));
        }
    }
    commands
}

fn check_cargo_script(script_lines: &[(usize, String)], filename: &str, out: &mut Vec<Violation>) {
    for (lineno, seg) in split_shell_commands(script_lines) {
        let mut tokens = shlex_split(&seg)
            .unwrap_or_else(|| seg.split_whitespace().map(str::to_string).collect());
        if tokens.is_empty() {
            continue;
        }
        let mut idx = 0usize;
        while idx < tokens.len() {
            let stripped_prefix = tokens[idx].trim_start_matches(['(', '{']).to_string();
            if stripped_prefix != tokens[idx] {
                if stripped_prefix.is_empty() {
                    idx += 1;
                    continue;
                }
                tokens[idx] = stripped_prefix;
            }
            let tok = tokens[idx].as_str();
            if env_assign_re().is_match(tok)
                || SHELL_WRAPPERS.contains(&tok)
                || SHELL_PREFIX_KEYWORDS.contains(&tok)
            {
                idx += 1;
                continue;
            }
            break;
        }
        if idx >= tokens.len() {
            continue;
        }
        let exe = tokens[idx].rsplit('/').next().unwrap_or("");
        if exe != "cargo" {
            continue;
        }
        idx += 1;
        let mut subcmd: Option<&str> = None;
        let mut cargo_args: Vec<&str> = Vec::new();
        while idx < tokens.len() {
            let tok = tokens[idx].as_str();
            if tok == "--" {
                break;
            }
            let tok_stripped = tok.trim_end_matches([')', '}']);
            if subcmd.is_none() {
                if tok_stripped.starts_with('+') {
                    idx += 1;
                    continue;
                }
                if CARGO_VALUE_FLAGS.contains(&tok_stripped) {
                    cargo_args.push(tok_stripped);
                    idx += 2;
                    continue;
                }
                if tok_stripped.starts_with('-') {
                    cargo_args.push(tok_stripped);
                    idx += 1;
                    continue;
                }
                subcmd = Some(tok_stripped);
                idx += 1;
                continue;
            }
            cargo_args.push(tok_stripped);
            idx += 1;
        }
        let Some(sc) = subcmd else {
            continue;
        };
        if !CARGO_SUBCOMMANDS.contains(&sc) {
            continue;
        }
        if !cargo_args.contains(&"--locked") {
            out.push(Violation::new(
                filename,
                lineno,
                "missing-cargo-locked",
                format!("`cargo {sc}` missing --locked: {seg}"),
            ));
        }
    }
}

fn check_uses(raw_ref: &str, lineno: usize, filename: &str, out: &mut Vec<Violation>) -> String {
    let clean = unquote(strip_yaml_comment(raw_ref));
    if clean.starts_with("./") {
        return clean.to_string();
    }
    if clean.starts_with("docker://") {
        if !docker_pin_re().is_match(clean) {
            out.push(Violation::new(
                filename,
                lineno,
                "unpinned-docker",
                format!("docker action not pinned by sha256 digest: {clean}"),
            ));
        }
        return clean.to_string();
    }
    if !sha40_re().is_match(clean) {
        out.push(Violation::new(
            filename,
            lineno,
            "unpinned-action",
            format!("action not pinned to lowercase 40-hex commit SHA: {clean}"),
        ));
    }
    clean
        .split_once('@')
        .map_or(clean, |(repo, _)| repo)
        .to_ascii_lowercase()
}

fn check_runner_label(label: &str, lineno: usize, filename: &str, out: &mut Vec<Violation>) {
    let clean = unquote(strip_yaml_comment(label));
    if clean.is_empty() || clean.starts_with("${{") {
        return;
    }
    if latest_runner_re().is_match(clean) {
        out.push(Violation::new(
            filename,
            lineno,
            "mutable-runner",
            format!("mutable *-latest runner image: {clean}"),
        ));
    }
}

struct StepState {
    indent: usize,
    repo: String,
    line: usize,
    with: BTreeMap<String, String>,
}

fn finalize_step(step: Option<StepState>, filename: &str, out: &mut Vec<Violation>) {
    let Some(step) = step else {
        return;
    };
    if step.repo == "dtolnay/rust-toolchain" {
        let tc = step.with.get("toolchain").map(String::as_str).unwrap_or("");
        if !semver3_re().is_match(tc) {
            out.push(Violation::new(
                filename,
                step.line,
                "unpinned-rust-toolchain",
                format!(
                    "dtolnay/rust-toolchain requires exact semver X.Y.Z toolchain (got {})",
                    py_repr(tc)
                ),
            ));
        }
    } else if step.repo == "actions/setup-python" {
        let py = step
            .with
            .get("python-version")
            .map(String::as_str)
            .unwrap_or("");
        if !pyver_re().is_match(py) {
            out.push(Violation::new(
                filename,
                step.line,
                "unpinned-python-version",
                format!(
                    "actions/setup-python requires explicit python-version X.Y[.Z] (got {})",
                    py_repr(py)
                ),
            ));
        }
    }
}

fn flush_run_block(
    run_block_lines: &[(usize, String)],
    folded: bool,
    filename: &str,
    out: &mut Vec<Violation>,
) {
    if run_block_lines.is_empty() {
        return;
    }
    if !folded {
        let non_empty: Vec<(usize, String)> = run_block_lines
            .iter()
            .filter(|(_, txt)| !txt.is_empty())
            .cloned()
            .collect();
        check_cargo_script(&non_empty, filename, out);
        return;
    }
    let mut paragraphs: Vec<(usize, String)> = Vec::new();
    let mut cur_start = 0usize;
    let mut cur_parts: Vec<&str> = Vec::new();
    for (ln, txt) in run_block_lines {
        if txt.is_empty() || txt.starts_with('#') {
            if !cur_parts.is_empty() {
                paragraphs.push((cur_start, cur_parts.join(" ")));
                cur_parts.clear();
            }
            continue;
        }
        if cur_parts.is_empty() {
            cur_start = *ln;
        }
        cur_parts.push(txt.as_str());
    }
    if !cur_parts.is_empty() {
        paragraphs.push((cur_start, cur_parts.join(" ")));
    }
    check_cargo_script(&paragraphs, filename, out);
}

/// Splits workflow text on `\r\n`, `\n`, or `\r` (matching Python `str.splitlines()` on YAML).
fn split_workflow_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            i += if i + 1 < n && bytes[i + 1] == b'\n' {
                2
            } else {
                1
            };
            start = i;
        } else {
            i += 1;
        }
    }
    if start < n {
        lines.push(&text[start..n]);
    }
    lines
}

/// Checks a single workflow YAML document and returns all violations in deterministic line order.
pub fn check_workflow_text(text: &str, filename: &str) -> Vec<Violation> {
    let mut out: Vec<Violation> = Vec::new();
    let lines = split_workflow_lines(text);

    let mut run_block_indent: Option<usize> = None;
    let mut run_block_folded = false;
    let mut run_block_lines: Vec<(usize, String)> = Vec::new();

    let mut runs_on_list_indent: Option<usize> = None;
    let mut step: Option<StepState> = None;
    let mut in_with_indent: Option<usize> = None;

    for (idx, raw) in lines.into_iter().enumerate() {
        let lineno = idx + 1;
        let stripped = raw.trim();
        let indent = raw.bytes().take_while(|&b| b == b' ').count();

        if let Some(rbi) = run_block_indent {
            if stripped.is_empty() || indent > rbi {
                run_block_lines.push((lineno, stripped.to_string()));
                continue;
            }
            flush_run_block(&run_block_lines, run_block_folded, filename, &mut out);
            run_block_indent = None;
            run_block_folded = false;
            run_block_lines.clear();
        }

        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }

        if let Some(roli) = runs_on_list_indent {
            if indent >= roli
                && let Some(item) = stripped.strip_prefix("- ")
            {
                check_runner_label(item, lineno, filename, &mut out);
                continue;
            }
            runs_on_list_indent = None;
        }

        if step.as_ref().is_some_and(|s| indent <= s.indent) {
            finalize_step(step.take(), filename, &mut out);
            in_with_indent = None;
        }

        if in_with_indent.is_some_and(|iwi| indent <= iwi) {
            in_with_indent = None;
        }

        let (key_indent, content) = if let Some(after_list_dash) = stripped.strip_prefix("- ") {
            if step.is_some() {
                finalize_step(step.take(), filename, &mut out);
                in_with_indent = None;
            }
            let after_indent = &raw[indent..];
            let (ki, cnt) = if let Some(after_dash) = after_indent.strip_prefix('-') {
                let spaces = after_dash.bytes().take_while(|&b| b == b' ').count();
                if spaces > 0 {
                    let ki = indent + 1 + spaces;
                    (ki, raw[ki..].trim())
                } else {
                    (indent + 2, after_list_dash.trim())
                }
            } else {
                (indent + 2, after_list_dash.trim())
            };
            step = Some(StepState {
                indent,
                repo: String::new(),
                line: lineno,
                with: BTreeMap::new(),
            });
            (ki, cnt)
        } else {
            (indent, stripped)
        };

        let content_nocomment = strip_yaml_comment(content);
        let Some((raw_key, raw_rest)) = content_nocomment.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_rest.trim();

        if let (Some(st), Some(iwi)) = (step.as_mut(), in_with_indent)
            && key_indent > iwi
        {
            st.with.insert(key.to_string(), unquote(val).to_string());
            continue;
        }

        if key == "uses" {
            let repo = check_uses(val, lineno, filename, &mut out);
            if let Some(st) = step.as_mut() {
                st.repo = repo;
                st.line = lineno;
            }
        } else if key == "with" && step.is_some() && val.is_empty() {
            in_with_indent = Some(key_indent);
        } else if key == "runs-on" {
            if val.is_empty() {
                runs_on_list_indent = Some(key_indent);
            } else if val.starts_with('[') && val.ends_with(']') {
                for item in val[1..val.len() - 1].split(',') {
                    check_runner_label(item, lineno, filename, &mut out);
                }
            } else {
                check_runner_label(val, lineno, filename, &mut out);
            }
        } else if key == "run" {
            if block_scalar_re().is_match(val) {
                run_block_indent = Some(key_indent);
                run_block_folded = val.starts_with('>');
                run_block_lines.clear();
            } else if !val.is_empty() {
                check_cargo_script(&[(lineno, unquote(val).to_string())], filename, &mut out);
            }
        }
    }

    if run_block_indent.is_some() {
        flush_run_block(&run_block_lines, run_block_folded, filename, &mut out);
    }
    finalize_step(step, filename, &mut out);
    out
}

/// Discovers and verifies all `.github/workflows/*.{yml,yaml}` files under `repo_root`.
/// Returns `(workflow_count, violations)` and fails closed on missing/empty dirs, symlink
/// escapes, non-regular/oversized/unreadable files, invalid UTF-8, or embedded NUL bytes.
pub fn check_repo_with_count(repo_root: &Path) -> (usize, Vec<Violation>) {
    let wf_dir = repo_root.join(".github").join("workflows");
    if !wf_dir.is_dir() {
        return (
            0,
            vec![Violation::new(
                ".github/workflows",
                0,
                "no-workflows",
                "workflows directory missing",
            )],
        );
    }
    let Ok(repo_real) = fs::canonicalize(repo_root) else {
        return (
            0,
            vec![Violation::new(
                ".github/workflows",
                0,
                "unreadable-workflow",
                format!("cannot resolve repository root: {}", repo_root.display()),
            )],
        );
    };
    let Ok(wf_dir_real) = fs::canonicalize(&wf_dir) else {
        return (
            0,
            vec![Violation::new(
                ".github/workflows",
                0,
                "unreadable-workflow",
                "cannot resolve workflows directory",
            )],
        );
    };
    if !wf_dir_real.starts_with(&repo_real) {
        return (
            0,
            vec![Violation::new(
                ".github/workflows",
                0,
                "symlink-escape",
                format!(
                    "workflows directory escapes repository root: {}",
                    wf_dir_real.display()
                ),
            )],
        );
    }

    let rd = match fs::read_dir(&wf_dir) {
        Ok(rd) => rd,
        Err(err) => {
            return (
                0,
                vec![Violation::new(
                    ".github/workflows",
                    0,
                    "unreadable-workflow",
                    format!("failed to read workflows directory: {err}"),
                )],
            );
        }
    };

    let mut yml_files: Vec<(String, PathBuf)> = Vec::new();
    let mut yaml_files: Vec<(String, PathBuf)> = Vec::new();
    for entry in rd {
        let Ok(ent) = entry else {
            return (
                0,
                vec![Violation::new(
                    ".github/workflows",
                    0,
                    "unreadable-workflow",
                    "failed to enumerate workflows directory entry",
                )],
            );
        };
        let fname = ent.file_name();
        let name = fname.to_string_lossy().into_owned();
        if name.ends_with(".yml") {
            yml_files.push((name, ent.path()));
        } else if name.ends_with(".yaml") {
            yaml_files.push((name, ent.path()));
        }
    }
    yml_files.sort_by(|a, b| a.0.cmp(&b.0));
    yaml_files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut wf_files = yml_files;
    wf_files.extend(yaml_files);

    if wf_files.is_empty() {
        return (
            0,
            vec![Violation::new(
                ".github/workflows",
                0,
                "no-workflows",
                "no workflow files found",
            )],
        );
    }

    let count = wf_files.len();
    let mut violations: Vec<Violation> = Vec::new();

    for (name, wf_path) in wf_files {
        let rel = format!(".github/workflows/{name}");
        // Verify symlink targets stay within repo_root before reading.
        if let Ok(meta) = fs::symlink_metadata(&wf_path)
            && meta.file_type().is_symlink()
        {
            match fs::canonicalize(&wf_path) {
                Ok(target) => {
                    if !target.starts_with(&repo_real) {
                        violations.push(Violation::new(
                            &rel,
                            0,
                            "symlink-escape",
                            format!(
                                "workflow symlink escapes repository root: {}",
                                target.display()
                            ),
                        ));
                        continue;
                    }
                }
                Err(err) => {
                    violations.push(Violation::new(
                        &rel,
                        0,
                        "unreadable-workflow",
                        format!("dangling or unreadable workflow symlink: {err}"),
                    ));
                    continue;
                }
            }
        }

        let bytes = match read_regular_file_bounded(&wf_path, MAX_WORKFLOW_BYTES) {
            Ok(b) => b,
            Err(err) => {
                violations.push(Violation::new(&rel, 0, "unreadable-workflow", err.to_string()));
                continue;
            }
        };
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => {
                violations.push(Violation::new(
                    &rel,
                    0,
                    "invalid-utf8",
                    "workflow file is not valid UTF-8",
                ));
                continue;
            }
        };
        if text.contains('\0') {
            violations.push(Violation::new(
                &rel,
                0,
                "malformed-workflow",
                "workflow file contains NUL byte",
            ));
            continue;
        }
        violations.extend(check_workflow_text(&text, &rel));
    }

    (count, violations)
}

pub fn check_repo(repo_root: &Path) -> Vec<Violation> {
    check_repo_with_count(repo_root).1
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "{prefix}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Built-in positive/negative self-tests (100% parity with `check-ci-pins.py --selftest`).
pub fn run_selftest() -> i32 {
    let good = concat!(
        "jobs:\n",
        "  linux:\n",
        "    runs-on: ubuntu-26.04\n",
        "    steps:\n",
        "      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0\n",
        "      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # v1\n",
        "        with:\n",
        "          toolchain: \"1.93.1\"\n",
        "      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0\n",
        "        with:\n",
        "          python-version: \"3.14\"\n",
        "      - run: |\n",
        "          # cargo test --workspace\n",
        "          cargo test --offline --locked --workspace\n",
        "          cargo clippy --offline --locked --workspace -- -D warnings\n",
        "          cargo build --offline --locked --release\n",
    );
    let cases: Vec<(&str, String, Option<&str>)> = vec![
        ("good", good.to_string(), None),
        (
            "tag",
            good.replace("d23441a48e516b6c34aea4fa41551a30e30af803", "v6"),
            Some("unpinned-action"),
        ),
        (
            "runner",
            good.replace("ubuntu-26.04", "ubuntu-latest"),
            Some("mutable-runner"),
        ),
        (
            "rust",
            good.replace("\"1.93.1\"", "stable"),
            Some("unpinned-rust-toolchain"),
        ),
        (
            "python",
            good.replace("\"3.14\"", "\"3.x\""),
            Some("unpinned-python-version"),
        ),
        (
            "cargo",
            good.replacen("--locked --workspace", "--workspace", 1),
            Some("missing-cargo-locked"),
        ),
        (
            "docker",
            format!("{good}      - uses: docker://alpine:latest\n"),
            Some("unpinned-docker"),
        ),
    ];
    for (name, wf, expected_rule) in &cases {
        let rules: Vec<String> = check_workflow_text(wf, &format!("{name}.yml"))
            .into_iter()
            .map(|v| v.rule)
            .collect();
        if expected_rule.is_none() && !rules.is_empty() {
            println!("CI_PINS_SELFTEST FAIL case={name} unexpected={rules:?}");
            return 1;
        }
        if let Some(exp) = expected_rule
            && !rules.iter().any(|r| r == exp)
        {
            println!("CI_PINS_SELFTEST FAIL case={name} expected={exp} got={rules:?}");
            return 1;
        }
    }
    let Ok(tmp) = TempDirGuard::new("ci-pins-selftest") else {
        println!("CI_PINS_SELFTEST FAIL case=empty error=tempdir");
        return 1;
    };
    let empty_rules: Vec<String> = check_repo(tmp.path())
        .into_iter()
        .map(|v| v.rule)
        .collect();
    if !empty_rules.iter().any(|r| r == "no-workflows") {
        println!("CI_PINS_SELFTEST FAIL case=empty expected=no-workflows got={empty_rules:?}");
        return 1;
    }
    println!("CI_PINS_SELFTEST PASS cases={}", cases.len() + 1);
    0
}

fn default_repo_path() -> PathBuf {
    let cwd = PathBuf::from(".");
    if cwd.join(".github").join("workflows").is_dir() || cwd.join(".git").exists() {
        return cwd;
    }
    if let Ok(pr) = env::var("PURE_REPO")
        && !pr.trim().is_empty()
    {
        return PathBuf::from(pr.trim());
    }
    cwd
}

fn format_json_result(workflows: usize, violations: &[Violation]) -> String {
    let mut out = String::new();
    let ok = violations.is_empty();
    let _ = write!(out, "{{\"ok\": {ok}, \"workflows\": {workflows}, \"violations\": [");
    for (idx, v) in violations.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"filename\": ");
        push_json_str(&mut out, &v.filename);
        let _ = write!(out, ", \"line\": {}, \"rule\": ", v.line);
        push_json_str(&mut out, &v.rule);
        out.push_str(", \"message\": ");
        push_json_str(&mut out, &v.message);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn print_usage() {
    println!(
        "usage: check-ci-pins [--repo PATH] [--check] [--json] [--selftest] [-h|--help]\n\n\
         Verify reproducible GitHub Actions CI pins.\n\
         --repo PATH   Repository root containing .github/workflows (default: cwd or $PURE_REPO)\n\
         --check       Check repository workflows (default)\n\
         --json        Emit machine-readable JSON output\n\
         --selftest    Run built-in positive/negative self-tests"
    );
}

/// CLI entrypoint for `pure-guards check-ci-pins` and argv0 `check-ci-pins`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut repo_arg: Option<PathBuf> = None;
    let mut selftest = false;
    let mut json_mode = false;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--check" => {
                i += 1;
            }
            "--selftest" => {
                selftest = true;
                i += 1;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            "--repo" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("check-ci-pins: --repo requires a path argument");
                    return 2;
                };
                if val.is_empty() {
                    eprintln!("check-ci-pins: --repo requires a non-empty path");
                    return 2;
                }
                repo_arg = Some(PathBuf::from(val));
                i += 2;
            }
            other => {
                if let Some(val) = other.strip_prefix("--repo=") {
                    if val.is_empty() {
                        eprintln!("check-ci-pins: --repo requires a non-empty path");
                        return 2;
                    }
                    repo_arg = Some(PathBuf::from(val));
                    i += 1;
                } else {
                    eprintln!("check-ci-pins: unknown argument: {other}");
                    return 2;
                }
            }
        }
    }

    if selftest {
        return run_selftest();
    }

    let repo = repo_arg.unwrap_or_else(default_repo_path);
    let (count, violations) = check_repo_with_count(&repo);
    if json_mode {
        println!("{}", format_json_result(count, &violations));
        return if violations.is_empty() { 0 } else { 1 };
    }
    if !violations.is_empty() {
        for v in &violations {
            println!("{}", v.format_line());
        }
        println!("CI_PINS FAIL violations={}", violations.len());
        return 1;
    }
    println!("CI_PINS PASS workflows={count}");
    0
}
