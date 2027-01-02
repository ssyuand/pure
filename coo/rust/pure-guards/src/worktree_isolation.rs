//! Native zero-dependency Rust worktree isolation guard & deterministic test-env allocator
//! (100% parity with `coo/scripts/check-worktree-isolation.py`).
//!
//! Prevents parallel linked git worktrees from colliding on live state dirs, ports, or channels:
//! - `detect`: reports whether `--repo` is a linked git worktree.
//! - `print-env`: emits deterministic isolated temp state/data dirs & port per worktree.
//! - `scan`: lints tracked test/eval files (including inline Rust `#[cfg(test)]` / `#[test]`
//!   blocks) for unguarded live state/port references.
//! - `--selftest`: runs isolated temp-repo positive, negative, and opt-out self-tests.

use crate::pre_tool_guard::paths::{read_regular_file_bounded, realpath_posix};
use pure_common::cmd::run_cmd_timeout;
use pure_common::json::push_json_str;
use pure_common::regex::Regex;
use pure_common::sha256::sha256_hex;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Hard cap on individual scanned source file size to guard against pseudo-file / OOM hangs.
pub const MAX_SCAN_FILE_BYTES: usize = 32 * 1024 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_SELFTEST_TIMEOUT: Duration = Duration::from_secs(15);

const TEST_FILE_EXTS: &[&str] = &["py", "rs", "sh", "js", "ts"];
const SKIP_FILENAMES: &[&str] = &["check-worktree-isolation.py", "ops-eval.py"];

const BIT_CHIEF_DIR: u16 = 1 << 0;
const BIT_STATE_PURE: u16 = 1 << 1;
const BIT_STATE_TMUX: u16 = 1 << 2;
const BIT_CFG_PURE: u16 = 1 << 3;
const BIT_PORT_8445: u16 = 1 << 4;
const BIT_PORT_8447: u16 = 1 << 5;
const BIT_PORT_8446: u16 = 1 << 6;
const BIT_PORT_8428: u16 = 1 << 7;
const BIT_PORT_36591: u16 = 1 << 8;
const BIT_WEBHOOK: u16 = 1 << 9;
const MASK_PROD_PORTS: u16 =
    BIT_PORT_8445 | BIT_PORT_8447 | BIT_PORT_8446 | BIT_PORT_8428 | BIT_PORT_36591;

const FIX_CHIEF_DISCORD_DIR: &str =
    "fix=use PURE_TEST_DATA_DIR or tempfile instead of live chief-discord dir";
const FIX_CHIEF_DIR: &str =
    "fix=use PURE_TEST_STATE_DIR or tempfile instead of live chief dir";
const FIX_PURE_STATE_DIR: &str =
    "fix=use PURE_TEST_STATE_DIR or tempfile instead of live state dir";
const FIX_PURE_CONFIG_DIR: &str =
    "fix=use isolated temp config dir instead of ~/.config/pure";
const FIX_PROD_PORT: &str =
    "fix=use PURE_TEST_PORT or ephemeral port 0 instead of hardcoded live port";
const FIX_DISCORD_WEBHOOK: &str =
    "fix=use local mock HTTP server or fixture instead of live Discord webhook";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeEnv {
    pub worktree_id: String,
    pub test_state_dir: String,
    pub test_data_dir: String,
    pub test_port: u64,
}

fn rx_chief_discord_dir() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:~|\$HOME|/home/[^/\s'\x22]+)/\.local/share/chief-discord|Path\.home\(\)\s*/\s*['\x22]\.local/share/chief-discord",
        )
        .expect("valid chief_discord_dir regex")
    })
}

fn rx_chief_dir_base() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:~|\$HOME|/home/[^/\s'\x22]+)/\.local/share/chief")
            .expect("valid chief_dir_base regex")
    })
}

fn rx_pure_state_dir() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:~|\$HOME|/home/[^/\s'\x22]+)/\.local/state/(?:pure|tmux-ai)\b")
            .expect("valid pure_state_dir regex")
    })
}

fn rx_pure_config_dir() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:~|\$HOME|/home/[^/\s'\x22]+)/\.config/pure\b")
            .expect("valid pure_config_dir regex")
    })
}

fn rx_discord_webhook() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"https://discord(?:app)?\.com/api/webhooks/\d+/")
            .expect("valid discord_webhook regex")
    })
}

fn rx_rust_cfg_test() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*#\[cfg\([^\]]*\btest\b[^\]]*\)\]").expect("valid RUST_CFG_TEST_RE")
    })
}

fn rx_rust_test_attr() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*#\[(?:[\w:]+::)?test\b").expect("valid RUST_TEST_ATTR_RE"))
}

/// Strictly `O(N)` line-guided equivalent of `_RUST_ANY_TEST_RE.search(txt)` returning
/// the 1-indexed line number of the first `#[cfg(...test...)]` (single or multiline) or
/// `#[...::test]` attribute.
fn find_first_rust_test_line(txt: &str) -> Option<usize> {
    if !txt.contains("test") {
        return None;
    }
    let bytes = txt.as_bytes();
    let mut prev_scan_pos = 0usize;
    let mut last_line_start = 0usize;
    let mut cur_lineno = 1usize;
    let mut last_checked_line_start: Option<usize> = None;
    let mut failed_cfg_until = 0usize;

    for (attr_pos, _) in txt.match_indices("#[") {
        let gap = &txt[prev_scan_pos..attr_pos];
        if let Some(last_nl) = gap.rfind('\n') {
            cur_lineno += gap[..=last_nl].bytes().filter(|&b| b == b'\n').count();
            last_line_start = prev_scan_pos + last_nl + 1;
        }
        prev_scan_pos = attr_pos;

        // At most one leading `#[` per physical line can ever have all-whitespace before it.
        if last_checked_line_start == Some(last_line_start) {
            continue;
        }
        last_checked_line_start = Some(last_line_start);

        if !txt[last_line_start..attr_pos]
            .chars()
            .all(char::is_whitespace)
        {
            continue;
        }

        let after_attr = &txt[attr_pos + 2..];
        let matched = if after_attr.starts_with("cfg(") {
            if attr_pos < failed_cfg_until {
                false
            } else if let Some(rb_rel) = txt[attr_pos..].find(']') {
                let rb_abs = attr_pos + rb_rel;
                let ok = rb_abs > attr_pos + 6
                    && bytes[rb_abs - 1] == b')'
                    && {
                        let candidate = &txt[last_line_start..=rb_abs];
                        candidate.contains("test") && rx_rust_cfg_test().is_match(candidate)
                    };
                if !ok {
                    // Exact: every inner `#[cfg(` before `rb_abs` shares the same `rb_abs`
                    // and begins after non-word `'('`, so none can match when outer fails.
                    failed_cfg_until = rb_abs + 1;
                }
                ok
            } else {
                failed_cfg_until = txt.len();
                false
            }
        } else {
            let line_end = txt[attr_pos..]
                .find('\n')
                .map_or(txt.len(), |off| attr_pos + off);
            let line = &txt[last_line_start..line_end];
            line.contains("test") && rx_rust_test_attr().is_match(line)
        };
        if matched {
            return Some(cur_lineno);
        }
    }
    None
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Emulates `(?!(?:-discord|/discord|\w))` lookahead cleanly around `rx_chief_dir_base()`.
fn matches_live_chief_dir(line: &str) -> bool {
    for m in rx_chief_dir_base().find_iter(line) {
        let tail = &line[m.end..];
        if tail.starts_with("-discord") || tail.starts_with("/discord") {
            continue;
        }
        if tail.chars().next().is_some_and(is_word_char) {
            continue;
        }
        return true;
    }
    false
}

/// Exact single-pass `O(N)` check for a live port needle, handling both host-bound
/// `(?:localhost|127\.0\.0\.1|0\.0\.0\.0):<port>\b` and (when `allow_bare`) `(?<!\w):<port>\b`.
fn matches_port_needle(line: &str, needle: &str, allow_bare: bool) -> bool {
    for (pos, _) in line.match_indices(needle) {
        let next_is_word = line[pos + needle.len()..]
            .chars()
            .next()
            .is_some_and(is_word_char);
        if next_is_word {
            continue;
        }
        let before = &line[..pos];
        if allow_bare && !before.chars().next_back().is_some_and(is_word_char) {
            return true;
        }
        if before.ends_with("localhost")
            || before.ends_with("127.0.0.1")
            || before.ends_with("0.0.0.0")
        {
            return true;
        }
    }
    false
}

/// Emulates `(?:(?:localhost|127\.0\.0\.1|0\.0\.0\.0):(?:8445|8447|8446|8428|36591)\b|(?<!\w):(?:36591|8446|8428)\b)`
/// strictly in `O(N)` using only port needles present in `mask`.
fn matches_live_prod_port(line: &str, mask: u16) -> bool {
    ((mask & BIT_PORT_36591) != 0 && matches_port_needle(line, ":36591", true))
        || ((mask & BIT_PORT_8446) != 0 && matches_port_needle(line, ":8446", true))
        || ((mask & BIT_PORT_8428) != 0 && matches_port_needle(line, ":8428", true))
        || ((mask & BIT_PORT_8445) != 0 && matches_port_needle(line, ":8445", false))
        || ((mask & BIT_PORT_8447) != 0 && matches_port_needle(line, ":8447", false))
}

fn match_live_patterns(line: &str, mask: u16) -> Vec<(&'static str, &'static str)> {
    let mut hits = Vec::new();
    if (mask & BIT_CHIEF_DIR) != 0
        && line.contains(".local/share/chief-discord")
        && rx_chief_discord_dir().is_match(line)
    {
        hits.push(("live_chief_discord_dir", FIX_CHIEF_DISCORD_DIR));
    }
    if (mask & BIT_CHIEF_DIR) != 0 && matches_live_chief_dir(line) {
        hits.push(("live_chief_dir", FIX_CHIEF_DIR));
    }
    if (mask & (BIT_STATE_PURE | BIT_STATE_TMUX)) != 0 && rx_pure_state_dir().is_match(line) {
        hits.push(("live_pure_state_dir", FIX_PURE_STATE_DIR));
    }
    if (mask & BIT_CFG_PURE) != 0 && rx_pure_config_dir().is_match(line) {
        hits.push(("live_pure_config_dir", FIX_PURE_CONFIG_DIR));
    }
    if (mask & MASK_PROD_PORTS) != 0 && matches_live_prod_port(line, mask) {
        hits.push(("live_prod_port", FIX_PROD_PORT));
    }
    if (mask & BIT_WEBHOOK) != 0 && rx_discord_webhook().is_match(line) {
        hits.push(("live_discord_webhook", FIX_DISCORD_WEBHOOK));
    }
    hits
}

fn resolve_path(p: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(p) {
        return canon;
    }
    PathBuf::from(realpath_posix(&p.to_string_lossy()))
}

fn git_rev_parse(repo: &Path, flag: &str) -> Option<String> {
    let repo_s = repo.to_string_lossy();
    let out = run_cmd_timeout(
        "git",
        &["-C", &repo_s, "rev-parse", flag],
        None,
        GIT_TIMEOUT,
    )
    .ok()?;
    if out.timed_out || out.code != 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn git_rev_parse_pair(repo: &Path) -> Option<(String, String)> {
    let repo_s = repo.to_string_lossy();
    let out = run_cmd_timeout(
        "git",
        &["-C", &repo_s, "rev-parse", "--git-dir", "--git-common-dir"],
        None,
        GIT_TIMEOUT,
    )
    .ok()?;
    if out.timed_out || out.code != 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    if lines.len() == 2 {
        return Some((lines[0].to_string(), lines[1].to_string()));
    }
    // Fallback for exotic paths containing newlines.
    let gd = git_rev_parse(repo, "--git-dir")?;
    let gcd = git_rev_parse(repo, "--git-common-dir")?;
    Some((gd, gcd))
}

/// Reports `(linked_worktree, git_dir, git_common_dir)` matching `check-worktree-isolation.py`.
pub fn is_linked_worktree(repo: &Path) -> (bool, String, String) {
    let Some((gd_raw, gcd_raw)) = git_rev_parse_pair(repo) else {
        return (false, String::new(), String::new());
    };
    let gd_path = PathBuf::from(&gd_raw);
    let gcd_path = PathBuf::from(&gcd_raw);
    let gd = if gd_path.is_absolute() {
        resolve_path(&gd_path)
    } else {
        resolve_path(&repo.join(&gd_path))
    };
    let gcd = if gcd_path.is_absolute() {
        resolve_path(&gcd_path)
    } else {
        resolve_path(&repo.join(&gcd_path))
    };
    (
        gd != gcd,
        gd.to_string_lossy().into_owned(),
        gcd.to_string_lossy().into_owned(),
    )
}

/// Derives deterministic isolated state/data dirs and port for `repo`.
pub fn derive_env(repo: &Path, tmp_root: Option<&str>) -> WorktreeEnv {
    let resolved = resolve_path(repo);
    let resolved_str = resolved.to_string_lossy();
    let digest = sha256_hex(resolved_str.as_bytes());
    let wt_id = digest[..8].to_string();
    let base_tmp = match tmp_root {
        Some(t) if !t.is_empty() => PathBuf::from(t),
        _ => match env::var("TMPDIR") {
            Ok(t) if !t.is_empty() => PathBuf::from(t),
            _ => env::temp_dir(),
        },
    };
    let base_clean = PathBuf::from(base_tmp.to_string_lossy().trim_end_matches('/'));
    let root = if base_clean.as_os_str().is_empty() {
        PathBuf::from(format!("/pure-wt-{wt_id}"))
    } else {
        base_clean.join(format!("pure-wt-{wt_id}"))
    };
    let hash_num = u64::from_str_radix(&wt_id, 16).unwrap_or(0);
    let port = 20000 + (hash_num % 20000);
    WorktreeEnv {
        worktree_id: wt_id,
        test_state_dir: root.join("state").to_string_lossy().into_owned(),
        test_data_dir: root.join("data").to_string_lossy().into_owned(),
        test_port: port,
    }
}

/// Returns `true` if the POSIX-relative path is a dedicated test/eval file subject to full scan.
pub fn is_candidate_test_file(rel_posix: &str) -> bool {
    let parts: Vec<&str> = rel_posix.split('/').filter(|p| !p.is_empty()).collect();
    let Some(&file_name) = parts.last() else {
        return false;
    };
    if SKIP_FILENAMES.contains(&file_name) {
        return false;
    }
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let Some(ext) = ext else {
        return false;
    };
    if !TEST_FILE_EXTS.contains(&ext.as_str()) {
        return false;
    }
    for &dir in &parts[..parts.len() - 1] {
        if matches!(dir, "tests" | "__tests__" | "evals") {
            return true;
        }
    }
    let lower = file_name.to_ascii_lowercase();
    lower.starts_with("test_")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.rs")
        || lower.ends_with(".test.js")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".spec.js")
        || lower.ends_with(".spec.ts")
}

/// Decodes UTF-8 dropping invalid sequences (exact parity with Python `bytes.decode("utf-8", errors="ignore")`).
fn decode_utf8_ignore(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
    }
    out
}

/// Normalizes legacy CR-only line endings so discovery, scanning, and Rust lexing share exact line numbers.
pub fn normalize_cr_only(txt: &str) -> String {
    if txt.contains('\r') && !txt.contains('\n') {
        txt.replace('\r', "\n")
    } else {
        txt.to_owned()
    }
}

/// Splits strictly on LF (`\n`), stripping a single trailing CR (`\r`), never splitting on
/// `\x0c`, `\x0b`, `\u{0085}`, `\u{2028}`, `\u{2029}`, or bare `\r`.
pub fn split_lf_lines(source: &str) -> Vec<&str> {
    if source.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = source.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for ln in &mut lines {
        if let Some(stripped) = ln.strip_suffix('\r') {
            *ln = stripped;
        }
    }
    lines
}

#[derive(Default)]
struct RustLexerState {
    block_comment_depth: usize,
    in_str: bool,
    raw_hashes: Option<usize>,
}

/// If `chars[i..]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`),
/// returns `(next_index, hash_count)`.
fn match_rust_raw_open(chars: &[char], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_word_char(chars[i - 1]) {
        return None;
    }
    let n = chars.len();
    let mut j = if chars[i] == 'r' {
        i + 1
    } else if matches!(chars[i], 'b' | 'c') && i + 1 < n && chars[i + 1] == 'r' {
        i + 2
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while j < n && chars[j] == '#' {
        hashes += 1;
        j += 1;
    }
    if j < n && chars[j] == '"' {
        Some((j + 1, hashes))
    } else {
        None
    }
}

/// If `chars[i..]` starts a valid Rust char or byte-char literal (`'x'`, `'\''`, `'\x7d'`,
/// `'\u{7d}'`, `b'}'`), returns the exclusive end index; never swallows lifetimes like `'a`.
fn match_rust_char_literal(chars: &[char], i: usize) -> Option<usize> {
    let n = chars.len();
    let q = if chars[i] == 'b' && i + 1 < n && chars[i + 1] == '\'' {
        if i > 0 && is_word_char(chars[i - 1]) {
            return None;
        }
        i + 1
    } else if chars[i] == '\'' {
        i
    } else {
        return None;
    };
    if q + 1 >= n {
        return None;
    }
    let c1 = chars[q + 1];
    if c1 == '\\' {
        if q + 2 >= n {
            return None;
        }
        let esc = chars[q + 2];
        if matches!(esc, '\'' | '"' | '\\' | 'n' | 'r' | 't' | '0') {
            if q + 3 < n && chars[q + 3] == '\'' {
                return Some(q + 4);
            }
            return None;
        }
        if esc == 'x' {
            if q + 5 < n
                && chars[q + 3].is_ascii_hexdigit()
                && chars[q + 4].is_ascii_hexdigit()
                && chars[q + 5] == '\''
            {
                return Some(q + 6);
            }
            return None;
        }
        if esc == 'u' && q == i && q + 4 < n && chars[q + 3] == '{' {
            let mut j = q + 4;
            let mut hex_count = 0usize;
            while j < n && j - (q + 4) <= 24 && chars[j] != '}' {
                if chars[j].is_ascii_hexdigit() {
                    hex_count += 1;
                } else if chars[j] != '_' {
                    return None;
                }
                j += 1;
            }
            if hex_count > 0 && j + 1 < n && chars[j] == '}' && chars[j + 1] == '\'' {
                return Some(j + 2);
            }
            return None;
        }
        return None;
    }
    if c1 != '\'' && q + 2 < n && chars[q + 2] == '\'' {
        return Some(q + 3);
    }
    None
}

/// Strips Rust comments (`//` and nested `/* ... */`), normal/byte/c strings (`"..."`, `b"..."`,
/// `c"..."`), raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`), and char/byte literals while
/// maintaining cross-line lexer state.
fn strip_rust_comments_and_strings(line: &str, state: &mut RustLexerState) -> String {
    if state.block_comment_depth == 0
        && !state.in_str
        && state.raw_hashes.is_none()
        && !line.contains(['/', '"', '\''])
    {
        return line.to_string();
    }
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < n {
        let ch = chars[i];
        let nxt = chars.get(i + 1).copied();

        if let Some(hashes) = state.raw_hashes {
            if ch == '"' {
                let end_close = i + 1 + hashes;
                if end_close <= n && chars[i + 1..end_close].iter().all(|&c| c == '#') {
                    state.raw_hashes = None;
                    i = end_close;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        if state.block_comment_depth > 0 {
            if ch == '/' && nxt == Some('*') {
                state.block_comment_depth += 1;
                i += 2;
                continue;
            }
            if ch == '*' && nxt == Some('/') {
                state.block_comment_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        if state.in_str {
            if ch == '\\' {
                i += if i + 1 < n { 2 } else { 1 };
                continue;
            }
            if ch == '"' {
                state.in_str = false;
            }
            i += 1;
            continue;
        }

        if ch == '/' && nxt == Some('/') {
            break;
        }
        if ch == '/' && nxt == Some('*') {
            state.block_comment_depth = 1;
            i += 2;
            continue;
        }
        if let Some((next_i, hashes)) = match_rust_raw_open(&chars, i) {
            state.raw_hashes = Some(hashes);
            i = next_i;
            continue;
        }
        if ch == '"'
            || (matches!(ch, 'b' | 'c')
                && nxt == Some('"')
                && !(i > 0 && is_word_char(chars[i - 1])))
        {
            state.in_str = true;
            i += if ch == '"' { 1 } else { 2 };
            continue;
        }
        if (ch == '\'' || (ch == 'b' && nxt == Some('\'')))
            && let Some(end_i) = match_rust_char_literal(&chars, i)
        {
            i = end_i;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Returns 1-indexed line numbers inside `#[cfg(...test...)]` or `#[test]` items.
pub fn rust_test_line_numbers(source: &str, max_line: Option<usize>) -> HashSet<usize> {
    let normalized = normalize_cr_only(source);
    let mut test_lines: HashSet<usize> = HashSet::new();
    let mut lexer = RustLexerState::default();
    let mut pending_attr = false;
    let mut in_block = false;
    let mut depth: isize = 0;

    for (idx, raw) in split_lf_lines(&normalized).into_iter().enumerate() {
        let lineno = idx + 1;
        if max_line.is_some_and(|ml| lineno > ml) {
            break;
        }
        let code = strip_rust_comments_and_strings(raw, &mut lexer);
        let stripped = code.trim();
        let opens = code.bytes().filter(|&b| b == b'{').count() as isize;
        let closes = code.bytes().filter(|&b| b == b'}').count() as isize;

        if !in_block && !pending_attr {
            if stripped.starts_with("#[")
                && raw.contains("test")
                && (rx_rust_cfg_test().is_match(raw) || rx_rust_test_attr().is_match(raw))
            {
                pending_attr = true;
                test_lines.insert(lineno);
                if opens > 0 {
                    depth = opens - closes;
                    pending_attr = false;
                    in_block = depth > 0;
                } else if code.contains(';') {
                    pending_attr = false;
                }
            }
            continue;
        }
        if pending_attr {
            test_lines.insert(lineno);
            if opens > 0 {
                depth = opens - closes;
                pending_attr = false;
                in_block = depth > 0;
            } else if code.contains(';') && !stripped.starts_with("#[") {
                pending_attr = false;
            }
            continue;
        }
        test_lines.insert(lineno);
        depth += opens - closes;
        if depth <= 0 {
            in_block = false;
            depth = 0;
        }
    }
    test_lines
}

/// Scans `files` relative to `root` for unguarded live state/port/webhook references.
pub fn scan_files(
    files: &[PathBuf],
    root: &Path,
    preloaded: Option<&HashMap<PathBuf, String>>,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let root_resolved = resolve_path(root);

    for f in files {
        let txt: Cow<'_, str> = if let Some(cached) = preloaded.and_then(|m| m.get(f)) {
            if cached.contains('\r') && !cached.contains('\n') {
                Cow::Owned(cached.replace('\r', "\n"))
            } else {
                Cow::Borrowed(cached.as_str())
            }
        } else {
            let Ok(bytes) = read_regular_file_bounded(f, MAX_SCAN_FILE_BYTES) else {
                continue;
            };
            Cow::Owned(normalize_cr_only(&decode_utf8_ignore(&bytes)))
        };

        // Strictly `O(N)` jump to lines containing at least one live needle, recording a per-line
        // bitmask and advancing past the rest of each recorded line so repeated needles on one
        // huge line never go O(N^2) or trigger redundant full-line scans.
        let mut candidate_lines: BTreeMap<usize, u16> = BTreeMap::new();
        let mut record_needle = |needle: &str, bit: u16| {
            let mut cursor = 0usize;
            while let Some(rel) = txt[cursor..].find(needle) {
                let pos = cursor + rel;
                let ls = txt[cursor..pos]
                    .rfind('\n')
                    .map_or(cursor, |i| cursor + i + 1);
                *candidate_lines.entry(ls).or_insert(0) |= bit;
                let after = pos + needle.len();
                cursor = txt[after..]
                    .find('\n')
                    .map_or(txt.len(), |off| after + off + 1);
            }
        };
        if txt.contains(".local/") {
            record_needle(".local/share/chief", BIT_CHIEF_DIR);
            record_needle(".local/state/pure", BIT_STATE_PURE);
            record_needle(".local/state/tmux-ai", BIT_STATE_TMUX);
        }
        record_needle(".config/pure", BIT_CFG_PURE);
        if txt.contains(":84") {
            record_needle(":8445", BIT_PORT_8445);
            record_needle(":8447", BIT_PORT_8447);
            record_needle(":8446", BIT_PORT_8446);
            record_needle(":8428", BIT_PORT_8428);
        }
        record_needle(":36591", BIT_PORT_36591);
        record_needle("/api/webhooks/", BIT_WEBHOOK);
        if candidate_lines.is_empty() {
            continue;
        }

        let mut matched_lines: Vec<(usize, Vec<(&'static str, &'static str)>)> = Vec::new();
        let mut prev_pos = 0usize;
        let mut cur_lineno = 1usize;
        for (ls, mask) in candidate_lines {
            cur_lineno += txt[prev_pos..ls].bytes().filter(|&b| b == b'\n').count();
            prev_pos = ls;
            let le = txt[ls..].find('\n').map_or(txt.len(), |off| ls + off);
            let line = txt[ls..le].strip_suffix('\r').unwrap_or(&txt[ls..le]);
            let hits = match_live_patterns(line, mask);
            if !hits.is_empty() && !line.contains("isolation-ok") {
                matched_lines.push((cur_lineno, hits));
            }
        }
        if matched_lines.is_empty() {
            continue;
        }

        let f_resolved = resolve_path(f);
        let disp = match f_resolved.strip_prefix(&root_resolved) {
            Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
            Err(_) => f.to_string_lossy().into_owned(),
        };

        let is_rs = f
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
        let only_lines: Option<HashSet<usize>> = if is_rs && !is_candidate_test_file(&disp) {
            let Some(first_test_line) = find_first_rust_test_line(&txt) else {
                continue;
            };
            let max_matched_line = matched_lines[matched_lines.len() - 1].0;
            if max_matched_line < first_test_line {
                continue;
            }
            let set = rust_test_line_numbers(&txt, Some(max_matched_line));
            if set.is_empty() {
                continue;
            }
            Some(set)
        } else {
            None
        };

        for (lineno, hits) in matched_lines {
            if only_lines.as_ref().is_some_and(|set| !set.contains(&lineno)) {
                continue;
            }
            for (rule, fix) in hits {
                findings.push(Finding {
                    file: disp.clone(),
                    line: lineno,
                    rule: rule.to_string(),
                    fix: fix.to_string(),
                });
            }
        }
    }

    findings
}

/// Discovers tracked test/eval files and inline-tested `.rs` files via `git ls-files -z`,
/// caching read `.rs` content so `scan` reads each file only once. Fails closed if `git` fails.
pub fn discover_test_files_with_cache(
    repo: &Path,
) -> Result<(Vec<PathBuf>, HashMap<PathBuf, String>), String> {
    let repo_s = repo.to_string_lossy();
    let out = run_cmd_timeout(
        "git",
        &["-C", &repo_s, "ls-files", "-z"],
        None,
        GIT_TIMEOUT,
    )
    .map_err(|e| format!("git ls-files failed for {}: {e}", repo.display()))?;
    if out.timed_out {
        return Err(format!("git ls-files timed out for {}", repo.display()));
    }
    if out.code != 0 {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit {}", out.code)
        };
        return Err(format!("git ls-files failed for {}: {detail}", repo.display()));
    }

    let mut files: Vec<PathBuf> = Vec::new();
    let mut preloaded: HashMap<PathBuf, String> = HashMap::new();

    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(entry);
        let rel = s.as_ref();
        let p = repo.join(rel);
        if is_candidate_test_file(rel) {
            files.push(p);
        } else if Path::new(rel)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
            && let Ok(bytes) = read_regular_file_bounded(&p, MAX_SCAN_FILE_BYTES)
        {
            let txt = normalize_cr_only(&decode_utf8_ignore(&bytes));
            if find_first_rust_test_line(&txt).is_some() {
                files.push(p.clone());
                preloaded.insert(p, txt);
            }
        }
    }

    Ok((files, preloaded))
}

pub fn discover_test_files(repo: &Path) -> Result<Vec<PathBuf>, String> {
    discover_test_files_with_cache(repo).map(|(files, _)| files)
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

fn git_ok(repo: &Path, args: &[&str]) -> Result<(), String> {
    let repo_s = repo.to_string_lossy().into_owned();
    let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
    full.push("-C");
    full.push(&repo_s);
    full.extend_from_slice(args);
    let out = run_cmd_timeout("git", &full, None, GIT_SELFTEST_TIMEOUT)
        .map_err(|e| format!("git {args:?} spawn failed: {e}"))?;
    if out.timed_out || out.code != 0 {
        return Err(format!(
            "git {args:?} failed rc={}: {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Runs isolated temp-repo positive, negative, and mutation/opt-out self-tests
/// (100% parity with `check-worktree-isolation.py --selftest`).
pub fn run_selftest() -> i32 {
    let Ok(td) = TempDirGuard::new("wt-iso-test") else {
        eprintln!("SELFTEST_FAIL failed to create tempdir");
        return 1;
    };
    let base = td.path();
    let main_repo = base.join("main");
    let wt_a = base.join("wt-a");
    let wt_b = base.join("wt-b");
    if fs::create_dir_all(&main_repo).is_err() {
        eprintln!("SELFTEST_FAIL mkdir main");
        return 1;
    }
    if let Err(e) = git_ok(&main_repo, &["init", "--template=", "-q"])
        .and_then(|()| {
            fs::write(main_repo.join("README.md"), "# demo\n")
                .map_err(|err| format!("write README.md: {err}"))
        })
        .and_then(|()| git_ok(&main_repo, &["add", "README.md"]))
        .and_then(|()| {
            git_ok(
                &main_repo,
                &[
                    "-c",
                    "user.name=Selftest",
                    "-c",
                    "user.email=selftest@example.invalid",
                    "commit",
                    "-qm",
                    "init",
                ],
            )
        })
        .and_then(|()| {
            let wt_a_s = wt_a.to_string_lossy().into_owned();
            git_ok(&main_repo, &["worktree", "add", "-q", "-b", "branch-a", &wt_a_s])
        })
        .and_then(|()| {
            let wt_b_s = wt_b.to_string_lossy().into_owned();
            git_ok(&main_repo, &["worktree", "add", "-q", "-b", "branch-b", &wt_b_s])
        })
    {
        eprintln!("SELFTEST_FAIL git setup: {e}");
        return 1;
    }

    let (main_is_wt, _, _) = is_linked_worktree(&main_repo);
    let (a_is_wt, _, _) = is_linked_worktree(&wt_a);
    let (b_is_wt, _, _) = is_linked_worktree(&wt_b);
    if main_is_wt || !a_is_wt || !b_is_wt {
        eprintln!("SELFTEST_FAIL worktree detect: main={main_is_wt} a={a_is_wt} b={b_is_wt}");
        return 1;
    }

    let tmp_s = base.join("tmp").to_string_lossy().into_owned();
    let env_a1 = derive_env(&wt_a, Some(&tmp_s));
    let env_a2 = derive_env(&wt_a, Some(&tmp_s));
    let env_b = derive_env(&wt_b, Some(&tmp_s));
    if env_a1 != env_a2 {
        eprintln!("SELFTEST_FAIL non-deterministic env: {env_a1:?} != {env_a2:?}");
        return 1;
    }
    if env_a1.test_state_dir == env_b.test_state_dir || env_a1.test_port == env_b.test_port {
        eprintln!("SELFTEST_FAIL colliding worktree envs: {env_a1:?} vs {env_b:?}");
        return 1;
    }

    // 2. Scan positive: isolated test passes
    let tdir = wt_a.join("tests");
    if fs::create_dir_all(&tdir).is_err() {
        eprintln!("SELFTEST_FAIL mkdir tests");
        return 1;
    }
    let clean_f = tdir.join("test_clean.py");
    let _ = fs::write(
        &clean_f,
        "import os, tempfile\n\
         state = os.environ['PURE_TEST_STATE_DIR']\n\
         port = int(os.environ['PURE_TEST_PORT'])\n",
    );
    if !scan_files(std::slice::from_ref(&clean_f), &wt_a, None).is_empty() {
        eprintln!("SELFTEST_FAIL clean test flagged");
        return 1;
    }

    // 3. Scan negative: live state path & prod port caught
    let bad_f = tdir.join("test_bad.py");
    let live_cd = format!("{}{}", "~/.local/share/", "chief-discord/inbox.jsonl");
    let live_p8445 = format!("{}{}", "localhost:", "8445");
    let _ = fs::write(
        &bad_f,
        format!("INBOX = \"{live_cd}\"\nURL = \"https://{live_p8445}/healthz\"\n"),
    );
    let bad_hits = scan_files(std::slice::from_ref(&bad_f), &wt_a, None);
    let bad_rules: HashSet<&str> = bad_hits.iter().map(|h| h.rule.as_str()).collect();
    if !bad_rules.contains("live_chief_discord_dir") || !bad_rules.contains("live_prod_port") {
        eprintln!("SELFTEST_FAIL expected live violations, got: {bad_hits:?}");
        return 1;
    }

    // 4. Mutation/opt-out: `# isolation-ok` suppresses exact line; removing re-triggers
    let ok_f = tdir.join("test_optout.py");
    let live_cfg = format!("{}{}", "~/.config/", "pure/watchdog.json");
    let _ = fs::write(
        &ok_f,
        format!("CFG = \"{live_cfg}\"  # isolation-ok (read-only)\n"),
    );
    if !scan_files(std::slice::from_ref(&ok_f), &wt_a, None).is_empty() {
        eprintln!("SELFTEST_FAIL isolation-ok line was flagged");
        return 1;
    }
    let _ = fs::write(&ok_f, format!("CFG = \"{live_cfg}\"\n"));
    if scan_files(std::slice::from_ref(&ok_f), &wt_a, None).is_empty() {
        eprintln!("SELFTEST_FAIL removing isolation-ok did not trigger");
        return 1;
    }

    // 5. Inline Rust #[cfg(test)] scan: non-test line ignored, test line caught
    let rs_f = wt_a.join("lib.rs");
    let _ = fs::write(
        &rs_f,
        format!(
            "const PROD_URL: &str = \"http://{live_p8445}/ok\";\n\
             #[cfg(test)]\n\
             mod tests {{\n\
             \x20   const BAD: &str = \"{live_cd}\";\n\
             }}\n"
        ),
    );
    let rs_hits = scan_files(std::slice::from_ref(&rs_f), &wt_a, None);
    if rs_hits.len() != 1
        || rs_hits[0].rule != "live_chief_discord_dir"
        || rs_hits[0].line != 4
    {
        eprintln!("SELFTEST_FAIL inline rust scan mismatch: {rs_hits:?}");
        return 1;
    }

    // 6. Extended discovery (#[cfg(all(test, unix))]) + Path.home() / bind-all live ports
    let rs_unix = wt_a.join("unix_mod.rs");
    let p_bind_all = format!("{}{}", "0.0.0.0:", "8445");
    let p_36591 = format!("{}{}", "127.0.0.1:", "36591");
    let p_8446 = format!("{}{}", "127.0.0.1:", "8446");
    let p_8428 = format!("{}{}", "127.0.0.1:", "8428");
    let rel_cd = format!("{}{}", ".local/share/", "chief-discord");
    let _ = fs::write(
        &rs_unix,
        format!(
            "#[cfg(all(test, unix))]\n\
             mod tests {{\n\
             \x20   const U: &str = \"http://{p_bind_all}/x\";\n\
             \x20   const P: &str = \"http://{p_36591}/y\";\n\
             }}\n"
        ),
    );
    if let Err(e) = git_ok(&wt_a, &["add", "unix_mod.rs"]) {
        eprintln!("SELFTEST_FAIL git add unix_mod.rs: {e}");
        return 1;
    }
    let Ok(discovered) = discover_test_files(&wt_a) else {
        eprintln!("SELFTEST_FAIL discover_test_files failed");
        return 1;
    };
    let names: HashSet<String> = discovered
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    if !names.contains("unix_mod.rs") {
        eprintln!("SELFTEST_FAIL discover missed cfg(all(test, unix)): {names:?}");
        return 1;
    }
    let ext_py = tdir.join("test_ext_refs.py");
    let _ = fs::write(
        &ext_py,
        format!(
            "from pathlib import Path\n\
             D = Path.home() / \"{rel_cd}\"\n\
             A = \"http://{p_bind_all}\"\n\
             B = \"http://{p_8446}\"\n\
             C = \"http://{p_8428}\"\n"
        ),
    );
    let ext_hits = scan_files(&[rs_unix, ext_py], &wt_a, None);
    let ext_rules: HashSet<&str> = ext_hits.iter().map(|h| h.rule.as_str()).collect();
    if ext_hits.len() != 6
        || ext_rules.len() != 2
        || !ext_rules.contains("live_chief_discord_dir")
        || !ext_rules.contains("live_prod_port")
    {
        eprintln!("SELFTEST_FAIL extended live pattern mismatch: {ext_hits:?}");
        return 1;
    }

    println!("WORKTREE_ISOLATION_SELFTEST_OK positive=3 negative=4 mutation=1");
    0
}

fn format_detect_json(linked: bool, gd: &str, gcd: &str) -> String {
    let mut out = String::new();
    let _ = write!(out, "{{\"linked_worktree\": {linked}, \"git_dir\": ");
    push_json_str(&mut out, gd);
    out.push_str(", \"git_common_dir\": ");
    push_json_str(&mut out, gcd);
    out.push('}');
    out
}

fn format_env_json(env_map: &WorktreeEnv) -> String {
    let mut out = String::from("{\"PURE_WORKTREE_ID\": ");
    push_json_str(&mut out, &env_map.worktree_id);
    out.push_str(", \"PURE_TEST_STATE_DIR\": ");
    push_json_str(&mut out, &env_map.test_state_dir);
    out.push_str(", \"PURE_TEST_DATA_DIR\": ");
    push_json_str(&mut out, &env_map.test_data_dir);
    let _ = write!(out, ", \"PURE_TEST_PORT\": {}}}", env_map.test_port);
    out
}

fn format_scan_json(scanned: usize, findings: &[Finding]) -> String {
    let mut out = String::new();
    let ok = findings.is_empty();
    let _ = write!(out, "{{\"ok\": {ok}, \"scanned\": {scanned}, \"findings\": [");
    for (idx, f) in findings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"file\": ");
        push_json_str(&mut out, &f.file);
        let _ = write!(out, ", \"line\": {}, \"rule\": ", f.line);
        push_json_str(&mut out, &f.rule);
        out.push_str(", \"fix\": ");
        push_json_str(&mut out, &f.fix);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn print_usage() {
    println!(
        "usage: check-worktree-isolation [--selftest] [detect|print-env|scan] [options]\n\n\
         Worktree isolation guard & test-env allocator.\n\
         --selftest                           Run isolated temp-repo positive/negative self-tests\n\
         detect [--repo PATH] [--json]        Check whether --repo is a linked git worktree\n\
         print-env [--repo PATH] [--format shell|json]\n\
                                              Emit deterministic isolated temp dirs and port\n\
         scan [--repo PATH] [--paths ...] [--json]\n\
                                              Scan test/eval files for unguarded live state/port refs"
    );
}

fn parse_repo_flag(args: &[String], i: &mut usize) -> Result<Option<String>, String> {
    if args[*i] == "--repo" {
        let Some(val) = args.get(*i + 1) else {
            return Err("--repo requires a path argument".to_string());
        };
        if val.is_empty() {
            return Err("--repo requires a non-empty path".to_string());
        }
        *i += 2;
        return Ok(Some(val.clone()));
    }
    if let Some(val) = args[*i].strip_prefix("--repo=") {
        if val.is_empty() {
            return Err("--repo requires a non-empty path".to_string());
        }
        *i += 1;
        return Ok(Some(val.to_string()));
    }
    Ok(None)
}

fn run_detect_cmd(args: &[String]) -> i32 {
    let mut repo_arg = String::from(".");
    let mut json_mode = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            _ => match parse_repo_flag(args, &mut i) {
                Ok(Some(r)) => repo_arg = r,
                Ok(None) => {
                    eprintln!("check-worktree-isolation detect: unknown argument: {}", args[i]);
                    return 2;
                }
                Err(msg) => {
                    eprintln!("check-worktree-isolation detect: {msg}");
                    return 2;
                }
            },
        }
    }
    let repo = resolve_path(Path::new(&repo_arg));
    let (linked, gd, gcd) = is_linked_worktree(&repo);
    if json_mode {
        println!("{}", format_detect_json(linked, &gd, &gcd));
    } else {
        println!(
            "LINKED_WORKTREE={} git_dir={gd} common_dir={gcd}",
            if linked { "true" } else { "false" }
        );
    }
    0
}

fn run_print_env_cmd(args: &[String]) -> i32 {
    let mut repo_arg = String::from(".");
    let mut fmt = String::from("shell");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--format" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("check-worktree-isolation print-env: --format requires shell or json");
                    return 2;
                };
                fmt = val.clone();
                i += 2;
            }
            other => {
                if let Some(val) = other.strip_prefix("--format=") {
                    fmt = val.to_string();
                    i += 1;
                } else {
                    match parse_repo_flag(args, &mut i) {
                        Ok(Some(r)) => repo_arg = r,
                        Ok(None) => {
                            eprintln!("check-worktree-isolation print-env: unknown argument: {other}");
                            return 2;
                        }
                        Err(msg) => {
                            eprintln!("check-worktree-isolation print-env: {msg}");
                            return 2;
                        }
                    }
                }
            }
        }
    }
    if fmt != "shell" && fmt != "json" {
        eprintln!("check-worktree-isolation print-env: invalid --format '{fmt}' (choose shell or json)");
        return 2;
    }
    let repo = resolve_path(Path::new(&repo_arg));
    let env_map = derive_env(&repo, None);
    if fmt == "json" {
        println!("{}", format_env_json(&env_map));
    } else {
        println!("export PURE_WORKTREE_ID={}", env_map.worktree_id);
        println!("export PURE_TEST_STATE_DIR={}", env_map.test_state_dir);
        println!("export PURE_TEST_DATA_DIR={}", env_map.test_data_dir);
        println!("export PURE_TEST_PORT={}", env_map.test_port);
    }
    0
}

fn run_scan_cmd(args: &[String]) -> i32 {
    let mut repo_arg = String::from(".");
    let mut json_mode = false;
    let mut explicit_paths: Vec<PathBuf> = Vec::new();
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            "--paths" => {
                i += 1;
                while i < args.len() && !args[i].starts_with('-') {
                    explicit_paths.push(PathBuf::from(&args[i]));
                    i += 1;
                }
            }
            _ => match parse_repo_flag(args, &mut i) {
                Ok(Some(r)) => repo_arg = r,
                Ok(None) => {
                    eprintln!("check-worktree-isolation scan: unknown argument: {}", args[i]);
                    return 2;
                }
                Err(msg) => {
                    eprintln!("check-worktree-isolation scan: {msg}");
                    return 2;
                }
            },
        }
    }

    let repo = resolve_path(Path::new(&repo_arg));
    let (files, preloaded) = if !explicit_paths.is_empty() {
        (explicit_paths, None)
    } else {
        match discover_test_files_with_cache(&repo) {
            Ok((f, cache)) => (f, Some(cache)),
            Err(exc) => {
                eprintln!("WORKTREE_ISOLATION ERROR {exc}");
                return 2;
            }
        }
    };

    let findings = scan_files(&files, &repo, preloaded.as_ref());
    if json_mode {
        println!("{}", format_scan_json(files.len(), &findings));
    } else if findings.is_empty() {
        println!("WORKTREE_ISOLATION PASS scanned={} findings=0", files.len());
    } else {
        for f in &findings {
            println!(
                "WORKTREE_ISOLATION FAIL {}:{} {} | {}",
                f.file, f.line, f.rule, f.fix
            );
        }
    }
    if findings.is_empty() { 0 } else { 1 }
}

/// CLI entrypoint for `pure-guards check-worktree-isolation` and argv0 `check-worktree-isolation`.
pub fn run_cli(args: &[String]) -> i32 {
    if args.is_empty() {
        return run_scan_cmd(&[]);
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            print_usage();
            0
        }
        "--selftest" => {
            if args.len() > 1 {
                eprintln!("check-worktree-isolation: unexpected argument after --selftest: {}", args[1]);
                return 2;
            }
            run_selftest()
        }
        "detect" => run_detect_cmd(&args[1..]),
        "print-env" => run_print_env_cmd(&args[1..]),
        "scan" => run_scan_cmd(&args[1..]),
        first if first.starts_with("--repo") || first == "--json" || first == "--paths" => {
            run_scan_cmd(args)
        }
        other => {
            eprintln!("check-worktree-isolation: unknown command or argument: {other}");
            2
        }
    }
}
