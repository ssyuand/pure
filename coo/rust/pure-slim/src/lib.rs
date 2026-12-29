//! Zero-dependency output compressor (`pure-slim`) with 0700/0600 raw spill files.
//!
//! Supported modes: `auto`, `git`, `cargo`, `tmux`, `systemd`.
//! Never writes raw spill files to `/tmp`; defaults to `~/.local/state/pure-slim/`.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
const O_NOFOLLOW: i32 = 0o400000;

pub const DEFAULT_MAX_LINES: usize = 60;
pub const SPILL_RETENTION_SECS: u64 = 24 * 3600;
const GIT_HUNK_LINE_CAP: usize = 12;

static SPILL_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Git,
    Cargo,
    Tmux,
    Systemd,
}

#[derive(Debug, Clone)]
pub struct SlimConfig {
    pub mode: Mode,
    pub max_lines: usize,
    pub spill_dir: PathBuf,
    pub now_epoch_s: u64,
}

impl Default for SlimConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Auto,
            max_lines: DEFAULT_MAX_LINES,
            spill_dir: default_spill_dir(),
            now_epoch_s: now_epoch_secs(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SlimResult {
    pub mode: Mode,
    pub output: String,
    pub raw_lines: usize,
    pub slim_lines: usize,
    pub raw_bytes: usize,
    pub slim_bytes: usize,
    pub spilled: Option<PathBuf>,
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn default_spill_dir() -> PathBuf {
    if let Ok(ov) = env::var("PURE_SLIM_DIR")
        && !ov.trim().is_empty()
    {
        return PathBuf::from(ov.trim());
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".local/state/pure-slim");
    }
    PathBuf::from(".local/state/pure-slim")
}

/// Strip ANSI CSI, OSC, and simple ESC sequences and normalize `\r\n` / bare `\r` overwrites.
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                // CSI: ESC [ params intermediates final(0x40..=0x7e)
                b'[' => {
                    i += 2;
                    while i < bytes.len() {
                        let c = bytes[i];
                        i += 1;
                        if (0x40..=0x7e).contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                // OSC: ESC ] ... (BEL or ESC \)
                b']' => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                // Charset/designate: ESC ( X, ESC ) X, etc.
                b'(' | b')' | b'*' | b'+' => {
                    i += 2;
                    if i < bytes.len() {
                        if let Some(ch) = input[i..].chars().next() {
                            i += ch.len_utf8();
                        } else {
                            i = bytes.len();
                        }
                    }
                    continue;
                }
                // Single-char ESC sequence
                _ => {
                    i += 1;
                    if i < bytes.len() {
                        if let Some(ch) = input[i..].chars().next() {
                            i += ch.len_utf8();
                        } else {
                            i = bytes.len();
                        }
                    }
                    continue;
                }
            }
        }
        // 8-bit CSI (0x9b)
        if b == 0x9b {
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                i += 1;
                if (0x40..=0x7e).contains(&c) {
                    break;
                }
            }
            continue;
        }
        // Normalize CRLF and bare CR progress overwrites
        if b == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
                continue;
            }
            // Progress bar overwrite: discard current line back to last '\n'
            if let Some(pos) = out.rfind('\n') {
                out.truncate(pos + 1);
            } else {
                out.clear();
            }
            i += 1;
            continue;
        }
        // Preserve valid UTF-8 sequences
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

pub fn detect_mode(cmd_args: &[String], cleaned_content: &str) -> Mode {
    if let Some(first) = cmd_args.first() {
        let base = Path::new(first)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(first.as_str());
        match base {
            "git" => return Mode::Git,
            "cargo" | "rustc" | "cargo-clippy" => return Mode::Cargo,
            "tmux" => return Mode::Tmux,
            "systemctl" | "journalctl" => return Mode::Systemd,
            _ => {}
        }
    }

    let mut cargo_hits = 0usize;
    let mut git_hits = 0usize;
    let mut systemd_hits = 0usize;

    for line in cleaned_content.lines().take(200) {
        let t = line.trim_start();
        if t.starts_with("Compiling ")
            || t.starts_with("Checking ")
            || t.starts_with("Downloading ")
            || t.starts_with("Downloaded ")
            || t.starts_with("Locking ")
            || t.starts_with("Fresh ")
            || t.starts_with("Blocking ")
            || t.starts_with("Finished ")
            || t.starts_with("test result: ")
        {
            cargo_hits += 1;
        } else if t.starts_with("diff --git ")
            || is_git_commit_header(t)
            || t.starts_with("On branch ")
            || t.starts_with("Changes not staged for commit:")
            || t.starts_with("Changes to be committed:")
        {
            git_hits += 1;
        } else if t.starts_with("Loaded: loaded (")
            || t.starts_with("Active: active (")
            || t.starts_with("Active: inactive (")
            || t.starts_with("Active: failed (")
            || t.starts_with("● ")
        {
            systemd_hits += 1;
        }
    }

    if cargo_hits >= 2 || (cargo_hits >= 1 && cleaned_content.contains("test result:")) {
        Mode::Cargo
    } else if git_hits >= 1 {
        Mode::Git
    } else if systemd_hits >= 1 {
        Mode::Systemd
    } else {
        Mode::Auto
    }
}

fn is_git_commit_header(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("commit ") else {
        return false;
    };
    let tok = rest.split_whitespace().next().unwrap_or("");
    tok.len() >= 7 && tok.len() <= 64 && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn collapse_blank_runs(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut prev_blank = false;
    for line in lines {
        let blank = line.trim().is_empty();
        if blank {
            if !prev_blank {
                out.push(String::new());
            }
            prev_blank = true;
        } else {
            out.push(line);
            prev_blank = false;
        }
    }
    out
}

pub fn dedupe_consecutive(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let cur = &lines[i];
        let mut count = 1usize;
        while i + count < lines.len() && lines[i + count] == *cur {
            count += 1;
        }
        if count > 1 && !cur.trim().is_empty() {
            out.push(format!("{cur} [x{count}]"));
        } else {
            for k in 0..count {
                out.push(lines[i + k].clone());
            }
        }
        i += count;
    }
    out
}

pub fn cap_head_tail(lines: Vec<String>, max_lines: usize) -> (Vec<String>, usize) {
    if lines.len() <= max_lines {
        return (lines, 0);
    }
    if max_lines == 0 {
        let dropped = lines.len();
        return (Vec::new(), dropped);
    }
    if max_lines == 1 {
        let dropped = lines.len() - 1;
        return (vec![lines[0].clone()], dropped);
    }
    let body_budget = max_lines.saturating_sub(1); // reserve 1 line for marker
    let head = body_budget / 2;
    let tail = body_budget - head;
    let dropped = lines.len() - head - tail;
    let mut out = Vec::with_capacity(max_lines);
    out.extend_from_slice(&lines[..head]);
    out.push(format!("... ({dropped} lines omitted) ..."));
    if tail > 0 {
        out.extend_from_slice(&lines[lines.len() - tail..]);
    }
    (out, dropped)
}

fn cargo_chatter_kind(line: &str) -> Option<&'static str> {
    let t = line.trim_start();
    for kw in [
        "Compiling",
        "Downloading",
        "Fresh",
        "Checking",
        "Blocking",
        "Finished",
        "Locking",
        "Downloaded",
    ] {
        if let Some(rest) = t.strip_prefix(kw)
            && (rest.is_empty() || rest.starts_with(' '))
        {
            return Some(kw);
        }
    }
    None
}

fn is_cargo_passing_test_line(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("test ") && t.ends_with("... ok")
}

fn is_cargo_diag_start(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("error[")
        || t.starts_with("error:")
        || t.starts_with("error ")
        || t.starts_with("warning[")
        || t.starts_with("warning:")
        || t.starts_with("could not compile")
        || t.starts_with("failures:")
        || t.starts_with("thread '")
        || t.contains("FAILED")
        || t.contains("panicked")
        || t.contains("assertion ")
}

fn is_cargo_diag_continuation(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("-->")
        || t.starts_with('|')
        || t.starts_with("= note:")
        || t.starts_with("= help:")
        || t.starts_with("note:")
        || t.starts_with("help:")
        || t.starts_with("left:")
        || t.starts_with("right:")
        || t.starts_with("diff:")
        || t.starts_with("stack backtrace:")
        || t.starts_with("For more information")
        || (line.starts_with(' ') && !t.is_empty() && t.chars().next().is_some_and(|c| c.is_ascii_digit() || c == '^' || c == '-' || c == '=' || c == '+'))
        || (line.starts_with("    ") && !t.is_empty())
}

fn is_cargo_test_result(line: &str) -> bool {
    line.trim_start().starts_with("test result:")
}

fn compress_cargo(lines: Vec<String>, max_lines: usize) -> (Vec<String>, usize) {
    let mut chatter_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut chatter_total = 0usize;
    let mut ok_tests_total = 0usize;
    let mut ok_tests_pending = 0usize;
    let mut has_errors = false;

    let mut kept: Vec<(bool, String)> = Vec::new(); // (is_critical, text)
    let mut in_diag = false;

    for line in lines {
        if is_cargo_diag_start(&line) {
            if line.contains("error") || line.contains("FAILED") || line.contains("panicked") || line.contains("could not compile") {
                has_errors = true;
            }
            in_diag = true;
            kept.push((true, line));
            continue;
        }
        if is_cargo_test_result(&line) {
            in_diag = false;
            if ok_tests_pending > 0 {
                // Only emit per-suite summary when there are no errors or to stay concise
                ok_tests_total += ok_tests_pending;
                ok_tests_pending = 0;
            }
            let t = line.trim();
            let is_fail_result = !t.starts_with("test result: ok.");
            if is_fail_result {
                has_errors = true;
            }
            // Skip noisy empty ok results unless it's a failure
            if t.starts_with("test result: ok. 0 passed; 0 failed;") {
                chatter_total += 1;
                *chatter_counts.entry("empty_suite").or_insert(0) += 1;
            } else {
                kept.push((true, line));
            }
            continue;
        }
        if in_diag {
            if line.trim().is_empty() {
                in_diag = false;
                kept.push((true, String::new()));
            } else if is_cargo_diag_continuation(&line) || line.contains("FAILED") || line.contains("panicked") {
                kept.push((true, line));
            } else if let Some(kw) = cargo_chatter_kind(&line) {
                in_diag = false;
                chatter_total += 1;
                *chatter_counts.entry(kw).or_insert(0) += 1;
            } else {
                kept.push((true, line));
            }
            continue;
        }
        if let Some(kw) = cargo_chatter_kind(&line) {
            chatter_total += 1;
            *chatter_counts.entry(kw).or_insert(0) += 1;
            continue;
        }
        if is_cargo_passing_test_line(&line) {
            ok_tests_pending += 1;
            continue;
        }
        let t = line.trim_start();
        if t.starts_with("running 0 tests") {
            chatter_total += 1;
            *chatter_counts.entry("empty_suite").or_insert(0) += 1;
            continue;
        }
        kept.push((false, line));
    }
    ok_tests_total += ok_tests_pending;

    let mut out: Vec<String> = Vec::new();
    let mut dropped = 0usize;

    if chatter_total > 0 || ok_tests_total > 0 {
        let mut parts: Vec<String> = chatter_counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if ok_tests_total > 0 {
            parts.push(format!("ok_tests={ok_tests_total}"));
        }
        let collapsed = chatter_total + ok_tests_total;
        dropped += collapsed.saturating_sub(1);
        out.push(format!(
            "[cargo: {collapsed} chatter lines collapsed ({})]",
            parts.join(", ")
        ));
    }

    // Dedupe & collapse blanks on non-critical lines while strictly keeping critical ones.
    let body_lines: Vec<String> = kept.iter().map(|(_, s)| s.clone()).collect();
    if has_errors {
        let cleaned = collapse_blank_runs(body_lines);
        // If we have errors, strictly preserve all diagnostic & test result lines.
        // Only trim non-critical noise if we exceed max_lines.
        if cleaned.len() + out.len() <= max_lines {
            out.extend(cleaned);
            return (out, dropped);
        }
        let mut crit_out = Vec::new();
        for (is_crit, line) in kept {
            if is_crit {
                crit_out.push(line);
            } else if !line.trim().is_empty() {
                dropped += 1;
            }
        }
        out.extend(collapse_blank_runs(crit_out));
        return (out, dropped);
    }

    let cleaned = dedupe_consecutive(&collapse_blank_runs(body_lines));
    out.extend(cleaned);
    let (capped, extra_drop) = cap_head_tail(out, max_lines);
    (capped, dropped + extra_drop)
}

fn parse_diff_file_path(diff_line: &str) -> String {
    let parts: Vec<&str> = diff_line.split_whitespace().collect();
    if let Some(b_part) = parts.get(3) {
        return b_part.strip_prefix("b/").unwrap_or(b_part).to_string();
    }
    if let Some(a_part) = parts.get(2) {
        return a_part.strip_prefix("a/").unwrap_or(a_part).to_string();
    }
    diff_line.to_string()
}

fn compress_git_diff(lines: Vec<String>, max_lines: usize) -> (Vec<String>, usize) {
    let mut preamble: Vec<String> = Vec::new();
    let mut files: Vec<(String, usize, usize, Vec<String>)> = Vec::new();

    for line in lines {
        if line.starts_with("diff --git ") {
            let path = parse_diff_file_path(&line);
            files.push((path, 0, 0, Vec::new()));
        } else if let Some(cur) = files.last_mut() {
            if line.starts_with('+') && !line.starts_with("+++ ") {
                cur.1 += 1;
            } else if line.starts_with('-') && !line.starts_with("--- ") {
                cur.2 += 1;
            }
            cur.3.push(line);
        } else {
            preamble.push(line);
        }
    }

    let mut out: Vec<String> = Vec::new();
    let mut dropped = 0usize;

    let clean_pre = collapse_blank_runs(preamble);
    let pre_limit = (max_lines / 3).clamp(4, 12);
    let (capped_pre, pre_drop) = cap_head_tail(clean_pre, pre_limit);
    dropped += pre_drop;
    out.extend(capped_pre);

    out.push(format!("[git diff: {} file(s)]", files.len()));
    let total_adds: usize = files.iter().map(|f| f.1).sum();
    let total_dels: usize = files.iter().map(|f| f.2).sum();
    out.push(format!("summary: +{} / -{} across {} file(s)", total_adds, total_dels, files.len()));

    // First emit compact per-file stat list
    for (path, adds, dels, _) in &files {
        out.push(format!("  {path} (+{adds}/-{dels})"));
    }

    // Add bounded hunks if budget remains
    let remaining = max_lines.saturating_sub(out.len());
    if remaining >= 4 {
        let per_file_cap = (remaining / files.len().max(1)).clamp(3, GIT_HUNK_LINE_CAP);
        let mut budget = remaining;
        for (path, _, _, body) in &files {
            if budget < 2 {
                dropped += body.len();
                continue;
            }
            let hunk_lines: Vec<String> = body
                .iter()
                .filter(|l| {
                    !l.starts_with("index ")
                        && !l.starts_with("--- ")
                        && !l.starts_with("+++ ")
                        && !l.starts_with("new file mode")
                        && !l.starts_with("deleted file mode")
                })
                .cloned()
                .collect();
            let filtered_meta = body.len().saturating_sub(hunk_lines.len());
            dropped += filtered_meta;
            let allowed = per_file_cap.min(budget.saturating_sub(1));
            out.push(format!("--- {path}"));
            budget = budget.saturating_sub(1);
            if hunk_lines.len() <= allowed {
                for l in &hunk_lines {
                    out.push(l.clone());
                    budget = budget.saturating_sub(1);
                }
            } else {
                let take = allowed.saturating_sub(1);
                for l in hunk_lines.iter().take(take) {
                    out.push(l.clone());
                    budget = budget.saturating_sub(1);
                }
                let omitted = hunk_lines.len() - take;
                dropped += omitted;
                out.push(format!("  ... ({omitted} diff lines omitted)"));
                budget = budget.saturating_sub(1);
            }
        }
    } else {
        for (_, _, _, body) in &files {
            dropped += body.len();
        }
    }

    let (capped, extra_drop) = cap_head_tail(out, max_lines);
    (capped, dropped + extra_drop)
}

fn compress_git_log(lines: Vec<String>, max_lines: usize) -> (Vec<String>, usize) {
    let mut commits: Vec<String> = Vec::new();
    let mut cur_sha: Option<String> = None;
    let mut cur_date = String::new();
    let mut cur_subj = String::new();
    let mut raw_commit_lines = 0usize;

    let flush = |commits: &mut Vec<String>,
                 cur_sha: &mut Option<String>,
                 cur_date: &mut String,
                 cur_subj: &mut String| {
        if let Some(sha) = cur_sha.take() {
            let short = if sha.len() > 7 { &sha[..7] } else { &sha };
            let subj = if cur_subj.is_empty() {
                "(no subject)"
            } else {
                cur_subj.as_str()
            };
            if cur_date.is_empty() {
                commits.push(format!("{short} {subj}"));
            } else {
                commits.push(format!("{short} ({cur_date}) {subj}"));
            }
            cur_date.clear();
            cur_subj.clear();
        }
    };

    for line in &lines {
        if is_git_commit_header(line) {
            flush(&mut commits, &mut cur_sha, &mut cur_date, &mut cur_subj);
            let sha = line
                .strip_prefix("commit ")
                .unwrap_or("")
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            cur_sha = Some(sha);
            raw_commit_lines += 1;
        } else if cur_sha.is_some() {
            raw_commit_lines += 1;
            if let Some(rest) = line.strip_prefix("Date:") {
                let d = rest.trim();
                // Keep concise date portion (drop timezone/seconds clutter when standard)
                cur_date = d.chars().take(20).collect();
            } else if cur_subj.is_empty()
                && !line.starts_with("Author:")
                && !line.starts_with("Merge:")
                && !line.trim().is_empty()
            {
                cur_subj = line.trim().to_string();
            }
        }
    }
    flush(&mut commits, &mut cur_sha, &mut cur_date, &mut cur_subj);

    let dropped = raw_commit_lines.saturating_sub(commits.len());
    let (capped, extra_drop) = cap_head_tail(commits, max_lines);
    (capped, dropped + extra_drop)
}

fn compress_git(lines: Vec<String>, max_lines: usize) -> (Vec<String>, usize) {
    let has_diff = lines.iter().any(|l| l.starts_with("diff --git "));
    if has_diff {
        return compress_git_diff(lines, max_lines);
    }
    let commit_count = lines.iter().filter(|l| is_git_commit_header(l)).count();
    if commit_count >= 1 && lines.iter().any(|l| l.starts_with("Author:") || l.starts_with("Date:")) {
        return compress_git_log(lines, max_lines);
    }
    // git status / other git output: strip `(use "git ..."` hint noise
    let mut dropped = 0usize;
    let filtered: Vec<String> = lines
        .into_iter()
        .filter(|l| {
            let t = l.trim_start();
            if t.starts_with("(use \"git ") && t.ends_with(')') {
                dropped += 1;
                false
            } else {
                true
            }
        })
        .collect();
    let cleaned = dedupe_consecutive(&collapse_blank_runs(filtered));
    let (capped, extra_drop) = cap_head_tail(cleaned, max_lines);
    (capped, dropped + extra_drop)
}

fn compress_generic(lines: Vec<String>, max_lines: usize) -> (Vec<String>, usize) {
    let before = lines.len();
    let cleaned = dedupe_consecutive(&collapse_blank_runs(lines));
    let collapsed = before.saturating_sub(cleaned.len());
    let (capped, extra_drop) = cap_head_tail(cleaned, max_lines);
    (capped, collapsed + extra_drop)
}

fn ensure_spill_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink spill dir: {}", dir.display()));
        }
        if !meta.is_dir() {
            return Err(format!("spill path is not a directory: {}", dir.display()));
        }
    } else {
        #[cfg(unix)]
        {
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir)
                .map_err(|e| format!("mkdir {} failed: {e}", dir.display()))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)
                .map_err(|e| format!("mkdir {} failed: {e}", dir.display()))?;
        }
    }
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {} failed: {e}", dir.display()))?;
    }
    Ok(())
}

pub fn prune_old_spills(dir: &Path, now_epoch_s: u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("raw") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mtime_s = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(now_epoch_s, |d| d.as_secs());
        if now_epoch_s.saturating_sub(mtime_s) > SPILL_RETENTION_SECS {
            let _ = fs::remove_file(&path);
        }
    }
}

pub fn write_spill_file(dir: &Path, raw: &str, now_epoch_s: u64) -> Result<PathBuf, String> {
    ensure_spill_dir(dir)?;
    prune_old_spills(dir, now_epoch_s);
    let mut attempts = 0usize;
    let (path, mut file) = loop {
        let seq = SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{now_epoch_s}-{}-{seq}.raw", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
        match opts.open(&path) {
            Ok(f) => break (path, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                attempts += 1;
                if attempts >= 32 {
                    return Err(format!("open spill {} failed: {e}", path.display()));
                }
                continue;
            }
            Err(e) => return Err(format!("open spill {} failed: {e}", path.display())),
        }
    };
    let res: Result<(), String> = (|| {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod spill {} failed: {e}", path.display()))?;
        file.write_all(raw.as_bytes())
            .map_err(|e| format!("write spill {} failed: {e}", path.display()))?;
        Ok(())
    })();
    if let Err(e) = res {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

pub fn slim_output(raw: &str, cmd_args: &[String], cfg: &SlimConfig) -> SlimResult {
    let raw_bytes = raw.len();
    let raw_lines = count_lines(raw);
    let stripped = strip_ansi(raw);
    let mode = match cfg.mode {
        Mode::Auto => detect_mode(cmd_args, &stripped),
        explicit => explicit,
    };

    let lines: Vec<String> = stripped.lines().map(ToOwned::to_owned).collect();
    let (compacted_lines, dropped_hint) = match mode {
        Mode::Cargo => compress_cargo(lines, cfg.max_lines),
        Mode::Git => compress_git(lines, cfg.max_lines),
        Mode::Tmux | Mode::Systemd | Mode::Auto => compress_generic(lines, cfg.max_lines),
    };

    let mut body = compacted_lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let slim_lines = compacted_lines.len();
    let slim_bytes = body.len();

    let should_spill = dropped_hint > 0 || slim_lines < raw_lines;
    let spilled = if should_spill {
        match write_spill_file(&cfg.spill_dir, raw, cfg.now_epoch_s) {
            Ok(path) => {
                let pct = if raw_bytes > 0 {
                    ((raw_bytes as i64 - slim_bytes as i64) * 100) / raw_bytes as i64
                } else {
                    0
                };
                let pct_str = if pct >= 0 {
                    format!("-{pct}%")
                } else {
                    format!("+{}%", -pct)
                };
                body.push_str(&format!(
                    "[slim: {raw_lines}->{slim_lines} lines ({raw_bytes}->{slim_bytes} B, {pct_str}), raw: {}]\n",
                    path.display()
                ));
                Some(path)
            }
            Err(_) => None,
        }
    } else {
        None
    };

    SlimResult {
        mode,
        output: body,
        raw_lines,
        slim_lines,
        raw_bytes,
        slim_bytes,
        spilled,
    }
}

/// Execute wrapped command capturing stdout + stderr and preserving its exact exit code.
pub fn run_wrapped(cmd_args: &[String]) -> (String, i32) {
    let Some((prog, rest)) = cmd_args.split_first() else {
        return (String::new(), 2);
    };
    let mut child = match Command::new(prog)
        .args(rest)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let code = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                1
            };
            return (format!("pure-slim: failed to spawn '{prog}': {e}\n"), code);
        }
    };

    let out_h = child.stdout.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let err_h = child.stderr.take().map(|mut p| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            let _ = out_h.map(|h| h.join());
            let _ = err_h.map(|h| h.join());
            return (format!("pure-slim: wait failed: {e}\n"), 1);
        }
    };

    let stdout_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let stderr_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();

    let mut combined = stdout_s;
    if !stderr_s.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr_s);
    }

    let code = status.code().unwrap_or_else(|| {
        #[cfg(unix)]
        {
            status.signal().map_or(1, |sig| 128 + sig)
        }
        #[cfg(not(unix))]
        {
            1
        }
    });
    (combined, code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_spill_dir(label: &str) -> PathBuf {
        let seq = SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "pure-slim-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn strip_ansi_removes_csi_osc_and_cr_progress() {
        let input = "\x1b[1;32mCompiling\x1b[0m foo\r\n\x1b]0;title\x07done\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\nprogress 10%\rprogress 100%\n";
        let out = strip_ansi(input);
        assert_eq!(out, "Compiling foo\ndonelink\nprogress 100%\n");
    }

    #[test]
    fn dedupe_consecutive_collapses_identical_lines() {
        let lines = vec![
            "alpha".into(),
            "beta".into(),
            "beta".into(),
            "beta".into(),
            String::new(),
            String::new(),
            "gamma".into(),
        ];
        let deduped = dedupe_consecutive(&collapse_blank_runs(lines));
        assert_eq!(deduped, vec!["alpha", "beta [x3]", "", "gamma"]);
    }

    #[test]
    fn cargo_pass_compression_collapses_chatter_and_keeps_summary() {
        let dir = test_spill_dir("cargo-pass");
        let mut raw = String::new();
        for i in 0..40 {
            raw.push_str(&format!("   Compiling crate-{i} v0.1.0\n"));
            raw.push_str(&format!("    Checking crate-{i} v0.1.0\n"));
        }
        raw.push_str("    Blocking waiting for file lock\n");
        raw.push_str(" Downloading crates ...\n");
        raw.push_str("  Downloaded foo v1.0.0\n");
        raw.push_str("     Locking 1 package\n");
        raw.push_str("       Fresh bar v0.1.0\n");
        raw.push_str("    Finished `test` profile [unoptimized + debuginfo]\n");
        raw.push_str("     Running unittests src/lib.rs\n");
        raw.push_str("running 25 tests\n");
        for i in 0..25 {
            raw.push_str(&format!("test mod::test_{i} ... ok\n"));
        }
        raw.push_str("test result: ok. 25 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n");

        let cfg = SlimConfig {
            mode: Mode::Auto,
            max_lines: 60,
            spill_dir: dir.clone(),
            now_epoch_s: 1_800_000_000,
        };
        let res = slim_output(&raw, &[], &cfg);
        assert_eq!(res.mode, Mode::Cargo);
        assert!(res.slim_lines <= 10, "expected heavy compression, got:\n{}", res.output);
        assert!(res.output.contains("[cargo:"));
        assert!(res.output.contains("Compiling=40"));
        assert!(res.output.contains("Checking=40"));
        assert!(res.output.contains("ok_tests=25"));
        assert!(res.output.contains("test result: ok. 25 passed; 0 failed;"));
        assert!(res.output.contains("[slim:"));
        assert!(res.spilled.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cargo_error_and_failed_context_strictly_preserved() {
        let dir = test_spill_dir("cargo-fail");
        let mut raw = String::new();
        for i in 0..30 {
            raw.push_str(&format!("   Compiling dep-{i} v0.1.0\n"));
        }
        raw.push_str("warning: unused variable `x`\n");
        raw.push_str(" --> src/lib.rs:10:9\n");
        raw.push_str("  |\n");
        raw.push_str("10 | let x = 1;\n");
        raw.push('\n');
        raw.push_str("error[E0308]: mismatched types\n");
        raw.push_str(" --> src/lib.rs:20:5\n");
        raw.push_str("  |\n");
        raw.push_str("20 | return \"bad\";\n");
        raw.push_str("  = note: expected i32, found &str\n");
        raw.push('\n');
        raw.push_str("test foo::bar ... FAILED\n");
        raw.push_str("failures:\n\n---- foo::bar stdout ----\n");
        raw.push_str("thread 'foo::bar' panicked at src/lib.rs:30:5:\n");
        raw.push_str("assertion `left == right` failed\n");
        raw.push_str("  left: 1\n");
        raw.push_str(" right: 2\n");
        raw.push('\n');
        raw.push_str("test result: FAILED. 1 passed; 1 failed; 0 ignored\n");

        let cfg = SlimConfig {
            mode: Mode::Cargo,
            max_lines: 12, // tight cap must NOT drop error/FAILED blocks
            spill_dir: dir.clone(),
            now_epoch_s: 1_800_000_000,
        };
        let res = slim_output(&raw, &[], &cfg);
        for must_keep in [
            "warning: unused variable `x`",
            "error[E0308]: mismatched types",
            "= note: expected i32, found &str",
            "test foo::bar ... FAILED",
            "thread 'foo::bar' panicked",
            "assertion `left == right` failed",
            "left: 1",
            "right: 2",
            "test result: FAILED. 1 passed; 1 failed;",
        ] {
            assert!(res.output.contains(must_keep), "missing '{must_keep}' in:\n{}", res.output);
        }
        assert!(res.output.contains("Compiling=30"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_diff_and_status_and_log_compaction() {
        let dir = test_spill_dir("git");
        let mut diff = String::from("commit abcdef1234567890abcdef1234567890abcdef12\nAuthor: dev <d@e>\nDate: Sun Dec 28 00:00:00 2026 +0000\n\n    big change\n\n");
        diff.push_str("diff --git a/src/main.rs b/src/main.rs\nindex 111..222 100644\n--- a/src/main.rs\n+++ b/src/main.rs\n");
        diff.push_str("@@ -1,40 +1,40 @@\n");
        for i in 0..40 {
            diff.push_str(&format!("-old line {i}\n+new line {i}\n"));
        }
        let cfg = SlimConfig {
            mode: Mode::Auto,
            max_lines: 20,
            spill_dir: dir.clone(),
            now_epoch_s: 1_800_000_000,
        };
        let res = slim_output(&diff, &["git".into(), "show".into()], &cfg);
        assert_eq!(res.mode, Mode::Git);
        assert!(res.output.contains("[git diff: 1 file(s)]"));
        assert!(res.output.contains("src/main.rs (+40/-40)"));
        assert!(res.output.contains("diff lines omitted"));
        assert!(res.spilled.is_some());

        let status = "On branch main\nChanges not staged for commit:\n  (use \"git add <file>...\" to update what will be committed)\n  (use \"git restore <file>...\" to discard changes)\n\n\tmodified:   a.rs\n\n\n\tmodified:   b.rs\n";
        let res_st = slim_output(status, &["git".into(), "status".into()], &cfg);
        assert!(!res_st.output.contains("use \"git add"));
        assert!(!res_st.output.contains("use \"git restore"));
        assert!(res_st.output.contains("modified:   a.rs"));

        let log = "commit 1111111222222233333334444444555555566666\nAuthor: a\nDate:   2026-12-28 01:00:00\n\n    first commit\n\ncommit aaaaaaabbbbbbbcccccccdddddddeeeeeeefffff\nAuthor: a\nDate:   2026-12-27 01:00:00\n\n    second commit\n";
        let res_log = slim_output(log, &["git".into(), "log".into()], &cfg);
        assert!(res_log.output.contains("1111111"));
        assert!(res_log.output.contains("first commit"));
        assert!(res_log.output.contains("aaaaaaa"));
        assert!(res_log.output.contains("second commit"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrapped_command_preserves_zero_and_nonzero_exit_codes() {
        let (out0, rc0) = run_wrapped(&["sh".into(), "-c".into(), "echo ok; exit 0".into()]);
        assert_eq!(rc0, 0);
        assert!(out0.contains("ok"));

        let (out42, rc42) = run_wrapped(&[
            "sh".into(),
            "-c".into(),
            "echo out-line; echo err-line >&2; exit 42".into(),
        ]);
        assert_eq!(rc42, 42);
        assert!(out42.contains("out-line"));
        assert!(out42.contains("err-line"));

        let (_, rc_nf) = run_wrapped(&["nonexistent-binary-pure-slim-xyz".into()]);
        assert_eq!(rc_nf, 127);
    }

    #[test]
    fn spill_file_uses_0700_dir_0600_file_and_prunes_stale() {
        let dir = test_spill_dir("perms");
        fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("old.raw");
        fs::write(&stale, "old").unwrap();
        // Set mtime older than 24h using touch -d on unix if available, else test write/perms directly
        let _ = Command::new("touch")
            .args(["-d", "2020-01-01T00:00:00Z", &stale.to_string_lossy()])
            .status();

        let raw: String = (0..100).map(|i| format!("line {i}\n")).collect();
        let cfg = SlimConfig {
            mode: Mode::Tmux,
            max_lines: 20,
            spill_dir: dir.clone(),
            now_epoch_s: now_epoch_secs(),
        };
        let res = slim_output(&raw, &[], &cfg);
        let spill_path = res.spilled.expect("spill file must be created");
        assert!(spill_path.starts_with(&dir));
        assert_eq!(fs::read_to_string(&spill_path).unwrap(), raw);
        assert!(!stale.exists(), "stale >24h spill file must be pruned");

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&spill_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "spill dir must be 0700");
            assert_eq!(file_mode, 0o600, "spill file must be 0600");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
