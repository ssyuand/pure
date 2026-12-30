//! Native zero-dependency public-repo hygiene guard (`pure hygiene [FILE...]`).
//!
//! Parity port of `.github/scripts/hygiene-check.sh`:
//! - Rejects symlink arguments and tracked git symlinks (mode `120000`).
//! - Skips binary files (containing NUL bytes, matching `grep -I`).
//! - Scans lines against all 17 private-IPv4 / CGNAT / credential / private-key /
//!   debug-tag / UI PUA patterns.
//! - Reports exact `HYGIENE_OK files=N patterns=17` or `[FAIL] <label>:\n  <file>:<line>`
//!   plus `HYGIENE_FAIL categories=K`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const GIT_TIMEOUT: Duration = Duration::from_secs(15);

pub const PATTERN_COUNT: usize = 17;

pub const LABELS: [&str; PATTERN_COUNT] = [
    "private IPv4 192.168/16",
    "private IPv4 10/8",
    "private IPv4 172.16/12",
    "GitHub token",
    "AWS access key",
    "Google API key",
    "Google AI Studio Auth key",
    "Slack token",
    "Discord bot token",
    "private key block",
    "debug probe tag",
    "OpenAI/Anthropic API key",
    "Bearer token",
    "Discord webhook URL",
    "CGNAT IPv4 100.64/10",
    "unverified PUA glyph",
    "Resend API key",
];

fn is_ipv4_left_bound(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || (!bytes[pos - 1].is_ascii_digit() && bytes[pos - 1] != b'.')
}

fn is_ipv4_right_bound(bytes: &[u8], end: usize) -> bool {
    end == bytes.len() || !bytes[end].is_ascii_digit()
}

fn match_octet_then_end(bytes: &[u8], pos: usize, trailing_dot: bool) -> Option<usize> {
    let mut n = 0usize;
    while n < 3 && pos + n < bytes.len() && bytes[pos + n].is_ascii_digit() {
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let end = pos + n;
    if trailing_dot {
        if end < bytes.len() && bytes[end] == b'.' {
            Some(end + 1)
        } else {
            None
        }
    } else if is_ipv4_right_bound(bytes, end) {
        Some(end)
    } else {
        None
    }
}

fn match_private_192_168(line: &[u8]) -> bool {
    let prefix = ["192", ".168", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 3 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if is_ipv4_left_bound(line, i)
            && line[i..].starts_with(pb)
            && let Some(p1) = match_octet_then_end(line, i + pb.len(), true)
            && match_octet_then_end(line, p1, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_private_10(line: &[u8]) -> bool {
    let prefix = ["10", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 5 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if is_ipv4_left_bound(line, i)
            && line[i..].starts_with(pb)
            && let Some(p1) = match_octet_then_end(line, i + pb.len(), true)
            && let Some(p2) = match_octet_then_end(line, p1, true)
            && match_octet_then_end(line, p2, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_private_172_16(line: &[u8]) -> bool {
    let prefix = ["172", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 6 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if !is_ipv4_left_bound(line, i) || !line[i..].starts_with(pb) {
            continue;
        }
        let s = i + pb.len();
        if s + 3 > line.len() || line[s + 2] != b'.' {
            continue;
        }
        let d1 = line[s];
        let d2 = line[s + 1];
        let in_range = (d1 == b'1' && (b'6'..=b'9').contains(&d2))
            || (d1 == b'2' && d2.is_ascii_digit())
            || (d1 == b'3' && (d2 == b'0' || d2 == b'1'));
        if !in_range {
            continue;
        }
        if let Some(p1) = match_octet_then_end(line, s + 3, true)
            && match_octet_then_end(line, p1, false).is_some()
        {
            return true;
        }
    }
    false
}

fn count_while(bytes: &[u8], start: usize, pred: fn(u8) -> bool) -> usize {
    let mut n = 0usize;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_upper_or_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn is_url_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_alnum_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn match_github_token(line: &[u8]) -> bool {
    let classic = [
        ["ghp", "_"].concat(),
        ["gho", "_"].concat(),
        ["ghu", "_"].concat(),
        ["ghs", "_"].concat(),
        ["ghr", "_"].concat(),
    ];
    let pat = ["github_", "pat_"].concat();
    let pat_b = pat.as_bytes();
    for i in 0..line.len() {
        let tail = &line[i..];
        for p in &classic {
            let pb = p.as_bytes();
            if tail.starts_with(pb) && count_while(tail, pb.len(), is_alnum) >= 36 {
                return true;
            }
        }
        if tail.starts_with(pat_b) && count_while(tail, pat_b.len(), is_alnum_underscore) >= 60 {
            return true;
        }
    }
    false
}

fn match_aws_key(line: &[u8]) -> bool {
    let prefix = ["AK", "IA"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 16 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 16 {
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_upper_or_digit) >= 16 {
            return true;
        }
    }
    false
}

fn match_google_api_key(line: &[u8]) -> bool {
    let prefix = ["AI", "za"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 35 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 35 {
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_url_token_char) >= 35 {
            return true;
        }
    }
    false
}

fn match_google_ai_studio_key(line: &[u8]) -> bool {
    let prefix = ["AQ", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 30 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 30 {
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_url_token_char) >= 30 {
            return true;
        }
    }
    false
}

fn match_slack_token(line: &[u8]) -> bool {
    let prefix = ["xo", "x"].concat();
    let pb = prefix.as_bytes();
    if line.len() < 15 {
        return false;
    }
    for i in 0..=line.len() - 15 {
        if line[i..].starts_with(pb)
            && matches!(line[i + 3], b'b' | b'a' | b'p' | b'r' | b's')
            && line[i + 4] == b'-'
            && count_while(&line[i..], 5, is_alnum_dash) >= 10
        {
            return true;
        }
    }
    false
}

fn match_discord_token(line: &[u8]) -> bool {
    // [MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}
    let min_len = 1 + 23 + 1 + 6 + 1 + 27;
    if line.len() < min_len {
        return false;
    }
    for i in 0..=line.len() - min_len {
        if !matches!(line[i], b'M'..=b'O') {
            continue;
        }
        let seg1_len = count_while(line, i + 1, is_url_token_char);
        if seg1_len < 23 {
            continue;
        }
        let max_n = seg1_len.min(25);
        for n in 23..=max_n {
            let dot1 = i + 1 + n;
            if dot1 >= line.len() || line[dot1] != b'.' {
                continue;
            }
            let dot2 = dot1 + 1 + 6;
            if dot2 >= line.len() || line[dot2] != b'.' {
                continue;
            }
            if count_while(line, dot1 + 1, is_url_token_char) < 6 {
                continue;
            }
            if count_while(line, dot2 + 1, is_url_token_char) >= 27 {
                return true;
            }
        }
    }
    false
}

fn match_private_key_block(line: &[u8]) -> bool {
    let head = ["-----", "BEGIN "].concat();
    let tail = ["PRIVATE ", "KEY-----"].concat();
    let hb = head.as_bytes();
    let tb = tail.as_bytes();
    if line.len() < hb.len() + tb.len() {
        return false;
    }
    for i in 0..=line.len() - hb.len() {
        if !line[i..].starts_with(hb) {
            continue;
        }
        let after = &line[i + hb.len()..];
        if after.starts_with(tb) {
            return true;
        }
        let mut k = 0usize;
        while k < after.len() && after[k].is_ascii_uppercase() {
            k += 1;
        }
        if k > 0 && k < after.len() && after[k] == b' ' && after[k + 1..].starts_with(tb) {
            return true;
        }
    }
    false
}

fn is_bearer_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn match_debug_probe_tag(line: &[u8]) -> bool {
    let needle = ["[DEBUG", "-"].concat();
    let nb = needle.as_bytes();
    line.windows(nb.len()).any(|w| w == nb)
}

fn match_sk_api_key(line: &[u8]) -> bool {
    let prefix = ["sk", "-"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 20 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 20 {
        if i > 0 && is_url_token_char(line[i - 1]) {
            continue;
        }
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_url_token_char) >= 20 {
            return true;
        }
    }
    false
}

fn match_bearer_token(line: &[u8]) -> bool {
    let prefix = ["Bear", "er "].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 24 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 24 {
        if i > 0 && is_alnum_underscore(line[i - 1]) {
            continue;
        }
        if line[i..].starts_with(pb)
            && count_while(&line[i..], pb.len(), is_bearer_token_char) >= 24
        {
            return true;
        }
    }
    false
}

fn match_discord_webhook(line: &[u8]) -> bool {
    let p1 = ["discord", ".com/api/", "webhooks/"].concat();
    let p2 = ["discordapp", ".com/api/", "webhooks/"].concat();
    for pat in [p1.as_bytes(), p2.as_bytes()] {
        if line.len() < pat.len() + 3 {
            continue;
        }
        for i in 0..=line.len() - pat.len() {
            if !line[i..].starts_with(pat) {
                continue;
            }
            let d_start = i + pat.len();
            let d_len = count_while(line, d_start, |b| b.is_ascii_digit());
            if d_len == 0 {
                continue;
            }
            let slash = d_start + d_len;
            if slash < line.len()
                && line[slash] == b'/'
                && count_while(line, slash + 1, is_url_token_char) >= 1
            {
                return true;
            }
        }
    }
    false
}

fn match_cgnat_100_64(line: &[u8]) -> bool {
    let prefix = ["100", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 6 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if !is_ipv4_left_bound(line, i) || !line[i..].starts_with(pb) {
            continue;
        }
        let s = i + pb.len();
        let o2_len = count_while(line, s, |b| b.is_ascii_digit());
        if o2_len == 0 || o2_len > 3 || s + o2_len >= line.len() || line[s + o2_len] != b'.' {
            continue;
        }
        let Ok(o2_str) = std::str::from_utf8(&line[s..s + o2_len]) else {
            continue;
        };
        let Ok(o2) = o2_str.parse::<u16>() else {
            continue;
        };
        if !(64..=127).contains(&o2) {
            continue;
        }
        if let Some(p1) = match_octet_then_end(line, s + o2_len + 1, true)
            && match_octet_then_end(line, p1, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_pua_glyph(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    s.chars().any(|c| (0xE000..=0xF8FF).contains(&(c as u32)))
}

fn match_resend_api_key(line: &[u8]) -> bool {
    // \bre_(?:[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}|[A-Za-z0-9]{20,})\b
    let prefix = ["re", "_"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 20 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 20 {
        if i > 0 && is_alnum_underscore(line[i - 1]) {
            continue;
        }
        if !line[i..].starts_with(pb) {
            continue;
        }
        let body = i + pb.len();
        let seg1 = count_while(line, body, is_alnum);
        if seg1 >= 20 {
            let end = body + seg1;
            if end == line.len() || !is_alnum_underscore(line[end]) {
                return true;
            }
        }
        if seg1 == 8 && body + 8 < line.len() && line[body + 8] == b'_' {
            let seg2_start = body + 9;
            let seg2 = count_while(line, seg2_start, is_alnum);
            if seg2 >= 20 {
                let end = seg2_start + seg2;
                if end == line.len() || !is_alnum_underscore(line[end]) {
                    return true;
                }
            }
        }
    }
    false
}

const MATCHERS: [fn(&[u8]) -> bool; PATTERN_COUNT] = [
    match_private_192_168,
    match_private_10,
    match_private_172_16,
    match_github_token,
    match_aws_key,
    match_google_api_key,
    match_google_ai_studio_key,
    match_slack_token,
    match_discord_token,
    match_private_key_block,
    match_debug_probe_tag,
    match_sk_api_key,
    match_bearer_token,
    match_discord_webhook,
    match_cgnat_100_64,
    match_pua_glyph,
    match_resend_api_key,
];

fn should_skip_matcher(cat_idx: usize, display: &str) -> bool {
    let low = display.to_ascii_lowercase();
    match cat_idx {
        // Markdown docs (and the root llms-full.txt bundle generated from them) legitimately mention the debug probe tag convention.
        10 => low.ends_with(".md") || low == "llms-full.txt",
        // Unverified PUA glyph check applies strictly to UI/theme/source config files.
        15 => !(low.ends_with(".conf") || low.ends_with(".rs") || low.ends_with(".toml")),
        _ => false,
    }
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn parse_tracked_symlinks(ls_files_s_output: &str) -> Vec<String> {
    let mut symlinks = Vec::new();
    for line in ls_files_s_output.lines() {
        if let Some((meta, path)) = line.split_once('\t')
            && meta.split_whitespace().next() == Some("120000")
            && !path.is_empty()
        {
            symlinks.push(path.to_string());
        }
    }
    symlinks
}

fn git_output_with(
    program: &str,
    cwd: Option<&Path>,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let out = pure_common::cmd::run_cmd_timeout(program, args, cwd, timeout)
        .map_err(|e| format!("git failed: {e}"))?;
    if out.timed_out {
        return Err(format!("git timed out after {:.2}s", timeout.as_secs_f64()));
    }
    if !out.status.is_some_and(|s| s.success()) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(stderr.trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn git_output(cwd: Option<&Path>, args: &[&str]) -> Result<String, String> {
    git_output_with("git", cwd, args, GIT_TIMEOUT)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HygieneReport {
    pub files_scanned: usize,
    pub symlink_args: Vec<String>,
    pub tracked_symlinks: Vec<String>,
    pub hits: [Vec<(String, usize)>; PATTERN_COUNT],
}

impl HygieneReport {
    pub fn failure_categories(&self) -> usize {
        let mut fails = self.symlink_args.len();
        if !self.tracked_symlinks.is_empty() {
            fails += 1;
        }
        for h in &self.hits {
            if !h.is_empty() {
                fails += 1;
            }
        }
        fails
    }

    pub fn format_output(&self) -> String {
        let mut out = String::new();
        for sym in &self.symlink_args {
            out.push_str(&format!("[FAIL] symlink argument (not followed): {sym}\n"));
        }
        if !self.tracked_symlinks.is_empty() {
            out.push_str("[FAIL] tracked symlink:\n");
            for sym in &self.tracked_symlinks {
                out.push_str(&format!("  {sym}\n"));
            }
        }
        for (idx, hits) in self.hits.iter().enumerate() {
            if !hits.is_empty() {
                out.push_str(&format!("[FAIL] {}:\n", LABELS[idx]));
                for (path, line_no) in hits {
                    out.push_str(&format!("  {path}:{line_no}\n"));
                }
            }
        }
        let fails = self.failure_categories();
        if fails > 0 {
            out.push_str(&format!("HYGIENE_FAIL categories={fails}\n"));
        } else {
            out.push_str(&format!(
                "HYGIENE_OK files={} patterns={PATTERN_COUNT}\n",
                self.files_scanned
            ));
        }
        out
    }
}

fn scan_file(base_dir: Option<&Path>, display: &str, hits: &mut [Vec<(String, usize)>; PATTERN_COUNT]) {
    let full: PathBuf = match base_dir {
        Some(dir) => dir.join(display),
        None => PathBuf::from(display),
    };
    let Ok(bytes) = fs::read(&full) else {
        return;
    };
    // Match `grep -I`: skip binary files containing NUL bytes.
    if bytes.contains(&0) {
        return;
    }
    for (line_idx, raw_line) in bytes.split(|&b| b == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let line_no = line_idx + 1;
        for (cat_idx, matcher) in MATCHERS.iter().enumerate() {
            if should_skip_matcher(cat_idx, display) {
                continue;
            }
            if matcher(line) {
                hits[cat_idx].push((display.to_string(), line_no));
            }
        }
    }
}

pub fn run_hygiene(file_args: &[String]) -> Result<HygieneReport, String> {
    let mut report = HygieneReport::default();
    let (base_dir, scan_files): (Option<PathBuf>, Vec<String>) = if !file_args.is_empty() {
        let mut files = Vec::with_capacity(file_args.len());
        for arg in file_args {
            if is_symlink(Path::new(arg)) {
                report.symlink_args.push(arg.clone());
                continue;
            }
            files.push(arg.clone());
        }
        (None, files)
    } else {
        let top = git_output(None, &["rev-parse", "--show-toplevel"])?;
        let root = PathBuf::from(top.trim());
        let ls_s = git_output(Some(&root), &["ls-files", "-s"])?;
        report.tracked_symlinks = parse_tracked_symlinks(&ls_s);

        let ls = git_output(Some(&root), &["ls-files"])?;
        let mut files = Vec::new();
        for ln in ls.lines() {
            if ln.is_empty() {
                continue;
            }
            if !is_symlink(&root.join(ln)) {
                files.push(ln.to_string());
            }
        }
        (Some(root), files)
    };

    report.files_scanned = scan_files.len();
    for path in &scan_files {
        scan_file(base_dir.as_deref(), path, &mut report.hits);
    }
    Ok(report)
}

pub fn cmd_hygiene(file_args: &[String]) -> i32 {
    match run_hygiene(file_args) {
        Ok(report) => {
            print!("{}", report.format_output());
            if report.failure_categories() > 0 { 1 } else { 0 }
        }
        Err(err) => {
            eprintln!("ERROR: hygiene check failed: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static HYG_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = HYG_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!(
            "pure-hygiene-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clean_temp_file_passes_with_exact_summary() {
        let dir = temp_dir("clean");
        let file = dir.join("clean.txt");
        let prefixed_re = ["my_", "re_", "0123456789abcdefghij"].concat();
        fs::write(&file, format!("hello world\npublic dns 8.8.8.8\n172.15.0.1\n172.32.0.1\n1192.168.1.1\n192.168.1.1234\n100.63.0.1\n100.128.0.1\ntask-01234567890123456789\nre_validate_user_session_token\nre_initialize_connection_pool\n{prefixed_re}\n")).unwrap();
        let report = run_hygiene(&[file.to_string_lossy().into_owned()]).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.failure_categories(), 0);
        assert_eq!(report.format_output(), "HYGIENE_OK files=1 patterns=17\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_all_secret_and_ip_categories() {
        let dir = temp_dir("detect");
        let pua = char::from_u32(0xE0B0).unwrap().to_string();
        let cases: [(usize, &str, String); PATTERN_COUNT] = [
            (0, "txt", ["192", ".168", ".1.1"].concat()),
            (1, "txt", ["10", ".0", ".0.1"].concat()),
            (2, "txt", ["172", ".16", ".0.5"].concat()),
            (3, "txt", ["ghp", "_", &"a1B2".repeat(9)].concat()),
            (4, "txt", ["AK", "IA", &"A0B1".repeat(4)].concat()),
            (5, "txt", ["AI", "za", &"x9Y8_".repeat(7)].concat()),
            (6, "txt", ["AQ", ".", &"AbCdE".repeat(6)].concat()),
            (7, "txt", ["xo", "xb-", "1234567890abcd"].concat()),
            (
                8,
                "txt",
                ["MTIzNDU2Nzg5MDEyMzQ1Njc4", "GhIjKl", "MnOpQrStUvWxYz0123456789abc"].join("."),
            ),
            (9, "txt", ["-----", "BEGIN ", "PRIVATE ", "KEY-----"].concat()),
            (10, "rs", ["[DEBUG", "-tag]"].concat()),
            (11, "txt", ["sk", "-proj-", "0123456789abcdefghij"].concat()),
            (12, "txt", ["Bear", "er ", "eyJhbGciOiJIUzI1NiJ9.abcdef"].concat()),
            (13, "txt", ["https://discord", ".com/api/", "webhooks/12345/AbCdEf"].concat()),
            (14, "txt", ["100", ".64", ".12.34"].concat()),
            (15, "conf", pua.clone()),
            (16, "txt", ["re", "_c1tpEyD8_", "NKFusih9vKVQknRAQfmFcWCv"].concat()),
        ];

        for (expected_idx, ext, payload) in &cases {
            let f = dir.join(format!("case-{expected_idx}.{ext}"));
            fs::write(&f, format!("line one\nprefix {payload} suffix\n")).unwrap();
            let report = run_hygiene(&[f.to_string_lossy().into_owned()]).unwrap();
            assert_eq!(
                report.failure_categories(),
                1,
                "case {expected_idx} expected 1 failure category, got: {}",
                report.format_output()
            );
            assert_eq!(
                report.hits[*expected_idx].len(),
                1,
                "case {expected_idx} missed label {}",
                LABELS[*expected_idx]
            );
            assert_eq!(report.hits[*expected_idx][0].1, 2);
            let out = report.format_output();
            assert!(out.contains(&format!("[FAIL] {}:", LABELS[*expected_idx])));
            assert!(out.contains("HYGIENE_FAIL categories=1"));
        }

        // Verify .md skips debug probe tag and .txt skips PUA check.
        let md_doc = dir.join("guide.md");
        fs::write(&md_doc, format!("example {}\n", ["[DEBUG", "-tag]"].concat())).unwrap();
        let md_rep = run_hygiene(&[md_doc.to_string_lossy().into_owned()]).unwrap();
        assert_eq!(md_rep.failure_categories(), 0);

        let txt_pua = dir.join("glyph.txt");
        fs::write(&txt_pua, format!("glyph {pua}\n")).unwrap();
        let txt_rep = run_hygiene(&[txt_pua.to_string_lossy().into_owned()]).unwrap();
        assert_eq!(txt_rep.failure_categories(), 0);

        // Verify Bearer [REDACTED] does not false-positive.
        let red = dir.join("redacted.txt");
        fs::write(&red, format!("{}\n", ["Bear", "er [REDACTED]"].concat())).unwrap();
        let red_rep = run_hygiene(&[red.to_string_lossy().into_owned()]).unwrap();
        assert_eq!(red_rep.failure_categories(), 0);

        // Also test github_pat_, RSA PRIVATE KEY, 172.31 / 100.127 boundaries, and legacy Resend key.
        let extra = dir.join("extra.txt");
        let gh_pat = ["github_", "pat_", &"Ab_1".repeat(15)].concat();
        let rsa_hdr = ["-----", "BEGIN ", "RSA ", "PRIVATE ", "KEY-----"].concat();
        let ip_172_31 = ["172", ".31", ".255.255"].concat();
        let ip_100_127 = ["100", ".127", ".0.1"].concat();
        let resend_legacy = ["re", "_", "0123456789abcdefghij"].concat();
        fs::write(&extra, format!("{gh_pat}\n{rsa_hdr}\n{ip_172_31}\n{ip_100_127}\n{resend_legacy}\n")).unwrap();
        let rep = run_hygiene(&[extra.to_string_lossy().into_owned()]).unwrap();
        assert_eq!(rep.failure_categories(), 5);
        assert_eq!(rep.hits[2].len(), 1);
        assert_eq!(rep.hits[3].len(), 1);
        assert_eq!(rep.hits[9].len(), 1);
        assert_eq!(rep.hits[14].len(), 1);
        assert_eq!(rep.hits[16].len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_binary_files_and_dedups_hits_per_line() {
        let dir = temp_dir("bin-dedup");
        let bin = dir.join("font.bin");
        let ip = ["192", ".168", ".1.1"].concat();
        let mut raw = vec![0u8, 1, 2];
        raw.extend_from_slice(ip.as_bytes());
        fs::write(&bin, raw).unwrap();

        let txt = dir.join("dup.txt");
        fs::write(&txt, format!("{ip} and {ip}\n")).unwrap();

        let report = run_hygiene(&[
            bin.to_string_lossy().into_owned(),
            txt.to_string_lossy().into_owned(),
        ])
        .unwrap();
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.hits[0].len(), 1);
        assert_eq!(report.hits[0][0].1, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlink_argument_and_parses_tracked_symlinks() {
        let dir = temp_dir("symlink");
        let target = dir.join("secret.txt");
        let ip = ["192", ".168", ".2.3"].concat();
        fs::write(&target, &ip).unwrap();
        let link = dir.join("link.txt");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let report = run_hygiene(&[link.to_string_lossy().into_owned()]).unwrap();
            assert_eq!(report.files_scanned, 0);
            assert_eq!(report.failure_categories(), 1);
            assert!(report.hits[0].is_empty(), "symlink MUST NOT be followed");
            let out = report.format_output();
            assert!(out.contains("[FAIL] symlink argument (not followed):"));
            assert!(out.contains("HYGIENE_FAIL categories=1"));
        }

        let sample_ls = "100644 deadbeef 0\tREADME.md\n120000 cafebabe 0\tevil-link\n";
        assert_eq!(parse_tracked_symlinks(sample_ls), vec!["evil-link"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_debug_tag_only_for_root_llms_full_bundle() {
        assert!(should_skip_matcher(10, "llms-full.txt"));
        assert!(!should_skip_matcher(10, "sub/llms-full.txt"));
        assert!(!should_skip_matcher(10, "notes.txt"));
        // All secret/IP matchers MUST still run on llms-full.txt.
        for cat in 0..PATTERN_COUNT {
            if cat != 10 && cat != 15 {
                assert!(!should_skip_matcher(cat, "llms-full.txt"), "cat {cat} must scan llms-full.txt");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn git_output_enforces_timeout_and_null_stdin() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;

        let dir = temp_dir("git-timeout");
        let slow_git = dir.join("fake-git-slow");
        fs::write(&slow_git, "#!/bin/sh\nsleep 10\n").unwrap();
        fs::set_permissions(&slow_git, fs::Permissions::from_mode(0o755)).unwrap();

        let start = Instant::now();
        let err = git_output_with(
            slow_git.to_str().unwrap(),
            Some(&dir),
            &["ls-files"],
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(start.elapsed() < Duration::from_secs(3));

        let cat_git = dir.join("fake-git-cat");
        fs::write(&cat_git, "#!/bin/sh\ncat\nprintf 'ok-eof\\n'\n").unwrap();
        fs::set_permissions(&cat_git, fs::Permissions::from_mode(0o755)).unwrap();
        let out = git_output_with(
            cat_git.to_str().unwrap(),
            Some(&dir),
            &["rev-parse"],
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(out, "ok-eof\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
