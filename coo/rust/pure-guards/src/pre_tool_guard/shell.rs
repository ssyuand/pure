//! Shell command parser, line-continuation & redirect stripper, nested-shell extractor,
//! wrapper stripper, and protected-command analyzer.

use crate::pre_tool_guard::config::ProtectedRule;
use crate::pre_tool_guard::paths::{
    basename, expand_join_path, extract_transfer_paths, is_remote_spec, match_protected_path,
    match_protected_unit, posix_normpath, realpath_posix, resolve_fs_path,
};
use crate::pre_tool_guard::schema::shlex_join;
use pure_common::regex::Regex;
use std::sync::OnceLock;

const MAX_PAREN_RECURSION: usize = 64;

pub const FILE_MUTATOR_CMDS: &[&str] = &[
    "rm", "mv", "chmod", "chown", "chgrp", "chattr", "setfacl", "tee", "truncate", "shred",
    "unlink", "install", "ln", "touch",
];
pub const SYSTEMCTL_MUTATE_VERBS: &[&str] = &[
    "disable",
    "stop",
    "mask",
    "edit",
    "revert",
    "kill",
    "set-property",
    "preset",
];
pub const SYSTEMCTL_VALUE_FLAGS: &[&str] = &[
    "-H", "--host", "-M", "--machine", "-t", "--type", "--state", "--signal", "-s",
];
pub const SUDO_VALUE_FLAGS: &[&str] = &[
    "-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--chroot",
    "--chdir", "--host", "--prompt",
];
pub const NFT_MUTATE_VERBS: &[&str] = &[
    "delete", "flush", "destroy", "replace", "insert", "add", "create",
];
pub const INTERPRETER_CMDS: &[&str] = &["python", "python3", "perl", "ruby", "node"];
pub const SAFE_REGEX_VERBS: &[&str] = &[
    "pure-discord",
    "grep",
    "rg",
    "cat",
    "head",
    "tail",
    "echo",
    "printf",
];
pub const SAFE_GIT_SUBCMDS: &[&str] = &["log", "grep", "show"];
pub const FIND_MUTATE_FLAGS: &[&str] = &["-delete", "-exec", "-execdir", "-ok", "-okdir"];
pub const ENV_VALUE_FLAGS: &[&str] = &[
    "-u",
    "--unset",
    "-C",
    "--chdir",
    "-S",
    "--split-string",
    "-a",
    "--argv0",
];
pub const BUSCTL_MUTATE_VERBS: &[&str] = &[
    "StopUnit",
    "DisableUnit",
    "MaskUnit",
    "KillUnit",
    "RevertUnit",
    "SetUnitProperties",
    "DisableUnitFiles",
    "MaskUnitFiles",
];
pub const READ_CMDS: &[&str] = &[
    "cat", "head", "tail", "less", "more", "ls", "find", "stat", "grep", "rg", "awk", "sed",
    "file", "strings", "xxd", "hexdump", "od", "tar", "zip", "unzip", "ffprobe", "ffmpeg", "mpv",
    "vlc", "open", "xdg-open",
];
pub const SCP_VALUE_FLAGS: &[&str] = &["-P", "-i", "-o", "-F", "-l", "-c", "-S", "-J", "-D"];
pub const RSYNC_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--rsh",
    "--exclude",
    "--exclude-from",
    "--include",
    "--include-from",
    "--filter",
    "-f",
    "--log-file",
    "--chmod",
    "--bwlimit",
    "--port",
    "--password-file",
    "--backup-dir",
    "--suffix",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--files-from",
    "--max-size",
    "--min-size",
];

struct CompiledShellRegexes {
    env_override: Regex,
    interpreter_write: Regex,
    python_cmd: Regex,
    ruleset_word: Regex,
}

fn shell_regexes() -> &'static CompiledShellRegexes {
    static CELL: OnceLock<CompiledShellRegexes> = OnceLock::new();
    CELL.get_or_init(|| CompiledShellRegexes {
        env_override: Regex::new(
            r"\b(?:PURE_DISCORD_STRICT_LINT|PURE_DISCORD_REPLY_LINT_BIN|PURE_BANNED_TERMS_FILE)\s*=",
        )
        .expect("valid ENV_OVERRIDE_RE"),
        interpreter_write: Regex::new(concat!(
            r"(?:\bwrite\s*\(|\bwritelines\s*\(|\bwrite_text\s*\(|\bwrite_bytes\s*\(|",
            r"\bwriteFile(?:Sync)?\s*\(|\bappendFile(?:Sync)?\s*\(|",
            r"\bunlink(?:Sync)?\s*\(|\bremove\s*\(|\brm(?:Sync)?\s*\(|\brmdir(?:Sync)?\s*\(|",
            r"\bmkdir(?:Sync)?\s*\(|\brename(?:Sync)?\s*\(|\breplace\s*\(|\bcopyFile(?:Sync)?\s*\(|",
            r"\bsubprocess\b|\bos\.system\s*\(|\bos\.popen\s*\(|",
            r"\bshutil\.|\bchmod(?:Sync)?\s*\(|\bchown(?:Sync)?\s*\(|\bopen\s*\([^)]*['\x22][wax+>])"
        ))
        .expect("valid INTERPRETER_WRITE_RE"),
        python_cmd: Regex::new(r"^python(?:\d+(?:\.\d+)*)?$").expect("valid PYTHON_CMD_RE"),
        ruleset_word: Regex::new(r"\bruleset\b").expect("valid ruleset regex"),
    })
}

pub fn is_python_cmd(name: &str) -> bool {
    shell_regexes().python_cmd.is_match(name)
}

/// Strips POSIX `\<newline>` (and `\<CR><newline>`) line continuations outside single quotes
/// and ANSI-C `$'...'` quotes (applies both unquoted and inside double quotes).
pub fn strip_line_continuations(cmd: &str) -> String {
    if !cmd.contains("\\\n") && !cmd.contains("\\\r\n") {
        return cmd.to_string();
    }
    let bytes = cmd.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = cmd[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = cmd[i + 1..].chars().next().expect("valid utf8");
                out.push(nc);
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '\'' {
                in_ansi_sq = false;
            }
            i += clen;
            continue;
        }
        if in_sq {
            out.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            if bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'\r' && i + 2 < n && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            out.push('\\');
            let nc = cmd[i + 1..].chars().next().expect("valid utf8");
            out.push(nc);
            i += 1 + nc.len_utf8();
            continue;
        }
        if !in_dq && ch == '$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            out.push('$');
            out.push('\'');
            i += 2;
            continue;
        }
        if ch == '"' {
            in_dq = !in_dq;
            out.push(ch);
            i += 1;
            continue;
        }
        if !in_dq && ch == '\'' {
            in_sq = true;
            out.push(ch);
            i += 1;
            continue;
        }
        out.push(ch);
        i += clen;
    }
    out
}

pub fn check_env_override(cmd: &str) -> Option<String> {
    let rx = &shell_regexes().env_override;
    let hit = rx.is_match(cmd) || {
        let norm = normalize_quote_splits(cmd);
        norm != cmd && rx.is_match(&norm)
    };
    if hit {
        Some(
            "blocked PURE_DISCORD_STRICT_LINT / PURE_DISCORD_REPLY_LINT_BIN / PURE_BANNED_TERMS_FILE override: embedded strict reply-lint cannot be disabled"
                .to_string(),
        )
    } else {
        None
    }
}

pub fn is_env_assign(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn is_shell_exec_short_flag(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_alphabetic())
        && rest.as_bytes().contains(&b'c')
}

fn is_sed_inplace_flag(tok: &str) -> bool {
    if tok.contains('\n') {
        return false;
    }
    if tok == "--in-place" || tok.starts_with("--in-place=") {
        return true;
    }
    let Some(rest) = tok.strip_prefix('-') else {
        return false;
    };
    for b in rest.bytes() {
        if b == b'i' {
            return true;
        }
        if !b.is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

fn is_signed_int(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && (bytes[0] == b'+' || bytes[0] == b'-')
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn has_short_flag_char_before_nonalpha(tok: &str, targets: &[u8]) -> bool {
    if !tok.starts_with('-') || tok.starts_with("--") || tok.len() < 2 {
        return false;
    }
    for &b in &tok.as_bytes()[1..] {
        if targets.contains(&b) {
            return true;
        }
        if !b.is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

fn has_interpreter_inline_flag(cmd_name: &str, args: &[String]) -> bool {
    let is_py = is_python_cmd(cmd_name);
    for a in args {
        if a == "--" {
            break;
        }
        if !a.starts_with('-') {
            continue;
        }
        if is_py {
            if has_short_flag_char_before_nonalpha(a, b"c") {
                return true;
            }
            continue;
        }
        match cmd_name {
            "perl" => {
                if has_short_flag_char_before_nonalpha(a, b"eE") {
                    return true;
                }
            }
            "node" => {
                if matches!(a.as_str(), "--eval" | "--print")
                    || a.starts_with("--eval=")
                    || a.starts_with("--print=")
                    || has_short_flag_char_before_nonalpha(a, b"ep")
                {
                    return true;
                }
            }
            "ruby" => {
                if has_short_flag_char_before_nonalpha(a, b"e") {
                    return true;
                }
            }
            _ => {
                if matches!(a.as_str(), "-c" | "-e") {
                    return true;
                }
            }
        }
    }
    false
}

/// POSIX shell tokenizer matching Python `shlex.split(s, comments=False, posix=True)`.
pub fn shlex_split(input: &str) -> Option<Vec<String>> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut state = 0u8; // 0 = normal, 1 = single quote, 2 = double quote
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        match state {
            0 => match ch {
                ' ' | '\t' | '\r' | '\n' => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                '\\' => {
                    in_token = true;
                    let escaped = chars.next()?;
                    cur.push(escaped);
                }
                '\'' => {
                    in_token = true;
                    state = 1;
                }
                '"' => {
                    in_token = true;
                    state = 2;
                }
                other => {
                    in_token = true;
                    cur.push(other);
                }
            },
            1 => {
                if ch == '\'' {
                    state = 0;
                } else {
                    cur.push(ch);
                }
            }
            2 => match ch {
                '"' => state = 0,
                '\\' => {
                    let escaped = chars.next()?;
                    if escaped == '"' || escaped == '\\' {
                        cur.push(escaped);
                    } else {
                        cur.push('\\');
                        cur.push(escaped);
                    }
                }
                other => cur.push(other),
            },
            _ => unreachable!(),
        }
    }

    if state != 0 {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    Some(tokens)
}

/// Collapses simple shell quote-splits like `pk"ill"` or `lp'-'open` for regex matching.
pub fn normalize_quote_splits(seg: &str) -> String {
    let mut prev = seg.to_string();
    for _ in 0..4 {
        let chars: Vec<char> = prev.chars().collect();
        let n = chars.len();
        let mut nxt = String::with_capacity(prev.len());
        let mut i = 0usize;
        while i < n {
            if i > 0 && !chars[i - 1].is_whitespace() && (chars[i] == '"' || chars[i] == '\'') {
                let q = chars[i];
                if i + 1 < n
                    && chars[i + 1] == q
                    && i + 2 < n
                    && !chars[i + 2].is_whitespace()
                {
                    i += 2;
                    continue;
                }
                let mut matched_end: Option<usize> = None;
                let mut j = i + 1;
                while j < n && (j - (i + 1)) <= 32 {
                    if chars[j] == q {
                        let inner_len = j - (i + 1);
                        if (1..=32).contains(&inner_len)
                            && j + 1 < n
                            && !chars[j + 1].is_whitespace()
                        {
                            matched_end = Some(j);
                        }
                        break;
                    }
                    if matches!(chars[j], '"' | '\'' | '\n' | '\\') {
                        break;
                    }
                    j += 1;
                }
                if let Some(end_q) = matched_end {
                    for &c in &chars[i + 1..end_q] {
                        nxt.push(c);
                    }
                    i = end_q + 1;
                    continue;
                }
            }
            nxt.push(chars[i]);
            i += 1;
        }
        if nxt == prev {
            break;
        }
        prev = nxt;
    }

    // Pass 2: word-boundary quote splitting like `pk"ill"` at end of token.
    let is_tok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '-');
    let chars: Vec<char> = prev.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(prev.len());
    let mut i = 0usize;
    while i < n {
        if is_tok(chars[i]) && i + 1 < n && matches!(chars[i + 1], '"' | '\'') {
            let mut j = i + 2;
            while j < n && is_tok(chars[j]) {
                j += 1;
            }
            if j > i + 2 && j < n && matches!(chars[j], '"' | '\'') {
                out.push(chars[i]);
                for &c in &chars[i + 2..j] {
                    out.push(c);
                }
                i = j + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Consumes one POSIX shell word starting at `start` (respecting `'...'`, `"..."`, `$'...'`,
/// backslash escapes, and concatenated adjacent pieces) and returns the end byte index.
fn consume_shell_word(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = start;
    while i < n {
        let b = bytes[i];
        if b == b'\\' && i + 1 < n {
            i += 1 + s[i + 1..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
            i += 2;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 1 + s[i + 1..].chars().next().map_or(1, char::len_utf8);
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                i += s[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        if b == b'\'' {
            i += 1;
            while i < n && bytes[i] != b'\'' {
                i += s[i..].chars().next().map_or(1, char::len_utf8);
            }
            if i < n {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 1 + s[i + 1..].chars().next().map_or(1, char::len_utf8);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += s[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        let ch = s[i..].chars().next().expect("valid utf8");
        if ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '<' | '>' | '(' | ')') {
            break;
        }
        i += ch.len_utf8();
    }
    i
}

/// Strips unquoted shell redirections (`[N]<`, `[N]>`, `[N]>>`, `[N]>|`, `[N]<>`, `&>`, `&>>`,
/// `<<<`, `[N]>&M`, `[N]<&M`) and their target words before verb/argument tokenization while
/// preserving quoted spans and `<(...)`/`>(...)` process substitutions intact.
pub fn strip_shell_redirections(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = seg[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = seg[i + 1..].chars().next().expect("valid utf8");
                out.push(nc);
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '\'' {
                in_ansi_sq = false;
            }
            i += clen;
            continue;
        }
        if in_sq {
            out.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            i += clen;
            continue;
        }
        if in_dq {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = seg[i + 1..].chars().next().expect("valid utf8");
                out.push(nc);
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '"' {
                in_dq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            out.push(ch);
            let nc = seg[i + 1..].chars().next().expect("valid utf8");
            out.push(nc);
            i += 1 + nc.len_utf8();
            continue;
        }
        if ch == '$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            out.push('$');
            out.push('\'');
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_sq = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_dq = true;
            out.push(ch);
            i += 1;
            continue;
        }

        // Check for optional leading fd number at word boundary (e.g. `2>/dev/null`, `1>&2`).
        let at_word_start = out
            .chars()
            .next_back()
            .is_none_or(|p| p.is_whitespace() || matches!(p, ';' | '&' | '|' | '(' | ')'));
        let mut op_pos = i;
        if at_word_start && bytes[i].is_ascii_digit() {
            let mut d_end = i;
            while d_end < n && bytes[d_end].is_ascii_digit() {
                d_end += 1;
            }
            if d_end < n && matches!(bytes[d_end], b'<' | b'>') {
                op_pos = d_end;
            }
        }

        let matched_op_len: Option<usize> = if (op_pos == i && seg[i..].starts_with("&>>"))
            || seg[op_pos..].starts_with("<<<")
            || seg[op_pos..].starts_with("<<-")
        {
            Some(3)
        } else if (op_pos == i && seg[i..].starts_with("&>"))
            || seg[op_pos..].starts_with("<<")
            || seg[op_pos..].starts_with(">>")
            || seg[op_pos..].starts_with(">|")
            || seg[op_pos..].starts_with("<>")
            || seg[op_pos..].starts_with(">&")
            || seg[op_pos..].starts_with("<&")
        {
            Some(2)
        } else if matches!(bytes.get(op_pos), Some(b'<' | b'>'))
            && bytes.get(op_pos + 1) != Some(&b'(')
        {
            // Keep `<(` / `>(` process substitutions untouched.
            Some(1)
        } else {
            None
        };

        if let Some(op_len) = matched_op_len {
            let mut pos = op_pos + op_len;
            while pos < n && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            let word_end = consume_shell_word(seg, pos);
            out.push(' ');
            i = word_end;
            continue;
        }

        out.push(ch);
        i += clen;
    }

    out
}

fn is_cmd_pos_before(cmd: &str, start: usize, idx: usize) -> bool {
    let bytes = cmd.as_bytes();
    let mut k = idx;
    while k > start && matches!(bytes[k - 1], b' ' | b'\t') {
        k -= 1;
    }
    if k == start {
        return true;
    }
    if matches!(bytes[k - 1], b';' | b'&' | b'|' | b'(' | b'{' | b'\n') {
        return true;
    }
    // Also recognize POSIX command-introducing keywords (`then`, `do`, `else`, `elif`, `!`).
    let mut w_start = k;
    while w_start > start
        && !matches!(
            bytes[w_start - 1],
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b'{' | b')'
        )
    {
        w_start -= 1;
    }
    matches!(&cmd[w_start..k], "then" | "do" | "else" | "elif" | "!")
}

fn is_word_boundary_after(cmd: &str, end: usize) -> bool {
    end >= cmd.len()
        || matches!(
            cmd.as_bytes()[end],
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b')' | b'}'
        )
}

/// Scans `(` at `open_idx` (byte index) and returns `(inner_text, next_byte_idx, balanced)`.
/// Caps nested recursion at `MAX_PAREN_RECURSION` (P0-3) and tracks `case ... esac` blocks
/// so pattern `)` delimiters inside `$(case ... esac)` do not close `$(` prematurely (P1-5).
pub fn scan_balanced_paren(cmd: &str, open_idx: usize) -> (&str, usize, bool) {
    scan_balanced_paren_depth(cmd, open_idx, 0)
}

fn scan_balanced_paren_depth(
    cmd: &str,
    open_idx: usize,
    rec_depth: usize,
) -> (&str, usize, bool) {
    let bytes = cmd.as_bytes();
    let n = bytes.len();
    if rec_depth >= MAX_PAREN_RECURSION {
        return (&cmd[open_idx + 1..], n, false);
    }
    let body_start = open_idx + 1;
    let mut depth = 1usize;
    let mut case_depth = 0usize;
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = body_start;

    while i < n {
        let b = bytes[i];
        if in_ansi_sq {
            // Why: inside bash ANSI-C `$'...'`, backslash escapes work (`\'` stays open, `\\'` closes).
            if b == b'\\' && i + 1 < n {
                i += 1 + cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'\'' {
                in_ansi_sq = false;
            }
            i += cmd[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += cmd[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < n {
                i += 1 + cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'"' {
                in_dq = false;
            } else if b == b'$' && i + 1 < n && bytes[i + 1] == b'(' {
                let (_, nxt, ok) = scan_balanced_paren_depth(cmd, i + 1, rec_depth + 1);
                if !ok {
                    return (&cmd[body_start..], n, false);
                }
                i = nxt;
                continue;
            }
            i += cmd[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'\\' && i + 1 < n {
            i += 1 + cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        // Track unquoted `case ... esac` blocks so pattern arms like `x)` do not prematurely close `$(`.
        if b == b'c'
            && cmd[i..].starts_with("case")
            && is_cmd_pos_before(cmd, body_start, i)
            && i + 4 < n
            && matches!(bytes[i + 4], b' ' | b'\t' | b'\n' | b'\r')
        {
            case_depth += 1;
            i += 4;
            continue;
        }
        if b == b'e'
            && case_depth > 0
            && cmd[i..].starts_with("esac")
            && (i == body_start
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b')' | b'{'
                ))
            && is_word_boundary_after(cmd, i + 4)
        {
            case_depth = case_depth.saturating_sub(1);
            i += 4;
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            if depth > 1 {
                depth -= 1;
            } else if case_depth > 0 {
                // Pattern delimiter `pat)` inside `case ... esac` — keep scanning.
                i += 1;
                continue;
            } else {
                return (&cmd[body_start..i], i + 1, true);
            }
        }
        i += cmd[i..].chars().next().map_or(1, char::len_utf8);
    }
    (&cmd[body_start..], n, false)
}

/// Extracts executable `$(...)`, backtick, `<(...)`/`>(...)`, and subshell `(...)` bodies.
/// Also returns `unbalanced = true` on unclosed quotes or substitutions so `SAFE_REGEX_VERBS` fails closed.
pub fn extract_nested_shells(cmd: &str) -> (Vec<String>, bool) {
    let bytes = cmd.as_bytes();
    let n = bytes.len();
    let mut found: Vec<String> = Vec::new();
    let mut unbalanced = false;
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if in_ansi_sq {
            if b == b'\\' && i + 1 < n {
                i += 1 + cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'\'' {
                in_ansi_sq = false;
            }
            i += cmd[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += cmd[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'\\' && i + 1 < n {
            i += 1 + cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' && !in_dq {
            in_ansi_sq = true;
            i += 2;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = true;
            i += 1;
            continue;
        }
        // Command substitution `$(...)` executes both unquoted and inside double quotes.
        if b == b'$' && i + 1 < n && bytes[i + 1] == b'(' {
            let (inner, nxt, ok) = scan_balanced_paren(cmd, i + 1);
            if !ok {
                unbalanced = true;
            }
            if !inner.trim().is_empty() {
                found.push(inner.to_string());
            }
            i = nxt;
            continue;
        }
        // Backtick substitution `` `...` `` executes both unquoted and inside double quotes.
        if b == b'`' {
            let mut j = i + 1;
            let mut buf = String::new();
            let mut closed = false;
            while j < n {
                if bytes[j] == b'\\'
                    && j + 1 < n
                    && matches!(bytes[j + 1], b'`' | b'\\' | b'$')
                {
                    buf.push(bytes[j + 1] as char);
                    j += 2;
                    continue;
                }
                if bytes[j] == b'`' {
                    closed = true;
                    j += 1;
                    break;
                }
                let ch = cmd[j..].chars().next().expect("valid utf8");
                buf.push(ch);
                j += ch.len_utf8();
            }
            if !closed {
                unbalanced = true;
            }
            if !buf.trim().is_empty() {
                found.push(buf);
            }
            i = j;
            continue;
        }
        // Process substitution `<(...)`/`>(...)` and command-position subshell `(...)` (unquoted only).
        if !in_dq {
            if matches!(b, b'<' | b'>') && i + 1 < n && bytes[i + 1] == b'(' {
                let (inner, nxt, ok) = scan_balanced_paren(cmd, i + 1);
                if !ok {
                    unbalanced = true;
                }
                if !inner.trim().is_empty() {
                    found.push(inner.to_string());
                }
                i = nxt;
                continue;
            }
            if b == b'(' {
                let prev_ok = if i == 0 {
                    true
                } else {
                    let prev_ch = cmd[..i].chars().next_back().unwrap_or(' ');
                    prev_ch.is_whitespace() || matches!(prev_ch, ';' | '&' | '|' | '(')
                };
                if prev_ok {
                    let (inner, nxt, ok) = scan_balanced_paren(cmd, i);
                    if !ok {
                        unbalanced = true;
                    }
                    if !inner.trim().is_empty() {
                        found.push(inner.to_string());
                    }
                    i = nxt;
                    continue;
                }
            }
        }
        i += cmd[i..].chars().next().map_or(1, char::len_utf8);
    }

    if in_sq || in_dq || in_ansi_sq {
        unbalanced = true;
    }
    (found, unbalanced)
}

fn resolve_cwd_change(dest: &str, cur_cwd: &str) -> String {
    let expanded = expand_join_path(dest, cur_cwd);
    if expanded.starts_with('/') {
        realpath_posix(&expanded)
    } else {
        posix_normpath(&expanded)
    }
}

/// Parses and unquotes one POSIX shell redirect target word starting at `start`, stopping at
/// unquoted whitespace or shell metacharacters (`;`, `&`, `|`, `<`, `>`, `(`, `)`).
fn parse_redirect_target_word(seg: &str, start: usize) -> (String, usize) {
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut out = String::new();
    let mut i = start;

    while i < n {
        let b = bytes[i];
        if b == b'\\' && i + 1 < n {
            let nc = seg[i + 1..].chars().next().expect("valid utf8");
            out.push(nc);
            i += 1 + nc.len_utf8();
            continue;
        }
        if b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
            i += 2;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    let esc = seg[i + 1..].chars().next().expect("valid utf8");
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                    i += 1 + esc.len_utf8();
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                let c = seg[i..].chars().next().expect("valid utf8");
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }
        if b == b'\'' {
            i += 1;
            while i < n && bytes[i] != b'\'' {
                let c = seg[i..].chars().next().expect("valid utf8");
                out.push(c);
                i += c.len_utf8();
            }
            if i < n {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n && matches!(bytes[i + 1], b'"' | b'\\') {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                let c = seg[i..].chars().next().expect("valid utf8");
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }
        let ch = seg[i..].chars().next().expect("valid utf8");
        if ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '<' | '>' | '(' | ')') {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, i)
}

/// Quote-aware extractor for all unquoted output redirection targets (`&>>`, `&>`, `>>`, `>|`,
/// `>&file`, `>`), including attached (`echo x>/f`) and chained (`>/a>/b`) forms (R2 P0-2).
pub fn extract_redirect_targets(seg: &str) -> Vec<String> {
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut targets = Vec::new();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = seg[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            if ch == '\\' && i + 1 < n {
                i += 1 + seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if ch == '\'' {
                in_ansi_sq = false;
            }
            i += clen;
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
            i += clen;
            continue;
        }
        if in_dq {
            if ch == '\\' && i + 1 < n {
                i += 1 + seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if ch == '"' {
                in_dq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            i += 1 + seg[i + 1..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if ch == '$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_dq = true;
            i += 1;
            continue;
        }

        // Match any unquoted output redirection operator regardless of preceding character.
        let after_op: Option<usize> = if seg[i..].starts_with("&>>") {
            Some(i + 3)
        } else if seg[i..].starts_with("&>")
            || seg[i..].starts_with(">>")
            || seg[i..].starts_with(">|")
        {
            Some(i + 2)
        } else if seg[i..].starts_with(">&") {
            let mut chk = i + 2;
            while chk < n && bytes[chk].is_ascii_whitespace() {
                chk += 1;
            }
            if chk < n && (bytes[chk].is_ascii_digit() || bytes[chk] == b'-') {
                // Skip fd dup/close (`2>&1`, `>&2`, `>&-`).
                i += 2;
                continue;
            }
            Some(i + 2)
        } else if ch == '>' && bytes.get(i + 1) != Some(&b'(') {
            Some(i + 1)
        } else {
            None
        };

        if let Some(op_end) = after_op {
            let mut t_start = op_end;
            while t_start < n {
                let c = seg[t_start..].chars().next().expect("valid utf8");
                if c.is_whitespace() {
                    t_start += c.len_utf8();
                } else {
                    break;
                }
            }
            if t_start < n {
                let (tgt, t_end) = parse_redirect_target_word(seg, t_start);
                if !tgt.is_empty() {
                    targets.push(tgt);
                }
                i = t_end;
                continue;
            }
            i = op_end;
            continue;
        }

        i += clen;
    }
    targets
}

/// Splits a shell command into `(segment, trailing_operator)` pairs, respecting single, ANSI-C `$'...'`,
/// and double quotes plus backslash escapes, keeping noclobber `>|` intact and treating `|&` as `"|"`.
pub fn split_shell_segments_with_ops(cmd: &str) -> Vec<(String, String)> {
    let bytes = cmd.as_bytes();
    let n = bytes.len();
    let mut segs: Vec<(String, String)> = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = cmd[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            cur.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = cmd[i + 1..].chars().next().expect("valid utf8");
                cur.push(nc);
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '\'' {
                in_ansi_sq = false;
            }
            i += clen;
            continue;
        }
        if in_sq {
            cur.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            i += clen;
            continue;
        }
        if in_dq {
            cur.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = cmd[i + 1..].chars().next().expect("valid utf8");
                cur.push(nc);
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '"' {
                in_dq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            cur.push(ch);
            let nc = cmd[i + 1..].chars().next().expect("valid utf8");
            cur.push(nc);
            i += 1 + nc.len_utf8();
            continue;
        }
        if ch == '$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            cur.push('$');
            cur.push('\'');
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_sq = true;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_dq = true;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == ';' || ch == '\n' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                segs.push((trimmed.to_string(), ";".to_string()));
            }
            cur.clear();
            i += 1;
            continue;
        }
        if ch == '|' {
            // Preserve noclobber redirection `>|` without splitting (P0-5).
            if cur.as_bytes().last() == Some(&b'>') {
                cur.push('|');
                i += 1;
                continue;
            }
            // Bash `|&` pipes both stdout and stderr — treat identically to `|`.
            let (op, advance) = if i + 1 < n && bytes[i + 1] == b'&' {
                ("|", 2)
            } else if i + 1 < n && bytes[i + 1] == b'|' {
                ("||", 2)
            } else {
                ("|", 1)
            };
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                segs.push((trimmed.to_string(), op.to_string()));
            }
            cur.clear();
            i += advance;
            continue;
        }
        if ch == '&' {
            // Preserve redirections `&>`, `&>>`, `>&`, `<&` without splitting on `&`.
            if cur.as_bytes().last().is_some_and(|&b| b == b'>' || b == b'<')
                || (i + 1 < n && bytes[i + 1] == b'>')
            {
                cur.push('&');
                i += 1;
                continue;
            }
            let op_len = if i + 1 < n && bytes[i + 1] == b'&' {
                2
            } else {
                1
            };
            let op = &cmd[i..i + op_len];
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                segs.push((trimmed.to_string(), op.to_string()));
            }
            cur.clear();
            i += op_len;
            continue;
        }
        cur.push(ch);
        i += clen;
    }

    let tail = cur.trim();
    if !tail.is_empty() {
        segs.push((tail.to_string(), String::new()));
    }
    segs
}

/// Extracts first unquoted `<<<` payload and returns `(payload, seg_without_herestring)`.
pub fn extract_herestring_and_strip(seg: &str) -> (Option<String>, String) {
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = seg[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            if ch == '\\' && i + 1 < n {
                let nc = seg[i + 1..].chars().next().expect("valid utf8");
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '\'' {
                in_ansi_sq = false;
            }
            i += clen;
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
            i += clen;
            continue;
        }
        if in_dq {
            if ch == '\\' && i + 1 < n {
                let nc = seg[i + 1..].chars().next().expect("valid utf8");
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == '"' {
                in_dq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            let nc = seg[i + 1..].chars().next().expect("valid utf8");
            i += 1 + nc.len_utf8();
            continue;
        }
        if ch == '$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_dq = true;
            i += 1;
            continue;
        }
        if seg[i..].starts_with("<<<") {
            let mut j = i + 3;
            while j < n && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j >= n {
                return (None, seg.to_string());
            }
            let mut buf = String::new();
            if seg[j..].starts_with("$'") {
                j += 2;
                while j < n {
                    if bytes[j] == b'\\' && j + 1 < n {
                        let esc = seg[j + 1..].chars().next().expect("valid utf8");
                        match esc {
                            'n' => buf.push('\n'),
                            't' => buf.push('\t'),
                            other => buf.push(other),
                        }
                        j += 1 + esc.len_utf8();
                        continue;
                    }
                    if bytes[j] == b'\'' {
                        j += 1;
                        break;
                    }
                    let c = seg[j..].chars().next().expect("valid utf8");
                    buf.push(c);
                    j += c.len_utf8();
                }
            } else if bytes[j] == b'\'' {
                j += 1;
                while j < n && bytes[j] != b'\'' {
                    let c = seg[j..].chars().next().expect("valid utf8");
                    buf.push(c);
                    j += c.len_utf8();
                }
                if j < n {
                    j += 1;
                }
            } else if bytes[j] == b'"' {
                j += 1;
                while j < n {
                    if bytes[j] == b'\\'
                        && j + 1 < n
                        && matches!(bytes[j + 1], b'"' | b'\\' | b'$' | b'`')
                    {
                        buf.push(bytes[j + 1] as char);
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        j += 1;
                        break;
                    }
                    let c = seg[j..].chars().next().expect("valid utf8");
                    buf.push(c);
                    j += c.len_utf8();
                }
            } else {
                while j < n {
                    let c = seg[j..].chars().next().expect("valid utf8");
                    if c.is_whitespace() || matches!(c, ';' | '&' | '|') {
                        break;
                    }
                    buf.push(c);
                    j += c.len_utf8();
                }
            }
            let stripped = format!("{} {}", &seg[..i], &seg[j..]).trim().to_string();
            let payload = if buf.is_empty() { None } else { Some(buf) };
            return (payload, stripped);
        }
        i += clen;
    }
    (None, seg.to_string())
}

/// Strips transparent command wrappers (`env`, `sudo`, `nohup`, `nice`, `ionice`, `setsid`,
/// `timeout`, `time`, `strace`, `xargs`, `command`, `exec`, `builtin`, `stdbuf`, `taskset`)
/// while tracking `cwd` updates (`env -C/--chdir`, `sudo -D/--chdir`) and `env -S/--split-string`
/// extra commands (including trailing argv tokens forwarded to `env -S`).
pub fn strip_cmd_wrappers_ex(
    tokens: &[String],
    cwd: &str,
) -> (Vec<String>, bool, String, Vec<String>) {
    let mut i = 0usize;
    let mut saw_xargs = false;
    let mut cur_cwd = cwd.to_string();
    let mut extra_cmds: Vec<String> = Vec::new();

    while i < tokens.len() {
        let t = tokens[i].as_str();
        if is_env_assign(t) {
            i += 1;
            continue;
        }
        let base = basename(t);
        if base == "sudo" {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if (tok == "-D" || tok == "--chdir") && i + 1 < tokens.len() {
                    cur_cwd = resolve_cwd_change(&tokens[i + 1], &cur_cwd);
                    i += 2;
                    continue;
                }
                if let Some(val) = tok.strip_prefix("--chdir=") {
                    cur_cwd = resolve_cwd_change(val, &cur_cwd);
                    i += 1;
                    continue;
                }
                if let Some(val) = tok.strip_prefix("-D")
                    && !val.is_empty()
                {
                    cur_cwd = resolve_cwd_change(val, &cur_cwd);
                    i += 1;
                    continue;
                }
                if SUDO_VALUE_FLAGS.contains(&tok) {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "env" {
            i += 1;
            let mut env_split_cmds: Vec<String> = Vec::new();
            while i < tokens.len() && (tokens[i].starts_with('-') || is_env_assign(&tokens[i])) {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if ENV_VALUE_FLAGS.contains(&tok) && i + 1 < tokens.len() {
                    let val = tokens[i + 1].as_str();
                    if tok == "-C" || tok == "--chdir" {
                        cur_cwd = resolve_cwd_change(val, &cur_cwd);
                    } else if tok == "-S" || tok == "--split-string" {
                        env_split_cmds.push(val.to_string());
                    }
                    i += 2;
                    continue;
                }
                if let Some(val) = tok.strip_prefix("--chdir=") {
                    cur_cwd = resolve_cwd_change(val, &cur_cwd);
                    i += 1;
                    continue;
                }
                if let Some(val) = tok.strip_prefix("--split-string=") {
                    env_split_cmds.push(val.to_string());
                    i += 1;
                    continue;
                }
                if tok.starts_with('-') && !tok.starts_with("--") && tok.len() > 2 {
                    // Why: GNU env accepts attached short flags (`-S"cmd"`, `-C/dir`, `-uVAR`, `-iS"cmd"`).
                    let mut handled = false;
                    for (pos, fc) in tok[1..].char_indices() {
                        if matches!(fc, 'u' | 'C' | 'S' | 'a') {
                            let rest = &tok[1 + pos + fc.len_utf8()..];
                            let val = if rest.is_empty() && i + 1 < tokens.len() {
                                let v = tokens[i + 1].clone();
                                i += 2;
                                v
                            } else {
                                i += 1;
                                rest.to_string()
                            };
                            if fc == 'C' && !val.is_empty() {
                                cur_cwd = resolve_cwd_change(&val, &cur_cwd);
                            } else if fc == 'S' && !val.is_empty() {
                                env_split_cmds.push(val);
                            }
                            handled = true;
                            break;
                        }
                    }
                    if handled {
                        continue;
                    }
                }
                i += 1;
            }
            if !env_split_cmds.is_empty() {
                // Why: `env -S"rm -f" /prot/secret.conf` forwards post-`env` argv tokens to the split command.
                let trailing = if i < tokens.len() {
                    let refs: Vec<&str> = tokens[i..].iter().map(String::as_str).collect();
                    shlex_join(&refs)
                } else {
                    String::new()
                };
                for sc in env_split_cmds {
                    if trailing.is_empty() {
                        extra_cmds.push(sc);
                    } else {
                        extra_cmds.push(format!("{sc} {trailing}"));
                    }
                }
            }
            continue;
        }
        if matches!(base, "command" | "exec" | "nohup" | "setsid" | "builtin") {
            i += 1;
            while i < tokens.len() && (tokens[i].starts_with('-') || is_env_assign(&tokens[i])) {
                if tokens[i] == "--" {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if base == "nice" {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if tok == "-n" || tok == "--adjustment" {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "ionice" {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if matches!(
                    tok,
                    "-c" | "-n" | "-p" | "-P" | "-u" | "--class" | "--classdata"
                ) {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "stdbuf" {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if matches!(tok, "-i" | "-o" | "-e" | "--input" | "--output" | "--error") {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "taskset" {
            i += 1;
            let mut has_inline_list = false;
            let mut has_pid = false;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if tok.starts_with("--cpu-list=") {
                    has_inline_list = true;
                    i += 1;
                    continue;
                }
                if tok == "-p" || tok == "--pid" {
                    has_pid = true;
                    i += 1;
                    continue;
                }
                if tok.starts_with('-') && !tok.starts_with("--") {
                    let bytes = tok.as_bytes();
                    for pos in 1..bytes.len() {
                        if bytes[pos] == b'p' {
                            has_pid = true;
                        } else if bytes[pos] == b'c'
                            && pos + 1 < bytes.len()
                            && bytes[pos + 1].is_ascii_digit()
                        {
                            has_inline_list = true;
                            break;
                        }
                    }
                }
                i += 1;
            }
            // Skip single `[mask | cpu-list]` positional argument unless `-p` or inline `-c0`/`-ac0` was used.
            if !has_pid && !has_inline_list && i < tokens.len() {
                i += 1;
            }
            continue;
        }
        if base == "time" {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if matches!(tok, "-f" | "-o" | "--format" | "--output") {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "strace" {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if matches!(
                    tok,
                    "-e" | "-o"
                        | "-p"
                        | "-s"
                        | "-u"
                        | "-E"
                        | "--trace"
                        | "--output"
                        | "--attach"
                        | "--string-limit"
                        | "--user"
                        | "--env"
                ) {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "xargs" {
            saw_xargs = true;
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if tok == "--" {
                    i += 1;
                    break;
                }
                if matches!(
                    tok,
                    "-I" | "-i"
                        | "-n"
                        | "-P"
                        | "-L"
                        | "-d"
                        | "-E"
                        | "-e"
                        | "-a"
                        | "-s"
                        | "--replace"
                        | "--max-args"
                        | "--max-procs"
                        | "--max-lines"
                        | "--delimiter"
                        | "--eof"
                        | "--arg-file"
                        | "--max-chars"
                ) {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if base == "timeout" && i + 1 < tokens.len() {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                let tok = tokens[i].as_str();
                if matches!(tok, "-k" | "-s" | "--kill-after" | "--signal") {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < tokens.len() {
                i += 1;
            }
            continue;
        }
        break;
    }

    let rest = if i < tokens.len() {
        tokens[i..].to_vec()
    } else {
        Vec::new()
    };
    (rest, saw_xargs, cur_cwd, extra_cmds)
}

pub fn strip_cmd_wrappers(tokens: &[String]) -> Vec<String> {
    strip_cmd_wrappers_ex(tokens, "").0
}

pub fn check_blocked_bash_regexes(seg: &str, rules: &[ProtectedRule]) -> Option<String> {
    let norm_seg = normalize_quote_splits(seg);
    let norm_differs = norm_seg != seg;
    for rule in rules {
        for (raw_rx, compiled) in &rule.blocked_bash_regexes {
            if compiled.is_match(seg) || (norm_differs && compiled.is_match(&norm_seg)) {
                return Some(format!(
                    "blocked command matching /{raw_rx}/: {}",
                    rule.reason
                ));
            }
        }
    }
    None
}

/// Extracts executable shell text emitted by `echo` or `printf` before `| sh/bash`.
pub fn extract_shell_pipe_payload(stmt: &str) -> Option<String> {
    let stripped = strip_shell_redirections(stmt);
    let raw_tokens = shlex_split(&stripped)?;
    let tokens = strip_cmd_wrappers(&raw_tokens);
    let verb = basename(tokens.first()?);
    if verb == "echo" {
        let mut idx = 1usize;
        while idx < tokens.len() && matches!(tokens[idx].as_str(), "-n" | "-e" | "-E") {
            idx += 1;
        }
        return if idx < tokens.len() {
            Some(tokens[idx..].join(" "))
        } else {
            None
        };
    }
    if verb == "printf" && tokens.len() >= 2 {
        let fmt = tokens[1]
            .replace("%%", "%")
            .replace("\\n", "\n")
            .replace("\\t", "\t");
        let extra = &tokens[2..];
        if extra.is_empty() {
            return Some(fmt);
        }
        if fmt.contains("%s") {
            let mut out = String::with_capacity(fmt.len() + 32);
            let mut idx = 0usize;
            let mut rest = fmt.as_str();
            while let Some(pos) = rest.find("%s") {
                out.push_str(&rest[..pos]);
                if idx < extra.len() {
                    out.push_str(&extra[idx]);
                    idx += 1;
                }
                rest = &rest[pos + 2..];
            }
            out.push_str(rest);
            if idx < extra.len() {
                out.push(' ');
                out.push_str(&extra[idx..].join(" "));
            }
            return Some(out);
        }
        return Some(format!("{fmt} {}", extra.join(" ")));
    }
    None
}

/// Strips leading POSIX control keywords (`if`, `then`, `elif`, `else`, `do`, `while`, `until`, `!`)
/// when followed by whitespace and a remaining command.
fn strip_leading_shell_keywords(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        let mut matched = false;
        for kw in ["if", "then", "elif", "else", "do", "while", "until", "!"] {
            if let Some(rest) = trimmed.strip_prefix(kw)
                && rest.starts_with(char::is_whitespace)
                && !rest.trim().is_empty()
            {
                s = rest.trim_start();
                matched = true;
                break;
            }
        }
        if !matched {
            return trimmed;
        }
    }
}

/// Scans `seg` starting at `start` quote-aware and tracks nested paren depth `pdepth` until an
/// unmatched unquoted `)` closes a `case` pattern arm, returning the non-empty command after `)`.
fn find_after_unbalanced_rparen(seg: &str, start: usize) -> Option<&str> {
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut pdepth = 0usize;
    let mut i = start;
    while i < n {
        let b = bytes[i];
        if in_ansi_sq {
            if b == b'\\' && i + 1 < n {
                i += 1 + seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'\'' {
                in_ansi_sq = false;
            }
            i += seg[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += seg[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < n {
                i += 1 + seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            i += seg[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'\\' && i + 1 < n {
            i += 1 + seg[i + 1..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            pdepth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            if pdepth > 0 {
                pdepth -= 1;
                i += 1;
                continue;
            }
            let rest = seg[i + 1..].trim();
            return if rest.is_empty() { None } else { Some(rest) };
        }
        i += seg[i..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

/// Extracts the command body following a `case WORD in [(] PAT ) CMD` head or a subsequent
/// `PAT ) CMD` / `( PAT ) CMD` case arm, tracking paren depth over expressions like `$(echo x)`.
fn extract_case_arm_command(work_seg: &str) -> Option<&str> {
    let bytes = work_seg.as_bytes();
    let n = bytes.len();

    // 1. `case <word> in [(] <pattern> ) <cmd>`: skip `<word>` (tracking paren depth) past `in`.
    if work_seg.starts_with("case")
        && n > 4
        && matches!(bytes[4], b' ' | b'\t' | b'\n' | b'\r')
    {
        let mut in_sq = false;
        let mut in_ansi_sq = false;
        let mut in_dq = false;
        let mut pdepth = 0usize;
        let mut i = 4usize;
        let mut after_in: Option<usize> = None;

        while i < n {
            let b = bytes[i];
            if in_ansi_sq {
                if b == b'\\' && i + 1 < n {
                    i += 1 + work_seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                    continue;
                }
                if b == b'\'' {
                    in_ansi_sq = false;
                }
                i += work_seg[i..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if in_sq {
                if b == b'\'' {
                    in_sq = false;
                }
                i += work_seg[i..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if in_dq {
                if b == b'\\' && i + 1 < n {
                    i += 1 + work_seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                    continue;
                }
                if b == b'"' {
                    in_dq = false;
                }
                i += work_seg[i..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'\\' && i + 1 < n {
                i += 1 + work_seg[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
                in_ansi_sq = true;
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_sq = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_dq = true;
                i += 1;
                continue;
            }
            if b == b'(' {
                pdepth += 1;
                i += 1;
                continue;
            }
            if b == b')' {
                pdepth = pdepth.saturating_sub(1);
                i += 1;
                continue;
            }
            if pdepth == 0
                && b == b'i'
                && work_seg[i..].starts_with("in")
                && matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b')')
                && (i + 2 >= n
                    || matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b'\r' | b'('))
            {
                after_in = Some(i + 2);
                break;
            }
            i += work_seg[i..].chars().next().map_or(1, char::len_utf8);
        }

        if let Some(mut pat_start) = after_in {
            while pat_start < n && matches!(bytes[pat_start], b' ' | b'\t' | b'\n' | b'\r') {
                pat_start += 1;
            }
            // Consume optional POSIX leading `(` before pattern (`case x in ( a ) cmd`).
            if pat_start < n && bytes[pat_start] == b'(' {
                pat_start += 1;
            }
            return find_after_unbalanced_rparen(work_seg, pat_start);
        }
        return None;
    }

    // 2. Parenthesized subsequent case arm: `( pat ) <cmd>` (trailing non-redirect command after `)`).
    if work_seg.starts_with('(') {
        let (_, next_idx, ok) = scan_balanced_paren(work_seg, 0);
        if ok && next_idx < n {
            let tail_clean = strip_shell_redirections(&work_seg[next_idx..]);
            let tail_trim = tail_clean.trim();
            if !tail_trim.is_empty() {
                return Some(work_seg[next_idx..].trim());
            }
        }
    }

    // 3. Unparenthesized subsequent case arm: `pat) <cmd>` or `pat ) <cmd>` (unbalanced `)` at pdepth 0).
    find_after_unbalanced_rparen(work_seg, 0)
}

fn check_segment_protected(
    seg: &str,
    rules: &[ProtectedRule],
    depth: usize,
    cwd: &str,
    prev_piped_seg: &str,
) -> (Option<String>, String) {
    let mut cur_cwd = cwd.to_string();
    if depth > 2 {
        return (
            Some("blocked nested shell command exceeding max depth (2): fail-closed".to_string()),
            cur_cwd,
        );
    }

    if let Some(reason) = check_env_override(seg) {
        return (Some(reason), cur_cwd);
    }

    // Recursively inspect command/process substitutions and subshells before any SAFE_REGEX_VERBS exemption.
    let (nested_shells, unbalanced_subst) = extract_nested_shells(seg);
    for inner_cmd in &nested_shells {
        if let Some(nested_reason) = check_protected_command(inner_cmd, rules, depth + 1, &cur_cwd)
        {
            return (Some(nested_reason), cur_cwd);
        }
    }

    // 1. Shell output redirection targets (`>`, `>>`, `>|`, `&>`, `&>>`, `1>`)
    for raw_target in extract_redirect_targets(seg) {
        if let Some((hit_path, reason)) =
            match_protected_path(&raw_target, rules, false, false, &cur_cwd)
        {
            return (
                Some(format!(
                    "blocked redirect write to protected path {hit_path}: {reason}"
                )),
                cur_cwd,
            );
        }
    }

    let work_seg = strip_leading_shell_keywords(seg);
    let (herestring_payload, seg_no_hs) = extract_herestring_and_strip(work_seg);
    // Strip leading/attached redirections (e.g. `</dev/null rm -f ...`, `2>/dev/null systemctl ...`)
    // AFTER redirect target & here-string extraction so real verb/args are tokenized cleanly (P0-7).
    let seg_for_tokens = strip_shell_redirections(&seg_no_hs);
    let raw_tokens: Vec<String> = shlex_split(&seg_for_tokens).unwrap_or_else(|| {
        seg_for_tokens
            .split_whitespace()
            .map(str::to_string)
            .collect()
    });

    // Unwrap `case WORD in [(] PAT ) CMD` and subsequent `PAT ) CMD` / `( PAT ) CMD` case arms
    // with `depth + 1` so deep chains fail closed cleanly without stack overflow (R2 P0-1, R2 P1-1).
    if let Some(arm_cmd) = extract_case_arm_command(work_seg)
        && arm_cmd.len() < work_seg.len()
        && let Some(arm_reason) = check_protected_command(arm_cmd, rules, depth + 1, &cur_cwd)
    {
        return (Some(arm_reason), cur_cwd);
    }

    // Strip subshell boundary parens so tokens like `(cd` or `foo)` still match their real verbs/paths.
    let mut cleaned_tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        let mut t = tok.as_str();
        if t.starts_with('(') {
            t = t.trim_start_matches('(');
        }
        if t.ends_with(')') && !t.contains('(') {
            t = t.trim_end_matches(')');
        }
        if !t.is_empty() {
            cleaned_tokens.push(t.to_string());
        }
    }

    let (tokens, saw_xargs, next_cwd, extra_cmds) = strip_cmd_wrappers_ex(&cleaned_tokens, &cur_cwd);
    cur_cwd = next_cwd;
    for ec in &extra_cmds {
        if let Some(ec_reason) = check_protected_command(ec, rules, depth + 1, &cur_cwd) {
            return (Some(ec_reason), cur_cwd);
        }
    }

    if tokens.is_empty() {
        return (check_blocked_bash_regexes(seg, rules), cur_cwd);
    }

    let cmd_name = basename(&tokens[0]);
    let args = &tokens[1..];

    // Track `cd <dir>` and `pushd <dir>` across chained shell segments.
    if cmd_name == "cd" || cmd_name == "pushd" {
        let mut dest = "";
        for a in args {
            if a == "--" || a.starts_with('-') || (cmd_name == "pushd" && is_signed_int(a)) {
                continue;
            }
            dest = a.as_str();
            break;
        }
        if !dest.is_empty() {
            cur_cwd = resolve_cwd_change(dest, &cur_cwd);
        }
        return (None, cur_cwd);
    }

    // 0. Data-driven blocked_bash_regexes: skip ONLY for pure passive verbs with zero dynamic substitutions.
    let is_safe_verb = nested_shells.is_empty()
        && !unbalanced_subst
        && (SAFE_REGEX_VERBS.contains(&cmd_name)
            || (cmd_name == "git"
                && args
                    .first()
                    .is_some_and(|a| SAFE_GIT_SUBCMDS.contains(&a.as_str()))));
    if !is_safe_verb
        && let Some(rx_hit) = check_blocked_bash_regexes(seg, rules)
    {
        return (Some(rx_hit), cur_cwd);
    }

    // Check piped `xargs <mutator>` against protected paths mentioned in the prior segment.
    if saw_xargs
        && !prev_piped_seg.is_empty()
        && (FILE_MUTATOR_CMDS.contains(&cmd_name)
            || matches!(cmd_name, "cp" | "sed" | "perl" | "dd"))
    {
        let piped_tokens: Vec<String> = shlex_split(prev_piped_seg).unwrap_or_else(|| {
            prev_piped_seg
                .split_whitespace()
                .map(str::to_string)
                .collect()
        });
        let allow_parent = matches!(
            cmd_name,
            "rm" | "mv" | "chmod" | "chown" | "chgrp" | "chattr"
        );
        for pt in piped_tokens.iter().skip(1) {
            if pt.starts_with('-') {
                continue;
            }
            if let Some((hit_path, reason)) =
                match_protected_path(pt, rules, allow_parent, false, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked `xargs {cmd_name}` on protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
    }

    // 2a. `eval` builtin recursive command evaluation (P0-7)
    if cmd_name == "eval" {
        let start = usize::from(args.first().is_some_and(|a| a == "--"));
        if start < args.len() {
            let joined = args[start..].join(" ");
            if let Some(eval_reason) = check_protected_command(&joined, rules, depth + 1, &cur_cwd)
            {
                return (Some(eval_reason), cur_cwd);
            }
        }
        return (None, cur_cwd);
    }

    // 2b. Nested shell (`sh -c`, `bash -lc`, `bash -ec`, `sh -xc`, etc.), `<<<` here-string, and piped `| sh`
    if matches!(cmd_name, "sh" | "bash" | "dash" | "zsh") {
        for (idx, tok) in args.iter().enumerate() {
            if is_shell_exec_short_flag(tok)
                && idx + 1 < args.len()
                && let Some(nested) =
                    check_protected_command(&args[idx + 1], rules, depth + 1, &cur_cwd)
            {
                return (Some(nested), cur_cwd);
            }
        }
        if let Some(ref hs) = herestring_payload
            && let Some(hs_reason) = check_protected_command(hs, rules, depth + 1, &cur_cwd)
        {
            return (Some(hs_reason), cur_cwd);
        }
        if !prev_piped_seg.is_empty() {
            if let Some(piped_payload) = extract_shell_pipe_payload(prev_piped_seg)
                && let Some(pipe_reason) =
                    check_protected_command(&piped_payload, rules, depth + 1, &cur_cwd)
            {
                return (Some(pipe_reason), cur_cwd);
            }
            if let Some(rx_hit) = check_blocked_bash_regexes(prev_piped_seg, rules) {
                return (Some(rx_hit), cur_cwd);
            }
        }
        return (None, cur_cwd);
    }

    // 3. systemctl mutations (direct args and piped `xargs systemctl <verb>`)
    if cmd_name == "systemctl" {
        let mut i = 0usize;
        while i < args.len() && args[i].starts_with('-') {
            let tok = args[i].as_str();
            if tok == "--" {
                i += 1;
                break;
            }
            if SYSTEMCTL_VALUE_FLAGS.contains(&tok) {
                i += 2;
            } else {
                i += 1;
            }
        }
        if i < args.len() && SYSTEMCTL_MUTATE_VERBS.contains(&args[i].as_str()) {
            let verb = args[i].as_str();
            for unit_arg in &args[i + 1..] {
                if unit_arg.starts_with('-') {
                    continue;
                }
                if let Some((unit, reason)) = match_protected_unit(unit_arg, rules) {
                    return (
                        Some(format!(
                            "blocked `systemctl {verb}` on protected unit {unit}: {reason}"
                        )),
                        cur_cwd,
                    );
                }
            }
            if saw_xargs && !prev_piped_seg.is_empty() {
                let piped_tokens: Vec<String> = shlex_split(prev_piped_seg).unwrap_or_else(|| {
                    prev_piped_seg
                        .split_whitespace()
                        .map(str::to_string)
                        .collect()
                });
                for pt in piped_tokens.iter().skip(1) {
                    if pt.starts_with('-') {
                        continue;
                    }
                    if let Some((unit, reason)) = match_protected_unit(pt, rules) {
                        return (
                            Some(format!(
                                "blocked `xargs systemctl {verb}` on protected unit {unit}: {reason}"
                            )),
                            cur_cwd,
                        );
                    }
                }
            }
        }
        return (None, cur_cwd);
    }

    // 3b. busctl systemd manager unit mutations (equivalent to systemctl stop/disable/mask)
    if cmd_name == "busctl" {
        if let Some(v_idx) = args
            .iter()
            .position(|a| BUSCTL_MUTATE_VERBS.contains(&a.as_str()))
        {
            let mutate_verb = args[v_idx].as_str();
            for tok in &args[v_idx + 1..] {
                if tok.starts_with('-') {
                    continue;
                }
                if let Some((unit, reason)) = match_protected_unit(tok, rules) {
                    return (
                        Some(format!(
                            "blocked `busctl {mutate_verb}` on protected unit {unit}: {reason}"
                        )),
                        cur_cwd,
                    );
                }
            }
        }
        return (None, cur_cwd);
    }

    // 4. nftables mutations (incl. `nft -f/--file=/-i` and single-arg / semicolon-separated exprs)
    if cmd_name == "nft" {
        let mut has_batch_or_interactive = false;
        let mut i = 0usize;
        while i < args.len() && args[i].starts_with('-') {
            let tok = args[i].as_str();
            if tok == "--" {
                i += 1;
                break;
            }
            if tok.starts_with("--file=") {
                has_batch_or_interactive = true;
                i += 1;
                continue;
            }
            if matches!(tok, "-f" | "--file" | "-i" | "--interactive")
                || (tok.len() > 1
                    && tok.starts_with('-')
                    && !tok.starts_with("--")
                    && (tok[1..].contains('f') || tok[1..].contains('i')))
            {
                has_batch_or_interactive = true;
                if tok == "-f" || tok == "--file" {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if matches!(tok, "-I" | "--includepath" | "-D" | "--define") {
                i += 2;
            } else {
                i += 1;
            }
        }
        if has_batch_or_interactive {
            for rule in rules {
                if let Some(first_tbl) = rule.nft_tables.first() {
                    return (
                        Some(format!(
                            "blocked `nft -f/-i` batch/interactive command while protected table {first_tbl} is locked: {}",
                            rule.reason
                        )),
                        cur_cwd,
                    );
                }
            }
        }
        if i < args.len() {
            // Join remaining args and split on `;` so `nft 'flush ruleset'` and
            // `nft 'list ruleset; flush ruleset'` are inspected identically to multi-token calls (P1-2).
            let full_expr = args[i..].join(" ");
            for raw_stmt in full_expr.split(';') {
                let stmt = raw_stmt.trim();
                if stmt.is_empty() {
                    continue;
                }
                let mut parts = stmt.split_whitespace();
                let Some(verb) = parts.next() else {
                    continue;
                };
                if !NFT_MUTATE_VERBS.contains(&verb) {
                    continue;
                }
                let rest = parts.collect::<Vec<_>>().join(" ");
                if verb == "flush" && shell_regexes().ruleset_word.is_match(&rest) {
                    for rule in rules {
                        if let Some(first_tbl) = rule.nft_tables.first() {
                            return (
                                Some(format!(
                                    "blocked `nft flush ruleset` affecting protected table {first_tbl}: {}",
                                    rule.reason
                                )),
                                cur_cwd,
                            );
                        }
                    }
                }
                for rule in rules {
                    for tbl in &rule.nft_tables {
                        if let Ok(rx) = Regex::new(&format!(r"\b{}\b", Regex::escape(tbl)))
                            && rx.is_match(&rest)
                        {
                            return (
                                Some(format!(
                                    "blocked `nft {verb}` on protected table {tbl}: {}",
                                    rule.reason
                                )),
                                cur_cwd,
                            );
                        }
                    }
                }
            }
        }
        return (None, cur_cwd);
    }

    // 4b. `find` with mutating flags (`-delete`, `-exec`, `-execdir`, `-ok`, `-okdir`) under protected paths
    if cmd_name == "find" && args.iter().any(|a| FIND_MUTATE_FLAGS.contains(&a.as_str())) {
        let mut fi = 0usize;
        while fi < args.len() {
            let a = args[fi].as_str();
            if matches!(a, "-H" | "-L" | "-P") || a.starts_with("-O") {
                fi += 1;
                continue;
            }
            if a == "-D" && fi + 1 < args.len() {
                fi += 2;
                continue;
            }
            if a.starts_with("-D") && a.len() > 2 {
                fi += 1;
                continue;
            }
            break;
        }
        for a in &args[fi..] {
            if a == "--" || a.starts_with('-') || matches!(a.as_str(), "(" | ")" | "!" | ",") {
                break;
            }
            if let Some((hit_path, reason)) = match_protected_path(a, rules, true, false, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked mutating `find` on protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
    }

    let any_block_reads = rules.iter().any(|r| r.block_reads);

    // 5. `cp`: only block when a protected path is the destination (`-t <dir>`, `-t<dir>`, or final positional)
    if cmd_name == "cp" {
        let mut target_dir: Option<String> = None;
        let mut positionals: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let t = args[i].as_str();
            if t == "--" {
                positionals.extend(args[i + 1..].iter().cloned());
                break;
            }
            if (t == "-t" || t == "--target-directory") && i + 1 < args.len() {
                target_dir = Some(args[i + 1].clone());
                i += 2;
                continue;
            }
            if let Some(td) = t.strip_prefix("--target-directory=") {
                target_dir = Some(td.to_string());
                i += 1;
                continue;
            }
            if let Some(td) = t.strip_prefix("-t")
                && !td.is_empty()
            {
                target_dir = Some(td.to_string());
                i += 1;
                continue;
            }
            if t.starts_with('-') && !t.starts_with("--") && t.len() > 2 {
                // Support clustered short flags ending with `-t<DIR>` like `cp -rt/prot/dir`.
                if let Some(t_pos) = t[1..].find('t')
                    && t[1..1 + t_pos].bytes().all(|b| b.is_ascii_alphabetic())
                {
                    let rest = &t[1 + t_pos + 1..];
                    if !rest.is_empty() {
                        target_dir = Some(rest.to_string());
                        i += 1;
                        continue;
                    } else if i + 1 < args.len() {
                        target_dir = Some(args[i + 1].clone());
                        i += 2;
                        continue;
                    }
                }
            }
            if t.starts_with('-') {
                i += 1;
                continue;
            }
            positionals.push(args[i].clone());
            i += 1;
        }
        let mut dests: Vec<String> = Vec::new();
        if let Some(ref td) = target_dir {
            let td_norm = td.trim_end_matches('/');
            dests.push(td_norm.to_string());
            for src in &positionals {
                dests.push(format!("{td_norm}/{}", basename(src)));
            }
        } else if positionals.len() >= 2 {
            let dest = &positionals[positionals.len() - 1];
            dests.push(dest.clone());
            if dest.ends_with('/') || resolve_fs_path(dest, &cur_cwd).is_dir() {
                let d_trim = dest.trim_end_matches('/');
                for src in &positionals[..positionals.len() - 1] {
                    dests.push(format!("{d_trim}/{}", basename(src)));
                }
            }
        }
        for d in &dests {
            if let Some((hit_path, reason)) = match_protected_path(d, rules, false, false, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked `cp` overwriting protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
        if any_block_reads {
            let sources = if target_dir.is_none() && !positionals.is_empty() {
                &positionals[..positionals.len() - 1]
            } else {
                &positionals[..]
            };
            for src in sources {
                if let Some((hit_path, reason)) =
                    match_protected_path(src, rules, false, true, &cur_cwd)
                {
                    return (
                        Some(format!(
                            "blocked `cp` reading protected path {hit_path}: {reason}"
                        )),
                        cur_cwd,
                    );
                }
            }
        }
        return (None, cur_cwd);
    }

    // 5b. `scp` / `rsync`: block local protected destinations (and local sources when block_reads=true)
    if cmd_name == "scp" || cmd_name == "rsync" {
        let vf = if cmd_name == "scp" {
            SCP_VALUE_FLAGS
        } else {
            RSYNC_VALUE_FLAGS
        };
        let (sources, dest) = extract_transfer_paths(args, vf);
        if let Some(ref d) = dest
            && !is_remote_spec(d)
            && let Some((hit_path, reason)) = match_protected_path(d, rules, false, false, &cur_cwd)
        {
            return (
                Some(format!(
                    "blocked `{cmd_name}` overwriting protected path {hit_path}: {reason}"
                )),
                cur_cwd,
            );
        }
        if any_block_reads {
            for src in &sources {
                if is_remote_spec(src) {
                    continue;
                }
                if let Some((hit_path, reason)) =
                    match_protected_path(src, rules, false, true, &cur_cwd)
                {
                    return (
                        Some(format!(
                            "blocked `{cmd_name}` reading protected path {hit_path}: {reason}"
                        )),
                        cur_cwd,
                    );
                }
            }
        }
        return (None, cur_cwd);
    }

    // 5c. `sftp`: block local paths when block_reads=true
    if cmd_name == "sftp" && any_block_reads {
        for a in args {
            if a == "--" || a.starts_with('-') || is_remote_spec(a) {
                continue;
            }
            if let Some((hit_path, reason)) = match_protected_path(a, rules, false, true, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked `sftp` accessing protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
        return (None, cur_cwd);
    }

    // 6. Direct file mutators (`rm`, `mv`, `tee`, `chmod`, etc.)
    if FILE_MUTATOR_CMDS.contains(&cmd_name) {
        let allow_parent = matches!(
            cmd_name,
            "rm" | "mv" | "chmod" | "chown" | "chgrp" | "chattr"
        );
        for a in args {
            if a == "--" || a.starts_with('-') {
                continue;
            }
            if let Some((hit_path, reason)) =
                match_protected_path(a, rules, allow_parent, false, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked `{cmd_name}` on protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
        return (None, cur_cwd);
    }

    // 7. `sed -i` / `perl -i` (falls through to interpreter/read guards when file args don't hit)
    if cmd_name == "sed" || cmd_name == "perl" {
        let has_inplace = args
            .iter()
            .any(|a| a.starts_with('-') && is_sed_inplace_flag(a));
        if has_inplace {
            for a in args {
                if a == "--" || a.starts_with('-') {
                    continue;
                }
                if let Some((hit_path, reason)) =
                    match_protected_path(a, rules, false, false, &cur_cwd)
                {
                    return (
                        Some(format!(
                            "blocked `{cmd_name} -i` on protected path {hit_path}: {reason}"
                        )),
                        cur_cwd,
                    );
                }
            }
        }
    }

    // 7b. `awk -i inplace` / `awk -iinplace` (falls through to read guard when file args don't hit)
    if cmd_name == "awk" || cmd_name == "gawk" {
        let has_inplace = args.iter().enumerate().any(|(idx, a)| {
            a == "-iinplace"
                || (a == "-i" && idx + 1 < args.len() && args[idx + 1] == "inplace")
        });
        if has_inplace {
            for a in args {
                if a == "--" || a.starts_with('-') || a == "inplace" {
                    continue;
                }
                if let Some((hit_path, reason)) =
                    match_protected_path(a, rules, false, false, &cur_cwd)
                {
                    return (
                        Some(format!(
                            "blocked `{cmd_name} -i inplace` on protected path {hit_path}: {reason}"
                        )),
                        cur_cwd,
                    );
                }
            }
        }
    }

    // 8. `dd of=<path>`
    if cmd_name == "dd" {
        for a in args {
            if let Some(target) = a.strip_prefix("of=")
                && let Some((hit_path, reason)) =
                    match_protected_path(target, rules, false, false, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked `dd` write to protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
        return (None, cur_cwd);
    }

    // 9. Inline interpreter write/delete (`python3 -c`/`-uc`, `perl -e`/`-E`, `node -e`/`--eval`/`-p`, `ruby -e`)
    if (INTERPRETER_CMDS.contains(&cmd_name) || is_python_cmd(cmd_name))
        && has_interpreter_inline_flag(cmd_name, args)
    {
        if shell_regexes().interpreter_write.is_match(seg) {
            for rule in rules {
                for pp in rule.paths.iter().chain(rule.path_prefixes.iter()) {
                    if seg.contains(pp.as_str()) {
                        return (
                            Some(format!(
                                "blocked `{cmd_name}` mutation referencing protected path {pp}: {}",
                                rule.reason
                            )),
                            cur_cwd,
                        );
                    }
                }
            }
        }
        if any_block_reads {
            for rule in rules {
                if !rule.block_reads {
                    continue;
                }
                for pp in rule.paths.iter().chain(rule.path_prefixes.iter()) {
                    if seg.contains(pp.as_str()) {
                        return (
                            Some(format!(
                                "blocked `{cmd_name}` reading protected path {pp}: {}",
                                rule.reason
                            )),
                            cur_cwd,
                        );
                    }
                }
            }
        }
    }

    // 10. Read-only commands when any rule opts into `block_reads: true`
    if READ_CMDS.contains(&cmd_name) && any_block_reads {
        for a in args {
            if a == "--" || a.starts_with('-') {
                continue;
            }
            if let Some((hit_path, reason)) = match_protected_path(a, rules, false, true, &cur_cwd)
            {
                return (
                    Some(format!(
                        "blocked `{cmd_name}` reading protected path {hit_path}: {reason}"
                    )),
                    cur_cwd,
                );
            }
        }
    }

    (None, cur_cwd)
}

/// Evaluates a full shell command string against `rules` with `cwd` tracking and nesting cap.
pub fn check_protected_command(
    cmd: &str,
    rules: &[ProtectedRule],
    depth: usize,
    cwd: &str,
) -> Option<String> {
    if cmd.is_empty() || rules.is_empty() {
        return None;
    }
    let clean_cmd = strip_line_continuations(cmd);
    let mut cur_cwd = cwd.to_string();
    let mut prev_seg = String::new();
    let mut prev_op = String::new();

    for (seg, op) in split_shell_segments_with_ops(&clean_cmd) {
        let piped_from = if prev_op == "|" {
            prev_seg.as_str()
        } else {
            ""
        };
        let (reason, next_cwd) = check_segment_protected(&seg, rules, depth, &cur_cwd, piped_from);
        if reason.is_some() {
            return reason;
        }
        cur_cwd = next_cwd;
        prev_seg = seg;
        prev_op = op;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shlex_split_edge_cases() {
        assert_eq!(shlex_split("a \"\" b").unwrap(), vec!["a", "", "b"]);
        assert_eq!(
            shlex_split("pk\"ill\" -f foo").unwrap(),
            vec!["pkill", "-f", "foo"]
        );
        assert!(shlex_split("echo 'unclosed").is_none());
        assert!(shlex_split("echo trailing\\").is_none());
        assert_eq!(
            shlex_split(r#"printf '%s\n' 'rm -f /tmp/x'"#).unwrap(),
            vec!["printf", r"%s\n", "rm -f /tmp/x"]
        );
    }

    #[test]
    fn quote_split_normalization() {
        assert_eq!(normalize_quote_splits("pk\"ill\" -f foo"), "pkill -f foo");
        assert_eq!(normalize_quote_splits("lp'-'open"), "lp-open");
        assert_eq!(normalize_quote_splits("p\"\"kill -f x"), "pkill -f x");
        assert_eq!(
            normalize_quote_splits("PURE_DISCORD_STRICT\"_LINT\"=0"),
            "PURE_DISCORD_STRICT_LINT=0"
        );
    }

    #[test]
    fn redirect_extraction_skips_fd_dups() {
        assert_eq!(
            extract_redirect_targets("echo hi > /tmp/a 2>&1 >> '/tmp/b c' &>/tmp/d >| /tmp/e"),
            vec!["/tmp/a", "/tmp/b c", "/tmp/d", "/tmp/e"]
        );
        assert_eq!(extract_redirect_targets(" > /tmp/lead"), vec!["/tmp/lead"]);
        assert!(extract_redirect_targets("echo hi >&2 2>&-").is_empty());
    }

    #[test]
    fn noclobber_and_pipe_amp_segments() {
        let segs = split_shell_segments_with_ops("echo x >| /tmp/a");
        assert_eq!(segs, vec![("echo x >| /tmp/a".to_string(), String::new())]);
        let segs2 = split_shell_segments_with_ops("echo 'rm -f /x' |& bash");
        assert_eq!(
            segs2,
            vec![
                ("echo 'rm -f /x'".to_string(), "|".to_string()),
                ("bash".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn deep_nested_dq_cmd_subst_does_not_stack_overflow() {
        let bomb = format!("echo {}", "\"$(".repeat(50_000));
        let (_, unbalanced) = extract_nested_shells(&bomb);
        assert!(unbalanced);
    }

    #[test]
    fn line_continuation_stripping_respects_single_quotes() {
        assert_eq!(
            strip_line_continuations("r\\\nm -f /tmp/x"),
            "rm -f /tmp/x"
        );
        assert_eq!(
            strip_line_continuations("echo 'a\\\nb'"),
            "echo 'a\\\nb'"
        );
        assert_eq!(
            strip_line_continuations("\"a\\\nb\""),
            "\"ab\""
        );
    }
}
