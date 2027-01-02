//! In-process `pure-discord send` / `chief-discord.py send` extractor and `pure-reply-lint` checker.

use crate::pre_tool_guard::paths::{
    SafeReadError, basename, norm_path, read_regular_file_bounded, resolve_fs_path,
};
use crate::pre_tool_guard::shell::{
    is_python_cmd, is_shell_exec_short_flag, shlex_split, strip_cmd_wrappers,
    strip_cmd_wrappers_ex, strip_line_continuations, strip_shell_redirections,
};
use pure_reply_lint::{
    BannedTerm, BannedTermsSource, lint_text_with_banned, parse_banned_terms_json,
    resolve_banned_terms_source_checked,
};

const MAX_STDIN_REDIRECT_BYTES: usize = 65_536;
const MAX_BANNED_TERMS_BYTES: usize = 1_048_576;

const VALUE_FLAGS: &[&str] = &[
    "--reply-to",
    "--react",
    "--file",
    "--button",
    "--select",
    "--select-json",
    "--modal-json",
    "--modal-file",
    "--components-json",
    "--components-file",
    "--channel",
    "--mood",
    "--thread",
    "--color",
    "--title",
    "--image",
];

const PYTHON_VALUE_FLAGS: &[&str] = &["-W", "-X", "--check-hash-based-pycs"];

/// Splits a single shell line into `(statement, trailing_op)` pairs, respecting single, ANSI-C
/// `$'...'`, double quotes, comments, noclobber `>|`, and bash `|&`.
pub fn split_line_stmts_with_ops(line: &str) -> Vec<(String, String)> {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut stmts: Vec<(String, String)> = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = line[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            cur.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = line[i + 1..].chars().next().expect("valid utf8");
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
                let nc = line[i + 1..].chars().next().expect("valid utf8");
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
            let nc = line[i + 1..].chars().next().expect("valid utf8");
            cur.push(nc);
            i += 1 + nc.len_utf8();
            continue;
        }
        if ch == '#' {
            let at_word_start = cur
                .chars()
                .next_back()
                .is_none_or(|prev| prev.is_whitespace() || matches!(prev, ';' | '&' | '|'));
            if at_word_start {
                break;
            }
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
        if ch == ';' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                stmts.push((trimmed.to_string(), ";".to_string()));
            }
            cur.clear();
            i += 1;
            continue;
        }
        if ch == '|' {
            // Do not split noclobber `>|`.
            if cur.as_bytes().last() == Some(&b'>') {
                cur.push('|');
                i += 1;
                continue;
            }
            let (op, advance) = if i + 1 < n && bytes[i + 1] == b'&' {
                ("|", 2)
            } else if i + 1 < n && bytes[i + 1] == b'|' {
                ("||", 2)
            } else {
                ("|", 1)
            };
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                stmts.push((trimmed.to_string(), op.to_string()));
            }
            cur.clear();
            i += advance;
            continue;
        }
        if ch == '&' {
            // Preserve redirections `&>`, `&>>`, `>&`, `<&`.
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
            let op = &line[i..i + op_len];
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                stmts.push((trimmed.to_string(), op.to_string()));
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
        stmts.push((tail.to_string(), String::new()));
    }
    stmts
}

/// Parses a full POSIX heredoc delimiter word after `<<` / `<<-` + optional spaces/tabs,
/// unquoting `\x`, `'...'`, and `"..."` segments (`<<\EOF`, `<<-\EOF`, `<<E\OF`, `<<'E'OF`).
fn match_heredoc_token(stmt: &str, start: usize) -> Option<(String, bool, usize)> {
    let bytes = stmt.as_bytes();
    let n = bytes.len();
    if start + 2 > n || &bytes[start..start + 2] != b"<<" {
        return None;
    }
    let mut pos = start + 2;
    let strip_tabs = if pos < n && bytes[pos] == b'-' {
        pos += 1;
        true
    } else {
        false
    };
    while pos < n && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= n {
        return None;
    }

    let mut delim = String::new();
    while pos < n {
        let b = bytes[pos];
        if b == b'\\' {
            if pos + 1 >= n {
                break;
            }
            let nc = stmt[pos + 1..].chars().next()?;
            delim.push(nc);
            pos += 1 + nc.len_utf8();
            continue;
        }
        if b == b'\'' {
            pos += 1;
            let rel = stmt[pos..].find('\'')?;
            delim.push_str(&stmt[pos..pos + rel]);
            pos += rel + 1;
            continue;
        }
        if b == b'"' {
            pos += 1;
            let mut closed = false;
            while pos < n {
                if bytes[pos] == b'\\' && pos + 1 < n {
                    let nc = stmt[pos + 1..].chars().next()?;
                    if nc == '"' || nc == '\\' {
                        delim.push(nc);
                    } else {
                        delim.push('\\');
                        delim.push(nc);
                    }
                    pos += 1 + nc.len_utf8();
                    continue;
                }
                if bytes[pos] == b'"' {
                    pos += 1;
                    closed = true;
                    break;
                }
                let ch = stmt[pos..].chars().next()?;
                delim.push(ch);
                pos += ch.len_utf8();
            }
            if !closed {
                return None;
            }
            continue;
        }
        let ch = stmt[pos..].chars().next()?;
        if ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '<' | '>' | '(' | ')') {
            break;
        }
        delim.push(ch);
        pos += ch.len_utf8();
    }

    if delim.is_empty() {
        None
    } else {
        Some((delim, strip_tabs, pos))
    }
}

/// Extracts unquoted heredoc redirects `(delim, strip_tabs)` and returns statement without them,
/// tracking single, ANSI-C `$'...'`, and double quotes.
pub fn scan_heredocs_and_strip(stmt: &str) -> (Vec<(String, bool)>, String) {
    let bytes = stmt.as_bytes();
    let n = bytes.len();
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let mut out = String::with_capacity(n);
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = stmt[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = stmt[i + 1..].chars().next().expect("valid utf8");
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
                let nc = stmt[i + 1..].chars().next().expect("valid utf8");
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
            let nc = stmt[i + 1..].chars().next().expect("valid utf8");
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
        if ch == '<' && i + 1 < n && bytes[i + 1] == b'<' {
            // Ignore here-strings (`<<<`).
            if i + 2 < n && bytes[i + 2] == b'<' {
                out.push_str("<<<");
                i += 3;
                continue;
            }
            if let Some((delim, strip_tabs, end_idx)) = match_heredoc_token(stmt, i) {
                heredocs.push((delim, strip_tabs));
                out.push(' ');
                i = end_idx;
                continue;
            }
        }
        out.push(ch);
        i += clen;
    }

    (heredocs, out)
}

fn strip_single_quoted_spans(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\'' {
            let mut buf = String::new();
            let mut closed = false;
            for ic in chars.by_ref() {
                if ic == '\'' {
                    closed = true;
                    break;
                }
                buf.push(ic);
            }
            if !closed {
                out.push('\'');
                out.push_str(&buf);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parses one shell statement (with heredocs & redirects stripped) into
/// `(is_send_stdin, is_cat, positional_msg_or_none)`.
pub fn parse_pure_discord_send_stmt(stmt: &str) -> (bool, bool, Option<String>) {
    let Some(raw_tokens) = shlex_split(stmt) else {
        return (false, false, None);
    };
    let mut tokens = strip_cmd_wrappers(&raw_tokens);
    if tokens.is_empty() {
        return (false, false, None);
    }
    let mut bin_base = basename(&tokens[0]).to_string();
    if bin_base == "cat" {
        return (false, true, None);
    }
    if is_python_cmd(&bin_base) {
        let mut pi = 1usize;
        while pi < tokens.len() {
            let tok = tokens[pi].as_str();
            if tok == "--" {
                pi += 1;
                break;
            }
            if tok == "-" {
                return (false, false, None);
            }
            if !tok.starts_with('-') {
                break;
            }
            if tok == "-c" || tok == "-m" {
                return (false, false, None);
            }
            if PYTHON_VALUE_FLAGS.contains(&tok) {
                pi += 2;
                continue;
            }
            if !tok.starts_with("--") && tok.len() > 2 {
                let mut consumed_next = false;
                let bytes = tok.as_bytes();
                for pos in 1..bytes.len() {
                    let ch = bytes[pos];
                    if ch == b'c' || ch == b'm' {
                        return (false, false, None);
                    }
                    if ch == b'W' || ch == b'X' {
                        consumed_next = pos == bytes.len() - 1;
                        break;
                    }
                }
                pi += if consumed_next { 2 } else { 1 };
                continue;
            }
            pi += 1;
        }
        if pi < tokens.len() {
            let script_base = basename(&tokens[pi]);
            if script_base == "chief-discord" || script_base == "chief-discord.py" {
                bin_base = script_base.to_string();
                tokens = tokens[pi..].to_vec();
            }
        }
    }

    if !matches!(
        bin_base.as_str(),
        "pure-discord" | "chief-discord" | "chief-discord.py"
    ) {
        return (false, false, None);
    }
    if tokens.len() < 2 || tokens[1] != "send" {
        return (false, false, None);
    }

    let mut i = 2usize;
    let mut has_stdin = false;
    let mut positionals: Vec<String> = Vec::new();
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--" {
            positionals.extend(tokens[i + 1..].iter().cloned());
            break;
        }
        if matches!(t, "--dry-run" | "--help" | "-h") {
            return (false, false, None);
        }
        if t == "--stdin" {
            has_stdin = true;
            i += 1;
            continue;
        }
        if VALUE_FLAGS.contains(&t) {
            i += 2;
            continue;
        }
        if VALUE_FLAGS
            .iter()
            .any(|f| t.len() > f.len() && t.starts_with(f) && t.as_bytes()[f.len()] == b'=')
        {
            i += 1;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        positionals.push(tokens[i].clone());
        i += 1;
    }

    if has_stdin {
        return (true, false, None);
    }
    if positionals.is_empty() {
        return (false, false, None);
    }
    // Skip dynamic positional substitutions (single-quoted markdown backticks remain linted).
    let unquoted = strip_single_quoted_spans(stmt);
    if unquoted.contains("$(") || unquoted.contains('`') {
        return (false, false, None);
    }
    (false, false, Some(positionals.join(" ")))
}

fn extract_echo_or_printf_text(stmt: &str) -> Option<String> {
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
        if tokens.len() > 2 {
            return Some(format!("{fmt} {}", tokens[2..].join(" ")));
        }
        return Some(fmt);
    }
    None
}

/// Quote-aware search for unquoted `<<< <word>` (skips `'...'`, `"..."`, `$'...'`).
fn search_herestring(stmt: &str) -> Option<String> {
    let bytes = stmt.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = stmt[i..].chars().next()?;
        let clen = ch.len_utf8();
        if in_ansi_sq {
            if ch == '\\' && i + 1 < n {
                i += 1 + stmt[i + 1..].chars().next().map_or(1, char::len_utf8);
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
                i += 1 + stmt[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if ch == '"' {
                in_dq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            i += 1 + stmt[i + 1..].chars().next().map_or(1, char::len_utf8);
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
        if stmt[i..].starts_with("<<<") {
            let mut pos = i + 3;
            while pos < n && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos >= n {
                return None;
            }
            if stmt[pos..].starts_with("$'") {
                pos += 2;
                let mut buf = String::new();
                while pos < n {
                    if bytes[pos] == b'\\' && pos + 1 < n {
                        let esc = stmt[pos + 1..].chars().next()?;
                        match esc {
                            'n' => buf.push('\n'),
                            't' => buf.push('\t'),
                            other => buf.push(other),
                        }
                        pos += 1 + esc.len_utf8();
                        continue;
                    }
                    if bytes[pos] == b'\'' {
                        return Some(buf);
                    }
                    let c = stmt[pos..].chars().next()?;
                    buf.push(c);
                    pos += c.len_utf8();
                }
                return Some(buf);
            }
            if bytes[pos] == b'\'' {
                if let Some(rel) = stmt[pos + 1..].find('\'') {
                    return Some(stmt[pos + 1..pos + 1 + rel].to_string());
                }
            } else if bytes[pos] == b'"' {
                pos += 1;
                let mut buf = String::new();
                while pos < n {
                    if bytes[pos] == b'\\'
                        && pos + 1 < n
                        && matches!(bytes[pos + 1], b'"' | b'\\' | b'$' | b'`')
                    {
                        buf.push(bytes[pos + 1] as char);
                        pos += 2;
                        continue;
                    }
                    if bytes[pos] == b'"' {
                        return Some(buf);
                    }
                    let c = stmt[pos..].chars().next()?;
                    buf.push(c);
                    pos += c.len_utf8();
                }
                return None;
            } else {
                let mut end = pos;
                while end < n {
                    let c = stmt[end..].chars().next()?;
                    if c.is_whitespace() || matches!(c, ';' | '&' | '|') {
                        break;
                    }
                    end += c.len_utf8();
                }
                if end > pos {
                    return Some(stmt[pos..end].to_string());
                }
            }
        }
        i += clen;
    }
    None
}

/// Quote-aware search for unquoted `< <file>` stdin redirect (skips `'...'`, `"..."`, `$'...'`,
/// `<<`, `<<<`, `<&`, and `<(` process substitution).
fn search_stdin_file(stmt: &str) -> Option<String> {
    let bytes = stmt.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < n {
        let ch = stmt[i..].chars().next()?;
        let clen = ch.len_utf8();
        if in_ansi_sq {
            if ch == '\\' && i + 1 < n {
                i += 1 + stmt[i + 1..].chars().next().map_or(1, char::len_utf8);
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
                i += 1 + stmt[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if ch == '"' {
                in_dq = false;
            }
            i += clen;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            i += 1 + stmt[i + 1..].chars().next().map_or(1, char::len_utf8);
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
        if ch == '<' && (i == 0 || bytes[i - 1] != b'<') {
            let mut pos = i + 1;
            while pos < n && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos < n && !matches!(bytes[pos], b'<' | b'&' | b'(') {
                if bytes[pos] == b'\'' {
                    if let Some(rel) = stmt[pos + 1..].find('\'')
                        && rel >= 1
                    {
                        return Some(stmt[pos + 1..pos + 1 + rel].to_string());
                    }
                } else if bytes[pos] == b'"' {
                    if let Some(rel) = stmt[pos + 1..].find('"')
                        && rel >= 1
                    {
                        return Some(stmt[pos + 1..pos + 1 + rel].to_string());
                    }
                } else {
                    let mut end = pos;
                    while end < n {
                        let c = stmt[end..].chars().next()?;
                        if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>') {
                            break;
                        }
                        end += c.len_utf8();
                    }
                    if end > pos {
                        return Some(stmt[pos..end].to_string());
                    }
                }
            }
        }
        i += clen;
    }
    None
}

struct ParsedLineStmt {
    raw: String,
    stripped_clean: String,
    op: String,
    heredocs: Vec<(String, bool)>,
    is_stdin: bool,
    is_cat: bool,
    pos_msg: Option<String>,
}

/// Extracts all lintable `pure-discord send` / `chief-discord.py send` payloads from a command,
/// including nested `sh`/`bash`/`zsh`/`dash` `-c`, `eval`, and `env -S` invocations (bounded depth).
pub fn extract_pure_discord_send_texts(cmd: &str, cwd: &str) -> Vec<String> {
    extract_pure_discord_send_texts_depth(cmd, cwd, 0)
}

fn line_has_unquoted_trailing_backslash(line: &str) -> bool {
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        if in_ansi_sq {
            if b == b'\\' && i + 1 < n {
                i += 1 + line[i + 1..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == b'\'' {
                in_ansi_sq = false;
            }
            i += line[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += line[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'\\' {
            if i + 1 == n {
                return true;
            }
            i += 1 + line[i + 1..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if !in_dq && b == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
            in_ansi_sq = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        i += line[i..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn strip_unquoted_single_backslashes(s: &str) -> String {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut in_sq = false;
    let mut in_ansi_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;
    while i < n {
        let ch = s[i..].chars().next().expect("valid utf8");
        let clen = ch.len_utf8();
        if in_ansi_sq {
            out.push(ch);
            if ch == '\\' && i + 1 < n {
                let nc = s[i + 1..].chars().next().expect("valid utf8");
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
                let nc = s[i + 1..].chars().next().expect("valid utf8");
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
            let nc = s[i + 1..].chars().next().expect("valid utf8");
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
        out.push(ch);
        i += clen;
    }
    out
}

/// Fast pre-check for `pure-discord send` / `chief-discord send` that preserves a zero-allocation
/// early exit for plain commands while catching `\<newline>`, `\x`, and quote-split obfuscation (R2 P1-2).
fn may_contain_discord_send(cmd: &str) -> bool {
    if (cmd.contains("pure-discord") || cmd.contains("chief-discord")) && cmd.contains("send") {
        return true;
    }
    if !cmd.contains(['\\', '\'', '"']) {
        return false;
    }
    let no_cont = strip_line_continuations(cmd);
    let unescaped = strip_unquoted_single_backslashes(&no_cont);
    let flat: String = unescaped
        .chars()
        .filter(|&c| c != '\'' && c != '"')
        .collect();
    (flat.contains("pure-discord") || flat.contains("chief-discord")) && flat.contains("send")
}

fn extract_pure_discord_send_texts_depth(cmd: &str, cwd: &str, depth: usize) -> Vec<String> {
    if depth > 2 {
        return Vec::new();
    }
    if !may_contain_discord_send(cmd) {
        return Vec::new();
    }
    let mut messages: Vec<String> = Vec::new();
    let mut cur_cwd = cwd.to_string();
    let lines: Vec<&str> = cmd.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        // Join POSIX `\<newline>` command-line continuations without touching heredoc bodies.
        let mut line_owned = lines[idx].to_string();
        idx += 1;
        while idx < lines.len() && line_has_unquoted_trailing_backslash(&line_owned) {
            line_owned.pop();
            line_owned.push_str(lines[idx]);
            idx += 1;
        }
        let stmts = split_line_stmts_with_ops(&line_owned);
        if stmts.is_empty() {
            continue;
        }
        let mut parsed_stmts: Vec<ParsedLineStmt> = Vec::with_capacity(stmts.len());
        for (stmt_raw, op) in stmts {
            let (heredocs, stripped_hd) = scan_heredocs_and_strip(&stmt_raw);
            let stripped_clean = strip_shell_redirections(&stripped_hd);
            let (is_stdin, is_cat, pos_msg) = parse_pure_discord_send_stmt(&stripped_clean);
            parsed_stmts.push(ParsedLineStmt {
                raw: stmt_raw,
                stripped_clean,
                op,
                heredocs,
                is_stdin,
                is_cat,
                pos_msg,
            });
        }

        let mut pending: Vec<(String, bool, bool)> = Vec::new();
        for s_idx in 0..parsed_stmts.len() {
            // Track `cd`/`pushd` and inspect nested `sh -c`/`bash -c`/`eval`/`env -S` payloads (P1-4).
            if let Some(raw_tokens) = shlex_split(&parsed_stmts[s_idx].stripped_clean) {
                let (tokens, _, next_cwd, extra_cmds) = strip_cmd_wrappers_ex(&raw_tokens, &cur_cwd);
                cur_cwd = next_cwd;
                for ec in &extra_cmds {
                    messages.extend(extract_pure_discord_send_texts_depth(
                        ec,
                        &cur_cwd,
                        depth + 1,
                    ));
                }
                if let Some(first) = tokens.first() {
                    let verb = basename(first);
                    let args = &tokens[1..];
                    if verb == "cd" || verb == "pushd" {
                        if let Some(dest) = args.iter().find(|a| *a != "--" && !a.starts_with('-'))
                        {
                            cur_cwd = norm_path(dest, &cur_cwd);
                        }
                    } else if matches!(verb, "sh" | "bash" | "dash" | "zsh") {
                        for (a_idx, tok) in args.iter().enumerate() {
                            if is_shell_exec_short_flag(tok) && a_idx + 1 < args.len() {
                                messages.extend(extract_pure_discord_send_texts_depth(
                                    &args[a_idx + 1],
                                    &cur_cwd,
                                    depth + 1,
                                ));
                            }
                        }
                    } else if verb == "eval" {
                        let start = usize::from(args.first().is_some_and(|a| a == "--"));
                        if start < args.len() {
                            let joined = args[start..].join(" ");
                            messages.extend(extract_pure_discord_send_texts_depth(
                                &joined,
                                &cur_cwd,
                                depth + 1,
                            ));
                        }
                    }
                }
            }

            let next_is_send_stdin = parsed_stmts[s_idx].op == "|"
                && s_idx + 1 < parsed_stmts.len()
                && parsed_stmts[s_idx + 1].is_stdin;
            let is_stdin = parsed_stmts[s_idx].is_stdin;
            let is_cat = parsed_stmts[s_idx].is_cat;
            let pipe_to_send = is_cat && next_is_send_stdin;

            if next_is_send_stdin
                && !is_cat
                && let Some(piped_txt) = extract_echo_or_printf_text(&parsed_stmts[s_idx].raw)
                && !piped_txt.trim().is_empty()
            {
                messages.push(piped_txt);
            }
            let capture_hd = is_stdin || pipe_to_send;
            for (delim, strip_tabs) in &parsed_stmts[s_idx].heredocs {
                pending.push((delim.clone(), *strip_tabs, capture_hd));
            }
            if is_stdin && parsed_stmts[s_idx].heredocs.is_empty() {
                if let Some(hs_txt) = search_herestring(&parsed_stmts[s_idx].raw) {
                    if !hs_txt.trim().is_empty() {
                        messages.push(hs_txt);
                    }
                } else if let Some(fpath_raw) = search_stdin_file(&parsed_stmts[s_idx].raw)
                    && !fpath_raw.is_empty()
                    && !fpath_raw.contains("$(")
                    && !fpath_raw.contains('$')
                {
                    let fpath = resolve_fs_path(&fpath_raw, &cur_cwd);
                    // Why: `O_NONBLOCK` + `fstat` + `take(65_537)` avoids FIFO/device hangs and procfs OOM (P0-4).
                    if let Ok(bytes) = read_regular_file_bounded(&fpath, MAX_STDIN_REDIRECT_BYTES) {
                        let body = String::from_utf8_lossy(&bytes).into_owned();
                        if !body.trim().is_empty() {
                            messages.push(body);
                        }
                    }
                }
            }
            if let Some(ref pos_msg) = parsed_stmts[s_idx].pos_msg {
                messages.push(pos_msg.clone());
            }
        }

        for (delim, strip_tabs, capture_hd) in pending {
            let mut body_lines: Vec<&str> = Vec::new();
            while idx < lines.len() {
                let bl = lines[idx];
                idx += 1;
                let cmp_line = if strip_tabs {
                    bl.trim_start_matches('\t')
                } else {
                    bl
                };
                if cmp_line == delim {
                    break;
                }
                body_lines.push(if strip_tabs { cmp_line } else { bl });
            }
            if capture_hd {
                let body = body_lines.join("\n");
                if !body.trim().is_empty() {
                    messages.push(body);
                }
            }
        }
    }

    messages
}

fn load_banned_terms_safe() -> Result<Vec<BannedTerm>, String> {
    let Some(src) = resolve_banned_terms_source_checked()? else {
        return Ok(Vec::new());
    };
    let (path, required) = match src {
        BannedTermsSource::Explicit(p) => (p, true),
        BannedTermsSource::Default(p) => (p, false),
    };
    let bytes = match read_regular_file_bounded(&path, MAX_BANNED_TERMS_BYTES) {
        Ok(b) => b,
        Err(SafeReadError::NotFound(_)) if !required => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read banned-terms {}: {err}", path.display())),
    };
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("invalid UTF-8 in banned-terms {}: {err}", path.display()))?;
    if raw.trim().is_empty() {
        return Err(format!("banned-terms {} is empty", path.display()));
    }
    parse_banned_terms_json(&raw)
        .map_err(|err| format!("invalid banned-terms {}: {err}", path.display()))
}

fn first_line_truncated(s: &str, max_chars: usize) -> String {
    let first = s.trim().lines().next().unwrap_or("");
    first.chars().take(max_chars).collect()
}

/// Evaluates extracted `pure-discord send` payloads in-process using `pure-reply-lint`.
///
/// When `banned_override` is `None`, loads banned terms via `O_NONBLOCK` + `fstat` + 1 MiB cap
/// (failing closed on malformed/empty/FIFO/device/oversized/missing explicit `PURE_BANNED_TERMS_FILE`).
pub fn check_pure_discord_send_with_banned(
    cmd: &str,
    cwd: &str,
    banned_override: Option<&[BannedTerm]>,
) -> Option<String> {
    let messages = extract_pure_discord_send_texts(cmd, cwd);
    if messages.is_empty() {
        return None;
    }

    let loaded_owned: Vec<BannedTerm>;
    let banned: &[BannedTerm] = match banned_override {
        Some(slice) => slice,
        None => match load_banned_terms_safe() {
            Ok(b) => {
                loaded_owned = b;
                &loaded_owned
            }
            Err(err) => {
                let detail = first_line_truncated(&err, 240);
                return Some(format!(
                    "reply-lint failed closed (rc=2) for Discord send: {detail} | fix=check reply-lint config/binary"
                ));
            }
        },
    };

    for msg in &messages {
        let mut with_nl = String::with_capacity(msg.len() + 1);
        with_nl.push_str(msg);
        with_nl.push('\n');
        let hits = lint_text_with_banned(&with_nl, "-", banned);
        if let Some(first_hit) = hits.first() {
            let mut detail = first_line_truncated(first_hit, 240);
            if detail.is_empty() {
                detail = "reply-lint violation".to_string();
            }
            if !detail.contains("fix=") {
                detail.push_str(" | fix=revise outbound message to satisfy reply-lint");
            }
            return Some(format!("reply-lint blocked Discord send: {detail}"));
        }
    }

    None
}

pub fn check_pure_discord_send(cmd: &str, cwd: &str) -> Option<String> {
    check_pure_discord_send_with_banned(cmd, cwd, None)
}
