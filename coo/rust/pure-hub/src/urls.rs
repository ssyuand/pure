//! Zero-dependency regex-free URL extraction and tmux clipboard helpers.

use crate::{FZF_THEME, run_cmd, run_cmd_stdin, self_exe_path, sh_quote, strip_ansi, toast_msg};
use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn is_url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
                | b'-'
        )
}

fn find_prefixed_urls(text: &str, prefixes: &[&str]) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let mut matched_len = 0;
        for p in prefixes {
            if bytes[i..].starts_with(p.as_bytes()) {
                matched_len = p.len();
                break;
            }
        }
        if matched_len > 0 {
            let start = i;
            i += matched_len;
            while i < bytes.len() && is_url_char(bytes[i]) {
                i += 1;
            }
            if i > start + matched_len {
                found.push(text[start..i].to_string());
            }
            continue;
        }
        i += 1;
    }
    found
}

fn clean_url(mut u: &str) -> &str {
    while !u.is_empty() {
        let last = u.as_bytes()[u.len() - 1];
        if matches!(
            last,
            b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'' | b'"' | b'`' | b'~' | b'>'
        ) {
            u = &u[..u.len() - 1];
            continue;
        }
        if last == b')' && u.bytes().filter(|&b| b == b')').count() > u.bytes().filter(|&b| b == b'(').count() {
            u = &u[..u.len() - 1];
            continue;
        }
        if last == b']' && u.bytes().filter(|&b| b == b']').count() > u.bytes().filter(|&b| b == b'[').count() {
            u = &u[..u.len() - 1];
            continue;
        }
        if last == b'}' && u.bytes().filter(|&b| b == b'}').count() > u.bytes().filter(|&b| b == b'{').count() {
            u = &u[..u.len() - 1];
            continue;
        }
        break;
    }
    u
}

fn valid_ipv4(host: &str) -> bool {
    let mut parts = host.split('.');
    let mut count = 0;
    for p in parts.by_ref() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn valid_http(u: &str) -> bool {
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .unwrap_or("");
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.is_empty() {
        return false;
    }
    let host_port = auth.rsplit('@').next().unwrap_or(auth);
    let (host, port_ok) = if let Some((h, p)) = host_port.rsplit_once(':') {
        (h, !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    } else {
        (host_port, true)
    };
    if !port_ok || host.is_empty() {
        return false;
    }
    if host == "localhost" || valid_ipv4(host) {
        return true;
    }
    let mut dots = host.split('.');
    let first = dots.next().unwrap_or("");
    let rest_ok = dots.any(|seg| !seg.is_empty());
    !first.is_empty() && rest_ok
}

pub fn extract_urls(raw: &str) -> Vec<String> {
    let text = strip_ansi(raw);
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for raw_u in find_prefixed_urls(&text, &["https://", "http://"]).into_iter().rev() {
        let u = clean_url(&raw_u);
        if !u.is_empty() && valid_http(u) && seen.insert(u.to_string()) {
            out.push(u.to_string());
        }
    }
    for raw_u in find_prefixed_urls(&text, &["file:///"]).into_iter().rev() {
        let u = clean_url(&raw_u);
        if u.len() > 8 && seen.insert(u.to_string()) {
            out.push(u.to_string());
        }
    }
    out
}

pub fn cmd_extract_urls_stdin() {
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    for u in extract_urls(&raw) {
        println!("{u}");
    }
}

pub fn build_tmux_args(sock: &str) -> Vec<String> {
    if !sock.is_empty() && !sock.starts_with("#{") {
        let flag = if sock.contains('/') { "-S" } else { "-L" };
        vec!["env", "-u", "TMUX", "tmux", flag, sock]
            .into_iter()
            .map(String::from)
            .collect()
    } else {
        vec!["tmux".to_string()]
    }
}

fn tmux_exec(sock: &str, args: &[&str]) -> (i32, String) {
    let base = build_tmux_args(sock);
    let mut full: Vec<&str> = base.iter().skip(1).map(String::as_str).collect();
    full.extend_from_slice(args);
    let (rc, out, _) = run_cmd(&base[0], &full);
    (rc, out)
}

fn tmux_exec_stdin(sock: &str, args: &[&str], input: &[u8]) -> i32 {
    let base = build_tmux_args(sock);
    let mut full: Vec<&str> = base.iter().skip(1).map(String::as_str).collect();
    full.extend_from_slice(args);
    let (rc, _) = run_cmd_stdin(&base[0], &full, input);
    rc
}

pub fn copy_url_to_clipboard(url: &str, client_tty: &str, sock: &str) -> bool {
    if url.is_empty() {
        return false;
    }
    let bytes = url.as_bytes();
    let ok = if !client_tty.is_empty() {
        tmux_exec_stdin(sock, &["load-buffer", "-w", "-t", client_tty, "-"], bytes) == 0
            || tmux_exec_stdin(sock, &["load-buffer", "-w", "-"], bytes) == 0
            || tmux_exec_stdin(sock, &["load-buffer", "-"], bytes) == 0
    } else {
        tmux_exec_stdin(sock, &["load-buffer", "-w", "-"], bytes) == 0
            || tmux_exec_stdin(sock, &["load-buffer", "-"], bytes) == 0
    };
    let short_raw = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let short_url = if short_raw.chars().count() > 46 {
        let mut s: String = short_raw.chars().take(45).collect();
        s.push('…');
        s
    } else {
        short_raw.to_string()
    };
    if !sock.is_empty() && !sock.starts_with("#{") {
        let msg = format!("✦ Copied URL: {short_url}");
        let _ = tmux_exec(sock, &["display-message", "-d", "3200", &msg]);
    }
    toast_msg(&format!("✦ Copied URL: {short_url}"), 3200, "done");
    ok
}

pub fn cmd_urls_copy_latest(args: &[String]) {
    let mut sock = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-L" | "-S" | "--socket" if i + 1 < args.len() => {
                sock = args[i + 1].clone();
                i += 2;
            }
            s if s.starts_with("--socket=") => {
                sock = s["--socket=".len()..].to_string();
                i += 1;
            }
            _ => break,
        }
    }
    let mut pane_id = args.get(i).cloned().unwrap_or_default();
    let mut client_tty = args.get(i + 1).cloned().unwrap_or_default();
    if sock.is_empty()
        && let Some(s) = args.get(i + 2)
    {
        sock = s.clone();
    }
    if pane_id.is_empty() || pane_id.starts_with("#{") {
        pane_id = tmux_exec(&sock, &["display-message", "-p", "#{pane_id}"])
            .1
            .trim()
            .to_string();
    }
    if client_tty.is_empty() || client_tty.starts_with("#{") {
        client_tty = tmux_exec(&sock, &["display-message", "-p", "#{client_tty}"])
            .1
            .trim()
            .to_string();
    }
    if pane_id.is_empty() {
        return;
    }
    let (_, cap) = tmux_exec(&sock, &["capture-pane", "-J", "-p", "-t", &pane_id, "-S", "-2000"]);
    let urls = extract_urls(&cap);
    let Some(first) = urls.first() else {
        if !sock.is_empty() && !sock.starts_with("#{") {
            let _ = tmux_exec(&sock, &["display-message", "-d", "2200", "✦ No URL found in pane"]);
        }
        toast_msg("✦ No URL found in pane", 2200, "info");
        return;
    };
    copy_url_to_clipboard(first, &client_tty, &sock);
}

fn run_fzf_url_picker(input: &[u8]) -> Option<String> {
    let mut cmd = Command::new("fzf");
    cmd.args(FZF_THEME)
        .args([
            "--margin=0,0",
            "--padding=1,2",
            "--no-input",
            "--wrap",
            "--wrap-sign=",
            "--bind=j:down,k:up,l:accept,right:accept,h:abort,left:abort,q:abort,alt-u:abort,alt-U:abort,g:first,G:last",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(input);
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if chosen.is_empty() { None } else { Some(chosen) }
}

pub fn cmd_urls_pick(url_file: &str, client_tty: &str) {
    let path = Path::new(url_file);
    let data = fs::read(path).unwrap_or_default();
    let _ = fs::remove_file(path);
    if data.is_empty() {
        return;
    }
    if let Some(chosen) = run_fzf_url_picker(&data) {
        copy_url_to_clipboard(&chosen, client_tty, "");
    }
}

pub fn cmd_urls_open(pane_id_arg: &str, client_tty_arg: &str) {
    let pane_id = if pane_id_arg.is_empty() || pane_id_arg.starts_with("#{") {
        run_cmd("tmux", &["display-message", "-p", "#{pane_id}"]).1.trim().to_string()
    } else {
        pane_id_arg.to_string()
    };
    let client_tty = if client_tty_arg.is_empty() || client_tty_arg.starts_with("#{") {
        run_cmd("tmux", &["display-message", "-p", "#{client_tty}"]).1.trim().to_string()
    } else {
        client_tty_arg.to_string()
    };
    if pane_id.is_empty() {
        return;
    }
    let (_, cap, _) = run_cmd("tmux", &["capture-pane", "-J", "-p", "-t", &pane_id, "-S", "-2000"]);
    let urls = extract_urls(&cap);
    if urls.is_empty() {
        toast_msg("✦ No URL found in pane", 2200, "info");
        return;
    }
    let tmp_path = env::temp_dir().join(format!(
        "tmux-urls-{}-{}.txt",
        std::process::id(),
        crate::time::now_ns()
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    if let Ok(mut f) = opts.open(&tmp_path) {
        #[cfg(unix)]
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        let _ = f.write_all(format!("{}\n", urls.join("\n")).as_bytes());
    } else {
        return;
    }
    let self_bin = self_exe_path().to_string_lossy().into_owned();
    let pop_cmd = format!(
        "{} --urls-pick {} {}",
        sh_quote(&self_bin),
        sh_quote(&tmp_path.to_string_lossy()),
        sh_quote(&client_tty)
    );
    let rc = if !client_tty.is_empty() {
        run_cmd(
            "tmux",
            &[
                "display-popup",
                "-c",
                &client_tty,
                "-E",
                "-w",
                "82%",
                "-h",
                "55%",
                "-T",
                " ✦ Copy URL (Enter copy · Alt+u close) ",
                &pop_cmd,
            ],
        )
        .0
    } else {
        run_cmd(
            "tmux",
            &[
                "display-popup",
                "-E",
                "-w",
                "82%",
                "-h",
                "55%",
                "-T",
                " ✦ Copy URL (Enter copy · Alt+u close) ",
                &pop_cmd,
            ],
        )
        .0
    };
    if rc != 0 {
        let _ = fs::remove_file(&tmp_path);
    }
}

pub fn cmd_urls(pane_id_arg: &str, client_tty_arg: &str) {
    let pane_id = if pane_id_arg.is_empty() || pane_id_arg.starts_with("#{") {
        run_cmd("tmux", &["display-message", "-p", "#{pane_id}"]).1.trim().to_string()
    } else {
        pane_id_arg.to_string()
    };
    let client_tty = if client_tty_arg.is_empty() || client_tty_arg.starts_with("#{") {
        run_cmd("tmux", &["display-message", "-p", "#{client_tty}"]).1.trim().to_string()
    } else {
        client_tty_arg.to_string()
    };
    if pane_id.is_empty() {
        return;
    }
    let (_, cap, _) = run_cmd("tmux", &["capture-pane", "-J", "-p", "-t", &pane_id, "-S", "-2000"]);
    let urls = extract_urls(&cap);
    if urls.is_empty() {
        toast_msg("✦ No URL found in pane", 2200, "info");
        return;
    }
    let payload = format!("{}\n", urls.join("\n"));
    if let Some(chosen) = run_fzf_url_picker(payload.as_bytes()) {
        copy_url_to_clipboard(&chosen, &client_tty, "");
    }
}
