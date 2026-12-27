//! Zero-dependency YouTube video/Shorts reader with explicit source attribution (`yt-read.py` parity).

pub use pure_common::json;

use json::{JsonValue, to_json_compact, to_json_pretty};
use pure_fsm::redact_secrets;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub const DEFAULT_LANGS: [&str; 4] = ["en", "zh-Hant", "zh-Hans", "zh"];
pub const DEFAULT_MAX_FRAMES: usize = 6;
pub const DEFAULT_STT_MODEL: &str = "base";
pub const MAX_FILESIZE: &str = "25M";
pub const MAX_TRANSCRIPT_CHARS: usize = 12_000;
pub const MAX_DESCRIPTION_CHARS: usize = 4_000;
pub const MIN_REAL_WORDS: usize = 5;
pub const MIN_NON_WS_CHARS: usize = 40;
pub const SUBPROCESS_TIMEOUT_S: u64 = 90;
pub const STT_SUBPROCESS_TIMEOUT_S: u64 = 900;
pub const GEMINI_MODEL: &str = "gemini-2.5-flash";
pub const GEMINI_API_BASE: &str = "https://generativelanguage.googleapis.com";
pub const GEMINI_HTTP_TIMEOUT_S: u64 = 120;
pub const GEMINI_UPLOAD_TIMEOUT_S: u64 = 180;
pub const GEMINI_POLL_TIMEOUT_S: u64 = 120;
pub const GEMINI_POLL_INTERVAL_S: u64 = 2;
pub const GEMINI_DELETE_TIMEOUT_S: u64 = 30;
pub const GEMINI_AUDIO_PROMPT: &str = "Transcribe all spoken words in this audio accurately and completely. Use Traditional Chinese (繁體中文) for Chinese speech and keep English speech/terms in English. Return only the transcript text with natural paragraph breaks, no commentary or preamble.";

const STT_RUNNER_CODE: &str = r#"
import json, sys
from faster_whisper import WhisperModel
audio_path, model_name, result_path = sys.argv[1], sys.argv[2], sys.argv[3]
model = WhisperModel(model_name, device="cpu", compute_type="int8")
segments, info = model.transcribe(audio_path, vad_filter=True, beam_size=1)
text = "\n".join(seg.text.strip() for seg in segments if seg.text and seg.text.strip())
payload = {"text": text, "language": str(getattr(info, "language", "") or ""), "language_probability": round(float(getattr(info, "language_probability", 0.0) or 0.0), 3)}
with open(result_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, ensure_ascii=False)
"#;

const HEADER_PREFIXES: [&str; 4] = ["WEBVTT", "Kind:", "Language:", "X-TIMESTAMP-MAP"];
const SKIP_BLOCK_PREFIXES: [&str; 3] = ["NOTE", "STYLE", "REGION"];
const TRANSCRIPT_SOURCES: [&str; 3] = ["subtitles", "gemini_audio", "audio_stt"];

pub fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn default_gemini_key_file() -> PathBuf {
    home_dir().join(".config/pure/gemini-api.env")
}

pub fn whisper_venv_python() -> PathBuf {
    home_dir().join(".local/share/whisper-venv/bin/python")
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let pv = env::var("PATH").ok()?;
    for dir in pv.split(':') {
        let cand = Path::new(dir).join(name);
        if cand.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(m) = fs::metadata(&cand)
                    && m.permissions().mode() & 0o111 != 0
                {
                    return Some(cand);
                }
            }
            #[cfg(not(unix))]
            return Some(cand);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Secret redaction & Gemini key loading
// ---------------------------------------------------------------------------

pub fn redact_secret(text: &str, secret: &str) -> String {
    let mut out = if !secret.is_empty() {
        text.replace(secret, "[REDACTED]")
    } else {
        text.to_string()
    };
    // Scrub query-string ?key=... or &key=...
    let mut cleaned = String::with_capacity(out.len());
    let mut i = 0;
    while i < out.len() {
        let rest = &out[i..];
        if (rest.starts_with("?key=") || rest.starts_with("&key=")) && i + 5 <= out.len() {
            cleaned.push_str(&rest[..5]);
            cleaned.push_str("[REDACTED]");
            i += 5;
            while i < out.len() {
                let b = out.as_bytes()[i];
                if matches!(b, b'&' | b'"' | b'\'') || (b as char).is_ascii_whitespace() {
                    break;
                }
                i += 1;
            }
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            cleaned.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out = redact_secrets(&cleaned);
    out
}

pub fn parse_key_env_text(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rest = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some(after_k) = rest.strip_prefix("GEMINI_API_KEY") else {
            continue;
        };
        let after_ws = after_k.trim_start();
        let Some(after_eq) = after_ws.strip_prefix('=') else {
            continue;
        };
        let mut val = after_eq.trim();
        if let Some(q) = val.chars().next().filter(|&c| c == '"' || c == '\'')
            && let Some(end_rel) = val[1..].find(q)
        {
            val = val[1..1 + end_rel].trim();
        } else if let Some((before, _)) = val.split_once(" #") {
            val = before.trim();
        }
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    None
}

pub fn load_gemini_api_key(key_file: Option<&Path>, warnings: &mut Vec<String>) -> Option<String> {
    if let Ok(v) = env::var("GEMINI_API_KEY") {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let default_p = default_gemini_key_file();
    let target = key_file.unwrap_or(&default_p);
    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warnings.push(format!("gemini key file stat failed: {e}"));
            return None;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        warnings.push("gemini key file skipped: not a regular file".to_string());
        return None;
    }
    #[cfg(unix)]
    {
        let my_uid = unsafe { getuid() };
        if meta.uid() != my_uid {
            warnings.push("gemini key file skipped: owner does not match current user".to_string());
            return None;
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            warnings.push(format!(
                "gemini key file skipped: permissions broader than 0600 ({mode:04o})"
            ));
            return None;
        }
    }
    match fs::read_to_string(target) {
        Ok(raw) => parse_key_env_text(&raw),
        Err(e) => {
            warnings.push(format!("gemini key file read failed: {e}"));
            None
        }
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn getuid() -> u32;
}

// ---------------------------------------------------------------------------
// Text / VTT cleaning & source priority
// ---------------------------------------------------------------------------

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        if ch == '<' {
            in_tag = true;
        } else if ch == '>' && in_tag {
            in_tag = false;
        } else if !in_tag {
            out.push(ch);
        }
    }
    out
}

fn unescape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = s[i + 1..].find(';')
            && semi_rel <= 12
        {
            let ent = &s[i + 1..i + 1 + semi_rel];
            let repl: Option<char> = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{00A0}'),
                e if e.starts_with("#x") || e.starts_with("#X") => {
                    u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32)
                }
                e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = repl {
                out.push(ch);
                i += semi_rel + 2;
                continue;
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_stage_directions(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    for ch in s.chars() {
        match ch {
            '[' => { bracket_depth += 1; out.push(' '); }
            ']' if bracket_depth > 0 => { bracket_depth -= 1; }
            '(' => { paren_depth += 1; out.push(' '); }
            ')' if paren_depth > 0 => { paren_depth -= 1; }
            '♪' => { out.push(' '); }
            _ if bracket_depth == 0 && paren_depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn is_cjk_or_kana_hangul(c: char) -> bool {
    let u = c as u32;
    (0x4e00..=0x9fff).contains(&u)
        || (0x3400..=0x4dbf).contains(&u)
        || (0x3040..=0x30ff).contains(&u)
        || (0xac00..=0xd7af).contains(&u)
}

pub fn is_substantial_transcript(text: &str) -> bool {
    let sub = strip_stage_directions(text);
    let collapsed = sub.split_whitespace().collect::<Vec<_>>().join(" ");
    let non_ws_chars = collapsed.chars().filter(|c| !c.is_whitespace()).count();
    let mut words = 0usize;
    let mut in_ascii = false;
    for ch in collapsed.chars() {
        if is_cjk_or_kana_hangul(ch) {
            if in_ascii {
                words += 1;
                in_ascii = false;
            }
            words += 1;
        } else if ch.is_ascii_alphanumeric() {
            in_ascii = true;
        } else if in_ascii {
            words += 1;
            in_ascii = false;
        }
    }
    if in_ascii {
        words += 1;
    }
    words >= MIN_REAL_WORDS && non_ws_chars >= MIN_NON_WS_CHARS
}

pub fn clean_vtt(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let text = raw
        .strip_prefix('\u{feff}')
        .unwrap_or(raw)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut in_skip = false;
    let mut in_header = true;
    let mut cleaned: Vec<String> = Vec::new();

    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if in_skip {
            if line.is_empty() {
                in_skip = false;
            }
            continue;
        }
        if line.is_empty() {
            in_header = false;
            continue;
        }
        if in_header {
            if HEADER_PREFIXES.iter().any(|p| line.starts_with(p)) {
                continue;
            }
            if SKIP_BLOCK_PREFIXES.iter().any(|p| line.starts_with(p)) {
                in_skip = true;
                continue;
            }
            in_header = false;
        }
        if SKIP_BLOCK_PREFIXES.iter().any(|p| {
            line == *p || line.starts_with(&format!("{p} ")) || line.starts_with(&format!("{p}\t"))
        }) {
            in_skip = true;
            continue;
        }
        if line.contains("-->") {
            continue;
        }
        if line.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let stripped = unescape_html(&strip_html_tags(line));
        let norm = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
        if norm.is_empty() {
            continue;
        }
        if cleaned.last().is_some_and(|last| last == &norm) {
            continue;
        }
        cleaned.push(norm);
    }
    if cleaned.is_empty() {
        return None;
    }
    let joined = cleaned.join("\n");
    if !is_substantial_transcript(&joined) {
        return None;
    }
    Some(joined)
}

fn safe_name(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
            prev_us = false;
        } else if !prev_us {
            out.push('_');
            prev_us = true;
        }
    }
    let t = out.trim_matches('_');
    if t.is_empty() {
        fallback.to_string()
    } else {
        t.to_string()
    }
}

fn cap_text(text: &str, limit: usize, label: &str, warnings: &mut Vec<String>) -> String {
    let count = text.chars().count();
    if count <= limit {
        return text.to_string();
    }
    warnings.push(format!("{label} truncated from {count} to {limit} chars"));
    let prefix: String = text.chars().take(limit).collect();
    format!("{}\n...[truncated]", prefix.trim_end())
}

pub fn resolve_source(
    transcript: Option<&str>,
    frame_paths: &[String],
    description: &str,
    transcript_source: &str,
) -> Result<(String, Vec<String>), String> {
    let mut used = vec!["metadata".to_string()];
    let source = if transcript.is_some_and(|t| !t.is_empty()) {
        if !TRANSCRIPT_SOURCES.contains(&transcript_source) {
            return Err(format!("unsupported transcript_source: {transcript_source}"));
        }
        used.push(transcript_source.to_string());
        transcript_source.to_string()
    } else if !frame_paths.is_empty() {
        used.push("frames".to_string());
        "frames".to_string()
    } else {
        "description_only".to_string()
    };
    if !description.trim().is_empty() {
        used.push("description".to_string());
    }
    Ok((source, used))
}

pub fn compute_timestamps(duration: Option<f64>, max_frames: usize) -> Vec<f64> {
    let count = max_frames.max(1);
    let Some(dur) = duration.filter(|&d| d > 0.0 && d.is_finite()) else {
        return vec![0.0];
    };
    if dur < 1.0 {
        return vec![((dur / 2.0) * 1000.0).round() / 1000.0];
    }
    let step = dur / count as f64;
    (0..count)
        .map(|i| ((step * (i as f64 + 0.5)) * 1000.0).round() / 1000.0)
        .collect()
}

pub fn summarize_stderr(stderr: &str) -> String {
    let mut first = "";
    for line in stderr.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        if first.is_empty() {
            first = s;
        }
        if s.starts_with("ERROR:") {
            return s.chars().take(240).collect();
        }
    }
    first.chars().take(240).collect()
}

// ---------------------------------------------------------------------------
// Subprocess helper & temp dir
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
    keep: bool,
}
impl TempDir {
    fn new(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p).map_err(|e| format!("create temp dir failed: {e}"))?;
        Ok(Self { path: p, keep: false })
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn run_cmd_timeout(
    prog: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout_s: u64,
) -> Result<(i32, Vec<u8>, String), String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().map_err(|e| format!("{prog} spawn failed: {e}"))?;
    if let Some(data) = stdin_bytes
        && let Some(mut sin) = child.stdin.take()
    {
        let _ = sin.write_all(data);
        drop(sin);
    }
    let out_h = child.stdout.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = r.read_to_end(&mut b);
            b
        })
    });
    let err_h = child.stderr.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = r.read_to_end(&mut b);
            b
        })
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_s.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{prog} timed out after {timeout_s}s"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(format!("{prog} wait failed: {e}")),
        }
    };
    let stdout = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = err_h
        .and_then(|h| h.join().ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    Ok((status.code().unwrap_or(1), stdout, stderr))
}

// ---------------------------------------------------------------------------
// Subtitles, metadata, frames, Gemini Files API (via curl --config -), STT
// ---------------------------------------------------------------------------

fn lang_rank(path: &Path, langs: &[&str]) -> (usize, i64, String) {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let size = fs::metadata(path).map(|m| m.len() as i64).unwrap_or(0);
    for (idx, lang) in langs.iter().enumerate() {
        if name.ends_with(&format!(".{lang}.vtt")) || name.contains(&format!(".{lang}-")) {
            return (idx, -size, name);
        }
    }
    (langs.len(), -size, name)
}

pub fn select_best_vtt(
    paths: &[PathBuf],
    langs: &[&str],
) -> (Option<String>, Option<PathBuf>, Vec<String>) {
    let mut warnings = Vec::new();
    if paths.is_empty() {
        return (None, None, warnings);
    }
    let mut ordered = paths.to_vec();
    ordered.sort_by_key(|p| lang_rank(p, langs));
    for p in ordered {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let raw = match fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) => {
                warnings.push(format!("failed reading subtitle {name}: {e}"));
                continue;
            }
        };
        if let Some(parsed) = clean_vtt(&raw) {
            return (Some(parsed), Some(p), warnings);
        }
        warnings.push(format!("subtitle rejected as empty/stub: {name} ({} bytes)", raw.len()));
    }
    (None, None, warnings)
}

pub fn fetch_metadata(url: &str) -> Result<BTreeMap<String, JsonValue>, String> {
    if find_in_path("yt-dlp").is_none() {
        return Err("yt-dlp not found in PATH".to_string());
    }
    let (rc, out, err) = run_cmd_timeout(
        "yt-dlp",
        &["--no-playlist", "--dump-single-json", "--skip-download", url],
        None,
        SUBPROCESS_TIMEOUT_S,
    )?;
    if rc != 0 {
        let detail = summarize_stderr(&err);
        return Err(format!(
            "metadata fetch failed: {}",
            if detail.is_empty() { format!("exit {rc}") } else { detail }
        ));
    }
    let raw = String::from_utf8_lossy(&out);
    match json::parse(&raw) {
        Ok(JsonValue::Object(map)) => Ok(map),
        Ok(_) => Err("metadata JSON was not an object".to_string()),
        Err(e) => Err(format!("metadata JSON parse failed: {}", e.message)),
    }
}

pub fn fetch_subtitles(url: &str, warnings: &mut Vec<String>) -> Option<String> {
    if find_in_path("yt-dlp").is_none() {
        warnings.push("yt-dlp not found in PATH".to_string());
        return None;
    }
    let td = match TempDir::new("yt-read-subs") {
        Ok(t) => t,
        Err(e) => {
            warnings.push(e);
            return None;
        }
    };
    let out_tmpl = td.path.join("%(id)s.%(ext)s").to_string_lossy().into_owned();
    let sub_lang = DEFAULT_LANGS.join(",");
    let res = run_cmd_timeout(
        "yt-dlp",
        &[
            "--no-playlist",
            "--skip-download",
            "--write-auto-sub",
            "--write-sub",
            "--sub-lang",
            &sub_lang,
            "--sub-format",
            "vtt",
            "-o",
            &out_tmpl,
            url,
        ],
        None,
        SUBPROCESS_TIMEOUT_S,
    );
    let (rc, _, err) = match res {
        Ok(t) => t,
        Err(e) => {
            warnings.push(e);
            return None;
        }
    };
    let mut vtts: Vec<PathBuf> = fs::read_dir(&td.path)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ex| ex == "vtt"))
        .collect();
    vtts.sort();
    if rc != 0 {
        let d = summarize_stderr(&err);
        if d.is_empty() {
            warnings.push(format!("subtitle download exited {rc}"));
        } else {
            warnings.push(format!("subtitle download warning (exit {rc}): {d}"));
        }
    }
    if vtts.is_empty() {
        if rc == 0 {
            warnings.push("no subtitles available".to_string());
        }
        return None;
    }
    let (transcript, _, sub_w) = select_best_vtt(&vtts, &DEFAULT_LANGS);
    warnings.extend(sub_w);
    transcript.map(|t| cap_text(&t, MAX_TRANSCRIPT_CHARS, "transcript", warnings))
}

fn download_media(url: &str, dl_dir: &Path, fmt: &str, stem: &str, label: &str, warnings: &mut Vec<String>) -> Option<PathBuf> {
    if find_in_path("yt-dlp").is_none() {
        warnings.push("yt-dlp not found in PATH".to_string());
        return None;
    }
    let out_tmpl = dl_dir.join(format!("{stem}.%(ext)s")).to_string_lossy().into_owned();
    let (rc, _, err) = match run_cmd_timeout(
        "yt-dlp",
        &["--no-playlist", "-f", fmt, "--max-filesize", MAX_FILESIZE, "-o", &out_tmpl, url],
        None,
        180,
    ) {
        Ok(t) => t,
        Err(e) => {
            warnings.push(e);
            return None;
        }
    };
    let mut files: Vec<PathBuf> = fs::read_dir(dl_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && !matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("part" | "ytdl" | "vtt" | "json")
                )
        })
        .collect();
    files.sort();
    if rc != 0 {
        let d = summarize_stderr(&err);
        warnings.push(format!(
            "{label} download failed: {}",
            if d.is_empty() { format!("exit {rc}") } else { d }
        ));
        if files.is_empty() {
            return None;
        }
    }
    if files.is_empty() {
        warnings.push(format!("{label} download produced no file (possibly exceeded {MAX_FILESIZE})"));
        return None;
    }
    Some(files.remove(0))
}

fn guess_audio_mime(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "webm" => "audio/webm",
        "m4a" | "mp4" => "audio/mp4",
        "mp3" | "mpeg" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        _ => "application/octet-stream",
    }
}

fn curl_config_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace(['\r', '\n'], "")
}

type HttpResp = (u16, BTreeMap<String, String>, Vec<u8>);

/// Call curl with secrets passed via `--config -` on stdin so API keys never appear in argv.
fn curl_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    data_file: Option<&Path>,
    timeout_s: u64,
) -> Result<HttpResp, String> {
    if find_in_path("curl").is_none() {
        return Err("curl not found in PATH".to_string());
    }
    let hdr_file = TempDir::new("yt-read-hdr")?;
    let hdr_path = hdr_file.path.join("h.txt");
    let mut cfg = format!(
        "silent\nshow-error\nrequest = \"{}\"\nurl = \"{}\"\ndump-header = \"{}\"\nmax-time = {timeout_s}\nwrite-out = \"\\n%{{http_code}}\"\n",
        curl_config_escape(method),
        curl_config_escape(url),
        curl_config_escape(&hdr_path.to_string_lossy()),
    );
    for (k, v) in headers {
        cfg.push_str(&format!("header = \"{}: {}\"\n", curl_config_escape(k), curl_config_escape(v)));
    }
    if let Some(df) = data_file {
        cfg.push_str(&format!("data-binary = \"@{}\"\n", curl_config_escape(&df.to_string_lossy())));
    }
    let (rc, out, err) = run_cmd_timeout("curl", &["--config", "-"], Some(cfg.as_bytes()), timeout_s + 10)?;
    if rc != 0 {
        return Err(format!("curl failed (exit {rc}): {}", summarize_stderr(&err)));
    }
    let (body, status) = match out.iter().rposition(|&b| b == b'\n') {
        Some(pos) => {
            let code_s = String::from_utf8_lossy(&out[pos + 1..]).trim().to_string();
            (out[..pos].to_vec(), code_s.parse::<u16>().unwrap_or(0))
        }
        None => (Vec::new(), 0),
    };
    let mut resp_headers = BTreeMap::new();
    if let Ok(raw_h) = fs::read_to_string(&hdr_path) {
        for line in raw_h.lines() {
            if let Some((k, v)) = line.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
    }
    Ok((status, resp_headers, body))
}

fn summarize_http_status(status: u16, body: &[u8], secret: &str) -> String {
    let raw = String::from_utf8_lossy(body);
    let msg = json::parse(&raw)
        .ok()
        .and_then(|v| v.as_object()?.get("error")?.as_object()?.get("message")?.as_str().map(str::to_string))
        .unwrap_or_else(|| raw.lines().next().unwrap_or("request rejected").trim().to_string());
    let prefix = if status == 429 { "HTTP 429 quota/rate limit".to_string() } else { format!("HTTP {status}") };
    redact_secret(&format!("{prefix}: {}", msg.chars().take(200).collect::<String>()), secret)
}

pub fn extract_gemini_text(payload: &BTreeMap<String, JsonValue>) -> Result<String, String> {
    let Some(cands) = payload.get("candidates").and_then(JsonValue::as_array) else {
        if let Some(reason) = payload
            .get("promptFeedback")
            .and_then(JsonValue::as_object)
            .and_then(|pf| pf.get("blockReason"))
            .and_then(JsonValue::as_str)
        {
            return Err(format!("blocked ({reason})"));
        }
        return Err("no candidates returned".to_string());
    };
    let Some(first) = cands.first().and_then(JsonValue::as_object) else {
        return Err("no candidates returned".to_string());
    };
    let Some(parts) = first
        .get("content")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("parts"))
        .and_then(JsonValue::as_array)
    else {
        return Err("response contained no parts".to_string());
    };
    let mut chunks = Vec::new();
    for p in parts {
        let Some(po) = p.as_object() else { continue };
        if po.get("thought").and_then(JsonValue::as_bool) == Some(true) {
            continue;
        }
        if let Some(t) = po.get("text").and_then(JsonValue::as_str)
            && !t.trim().is_empty()
        {
            chunks.push(t.trim().to_string());
        }
    }
    Ok(chunks.join("\n").trim().to_string())
}

pub fn transcribe_audio_gemini(url: &str, warnings: &mut Vec<String>, api_key: &str) -> Option<String> {
    let key = api_key.trim();
    if key.is_empty() {
        return None;
    }
    let td = match TempDir::new("yt-read-gemini") {
        Ok(t) => t,
        Err(e) => { warnings.push(e); return None; }
    };
    let audio_path = download_media(url, &td.path, "worstaudio/worst", "audio", "audio", warnings)?;
    let size = fs::metadata(&audio_path).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        warnings.push("gemini audio skipped: downloaded file was empty".to_string());
        return None;
    }
    let mime = guess_audio_mime(&audio_path);
    let stem = audio_path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let display = safe_name(&stem, "yt_audio");
    let mut uploaded_name = String::new();

    let result: Option<String> = (|| {
        // 1. Resumable upload init
        let init_json_path = td.path.join("init.json");
        let mut fi = BTreeMap::new();
        fi.insert("display_name".to_string(), JsonValue::String(display));
        let mut init_obj = BTreeMap::new();
        init_obj.insert("file".to_string(), JsonValue::Object(fi));
        fs::write(&init_json_path, to_json_compact(&JsonValue::Object(init_obj))).ok()?;

        let size_s = size.to_string();
        let (st, hdrs, body) = match curl_request(
            "POST",
            &format!("{GEMINI_API_BASE}/upload/v1beta/files"),
            &[
                ("x-goog-api-key", key),
                ("X-Goog-Upload-Protocol", "resumable"),
                ("X-Goog-Upload-Command", "start"),
                ("X-Goog-Upload-Header-Content-Length", &size_s),
                ("X-Goog-Upload-Header-Content-Type", mime),
                ("Content-Type", "application/json"),
            ],
            Some(&init_json_path),
            GEMINI_HTTP_TIMEOUT_S,
        ) {
            Ok(r) => r,
            Err(e) => { warnings.push(redact_secret(&format!("gemini audio request failed: {e}"), key)); return None; }
        };
        if !(200..300).contains(&st) {
            warnings.push(format!("gemini audio failed: {}", summarize_http_status(st, &body, key)));
            return None;
        }
        let upload_url = hdrs.get("x-goog-upload-url").cloned().unwrap_or_default();
        if !upload_url.starts_with("https://") {
            warnings.push("gemini upload failed: missing or non-HTTPS upload URL".to_string());
            return None;
        }

        // 2. Upload audio bytes
        let (st2, _, ubody) = match curl_request(
            "POST",
            &upload_url,
            &[
                ("x-goog-api-key", key),
                ("Content-Length", &size_s),
                ("X-Goog-Upload-Offset", "0"),
                ("X-Goog-Upload-Command", "upload, finalize"),
            ],
            Some(&audio_path),
            GEMINI_UPLOAD_TIMEOUT_S,
        ) {
            Ok(r) => r,
            Err(e) => { warnings.push(redact_secret(&format!("gemini audio request failed: {e}"), key)); return None; }
        };
        if !(200..300).contains(&st2) {
            warnings.push(format!("gemini audio failed: {}", summarize_http_status(st2, &ubody, key)));
            return None;
        }
        let uval = json::parse(&String::from_utf8_lossy(&ubody)).ok()?;
        let finfo = uval.as_object()?.get("file")?.as_object()?;
        uploaded_name = finfo.get("name").and_then(JsonValue::as_str).unwrap_or("").trim().to_string();
        let mut file_uri = finfo.get("uri").and_then(JsonValue::as_str).unwrap_or("").trim().to_string();
        let file_mime = finfo.get("mimeType").and_then(JsonValue::as_str).unwrap_or(mime).trim().to_string();
        let mut state = finfo.get("state").and_then(JsonValue::as_str).unwrap_or("ACTIVE").trim().to_ascii_uppercase();
        if uploaded_name.is_empty() || file_uri.is_empty() {
            warnings.push("gemini upload failed: missing file name or uri".to_string());
            return None;
        }

        // 3. Poll until ACTIVE
        let deadline = Instant::now() + Duration::from_secs(GEMINI_POLL_TIMEOUT_S);
        let status_url = format!("{GEMINI_API_BASE}/v1beta/{}", uploaded_name.trim_start_matches('/'));
        while state == "PROCESSING" {
            if Instant::now() >= deadline {
                warnings.push(format!("gemini file processing timed out after {GEMINI_POLL_TIMEOUT_S}s"));
                return None;
            }
            std::thread::sleep(Duration::from_secs(GEMINI_POLL_INTERVAL_S));
            let (stp, _, pbody) = curl_request("GET", &status_url, &[("x-goog-api-key", key)], None, GEMINI_HTTP_TIMEOUT_S).ok()?;
            if !(200..300).contains(&stp) {
                warnings.push(format!("gemini audio failed: {}", summarize_http_status(stp, &pbody, key)));
                return None;
            }
            if let Ok(JsonValue::Object(pm)) = json::parse(&String::from_utf8_lossy(&pbody)) {
                if let Some(s) = pm.get("state").and_then(JsonValue::as_str) { state = s.trim().to_ascii_uppercase(); }
                if let Some(u) = pm.get("uri").and_then(JsonValue::as_str) { file_uri = u.trim().to_string(); }
            }
        }
        if state != "ACTIVE" {
            warnings.push(format!("gemini file processing failed (state={state})"));
            return None;
        }

        // 4. generateContent
        let gen_url = format!("{GEMINI_API_BASE}/v1beta/models/{GEMINI_MODEL}:generateContent");
        let gen_json_path = td.path.join("gen.json");
        let mut p_text = BTreeMap::new();
        p_text.insert("text".to_string(), JsonValue::String(GEMINI_AUDIO_PROMPT.to_string()));
        let mut fd = BTreeMap::new();
        fd.insert("mime_type".to_string(), JsonValue::String(file_mime));
        fd.insert("file_uri".to_string(), JsonValue::String(file_uri));
        let mut p_file = BTreeMap::new();
        p_file.insert("file_data".to_string(), JsonValue::Object(fd));
        let mut content = BTreeMap::new();
        content.insert("parts".to_string(), JsonValue::Array(vec![JsonValue::Object(p_text), JsonValue::Object(p_file)]));
        let mut gc = BTreeMap::new();
        gc.insert("temperature".to_string(), JsonValue::Number(0.0));
        let mut payload = BTreeMap::new();
        payload.insert("contents".to_string(), JsonValue::Array(vec![JsonValue::Object(content)]));
        payload.insert("generationConfig".to_string(), JsonValue::Object(gc));
        fs::write(&gen_json_path, to_json_compact(&JsonValue::Object(payload))).ok()?;

        let (stg, _, gbody) = match curl_request(
            "POST",
            &gen_url,
            &[("x-goog-api-key", key), ("Content-Type", "application/json")],
            Some(&gen_json_path),
            GEMINI_HTTP_TIMEOUT_S,
        ) {
            Ok(r) => r,
            Err(e) => { warnings.push(redact_secret(&format!("gemini audio request failed: {e}"), key)); return None; }
        };
        if !(200..300).contains(&stg) {
            warnings.push(format!("gemini audio failed: {}", summarize_http_status(stg, &gbody, key)));
            return None;
        }
        let Ok(JsonValue::Object(gmap)) = json::parse(&String::from_utf8_lossy(&gbody)) else {
            warnings.push("gemini generateContent returned non-object JSON".to_string());
            return None;
        };
        let raw_text = match extract_gemini_text(&gmap) {
            Ok(t) => t,
            Err(e) => { warnings.push(redact_secret(&format!("gemini audio failed: {e}"), key)); return None; }
        };
        if raw_text.is_empty() || !is_substantial_transcript(&raw_text) {
            warnings.push("gemini audio rejected as empty/stub".to_string());
            return None;
        }
        Some(cap_text(&raw_text, MAX_TRANSCRIPT_CHARS, "transcript", warnings))
    })();

    if !uploaded_name.is_empty() {
        let del_url = format!("{GEMINI_API_BASE}/v1beta/{}", uploaded_name.trim_start_matches('/'));
        if let Err(e) = curl_request("DELETE", &del_url, &[("x-goog-api-key", key)], None, GEMINI_DELETE_TIMEOUT_S) {
            warnings.push(redact_secret(&format!("gemini file delete failed: {e}"), key));
        }
    }
    result
}

fn transcribe_audio_stt(url: &str, warnings: &mut Vec<String>, model: &str) -> Option<String> {
    let py = whisper_venv_python();
    if !py.is_file() {
        warnings.push("audio STT unavailable: whisper-venv python not found".to_string());
        return None;
    }
    let td = match TempDir::new("yt-read-audio") {
        Ok(t) => t,
        Err(e) => { warnings.push(e); return None; }
    };
    let audio_path = download_media(url, &td.path, "worstaudio/worst", "audio", "audio", warnings)?;
    let res_path = td.path.join("stt_result.json");
    let py_s = py.to_string_lossy().into_owned();
    let audio_s = audio_path.to_string_lossy().into_owned();
    let res_s = res_path.to_string_lossy().into_owned();
    let (rc, _, err) = match run_cmd_timeout(&py_s, &["-c", STT_RUNNER_CODE, &audio_s, model, &res_s], None, STT_SUBPROCESS_TIMEOUT_S) {
        Ok(t) => t,
        Err(e) => { warnings.push(e); return None; }
    };
    if rc != 0 {
        let d = summarize_stderr(&err);
        warnings.push(format!("audio STT failed: {}", if d.is_empty() { format!("exit {rc}") } else { d }));
        return None;
    }
    let raw = match fs::read_to_string(&res_path) {
        Ok(s) => s,
        Err(_) => { warnings.push("audio STT produced no result JSON".to_string()); return None; }
    };
    let text = json::parse(&raw)
        .ok()
        .and_then(|v| v.as_object()?.get("text")?.as_str().map(str::to_string))
        .unwrap_or_default()
        .trim()
        .to_string();
    if text.is_empty() || !is_substantial_transcript(&text) {
        warnings.push("audio STT rejected as empty/stub".to_string());
        return None;
    }
    Some(cap_text(&text, MAX_TRANSCRIPT_CHARS, "transcript", warnings))
}

fn probe_duration(video_path: &Path, fallback: Option<f64>) -> Option<f64> {
    if find_in_path("ffprobe").is_some() {
        let vp = video_path.to_string_lossy().into_owned();
        if let Ok((0, out, _)) = run_cmd_timeout(
            "ffprobe",
            &["-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1", &vp],
            None,
            30,
        ) && let Ok(v) = String::from_utf8_lossy(&out).trim().parse::<f64>()
            && v > 0.0
        {
            return Some(v);
        }
    }
    fallback.filter(|&d| d > 0.0)
}

fn extract_frames(
    url: &str,
    video_id: &str,
    fallback_dur: Option<f64>,
    max_frames: usize,
    out_dir: Option<&str>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    if find_in_path("ffmpeg").is_none() {
        warnings.push("ffmpeg not found in PATH; skipping frame extraction".to_string());
        return Vec::new();
    }
    let (target_dir, mut temp_out) = if let Some(od) = out_dir {
        let p = PathBuf::from(od);
        let _ = fs::create_dir_all(&p);
        (p, None)
    } else {
        match TempDir::new("yt-read-frames") {
            Ok(t) => { let p = t.path.clone(); (p, Some(t)) }
            Err(e) => { warnings.push(e); return Vec::new(); }
        }
    };
    let dl_td = match TempDir::new("yt-read-dl") {
        Ok(t) => t,
        Err(e) => { warnings.push(e); return Vec::new(); }
    };
    let Some(video_path) = download_media(url, &dl_td.path, "worst[ext=mp4]/worst/worstvideo[ext=mp4]/worstvideo", "video", "video", warnings) else {
        return Vec::new();
    };
    let sid = safe_name(video_id, "video");
    let dur = probe_duration(&video_path, fallback_dur);
    let timestamps = compute_timestamps(dur, max_frames);
    let vp = video_path.to_string_lossy().into_owned();
    let mut frames = Vec::new();
    for (idx, ts) in timestamps.iter().enumerate() {
        let out_file = target_dir.join(format!("{sid}_frame_{:02}.jpg", idx + 1));
        let out_s = out_file.to_string_lossy().into_owned();
        let ts_s = format!("{ts:.3}");
        match run_cmd_timeout(
            "ffmpeg",
            &["-hide_banner", "-loglevel", "error", "-ss", &ts_s, "-i", &vp, "-frames:v", "1", "-q:v", "3", "-y", &out_s],
            None,
            60,
        ) {
            Ok((0, _, _)) if fs::metadata(&out_file).is_ok_and(|m| m.len() > 0) => frames.push(out_s),
            Ok((rc, _, err)) => {
                let d = summarize_stderr(&err);
                warnings.push(format!("ffmpeg failed on frame {} at {ts:.2}s: {}", idx + 1, if d.is_empty() { format!("exit {rc}") } else { d }));
            }
            Err(e) => warnings.push(e),
        }
    }
    if frames.is_empty() {
        warnings.push("ffmpeg extracted 0 frames".to_string());
    } else if let Some(ref mut t) = temp_out {
        t.keep = true;
    }
    frames
}

#[allow(clippy::too_many_arguments)]
pub fn build_result(
    url: &str,
    max_frames: usize,
    out_dir: Option<&str>,
    no_frames: bool,
    no_stt: bool,
    stt_model: &str,
    no_gemini_audio: bool,
) -> (JsonValue, i32) {
    let mut warnings = Vec::new();
    let meta = match fetch_metadata(url) {
        Ok(m) => m,
        Err(e) => {
            warnings.push(e);
            let mut m = BTreeMap::new();
            m.insert("url".to_string(), JsonValue::String(url.to_string()));
            m.insert("title".to_string(), JsonValue::String(String::new()));
            m.insert("uploader".to_string(), JsonValue::String(String::new()));
            m.insert("duration".to_string(), JsonValue::Null);
            m.insert("duration_string".to_string(), JsonValue::String(String::new()));
            m.insert("upload_date".to_string(), JsonValue::String(String::new()));
            m.insert("source".to_string(), JsonValue::String("description_only".to_string()));
            m.insert("sources_used".to_string(), JsonValue::Array(Vec::new()));
            m.insert("transcript".to_string(), JsonValue::Null);
            m.insert("description".to_string(), JsonValue::String(String::new()));
            m.insert("frame_paths".to_string(), JsonValue::Array(Vec::new()));
            m.insert("warnings".to_string(), JsonValue::Array(warnings.into_iter().map(JsonValue::String).collect()));
            return (JsonValue::Object(m), 1);
        }
    };
    let s = |k: &str| meta.get(k).and_then(JsonValue::as_str).unwrap_or("").to_string();
    let title = s("title");
    let uploader = { let u = s("uploader"); if u.is_empty() { s("channel") } else { u } };
    let duration_val = meta.get("duration").cloned().unwrap_or(JsonValue::Null);
    let duration_f = meta.get("duration").and_then(JsonValue::as_f64);
    let duration_string = s("duration_string");
    let upload_date = s("upload_date");
    let video_id = { let id = s("id"); if id.is_empty() { "video".to_string() } else { id } };
    let raw_desc = s("description");
    let desc = cap_text(&raw_desc, MAX_DESCRIPTION_CHARS, "description", &mut warnings);

    let mut transcript = fetch_subtitles(url, &mut warnings);
    let mut t_source = if transcript.is_some() { "subtitles" } else { "" };

    if transcript.is_none() && !no_gemini_audio
        && let Some(key) = load_gemini_api_key(None, &mut warnings)
        && let Some(gt) = transcribe_audio_gemini(url, &mut warnings, &key)
    {
        transcript = Some(gt);
        t_source = "gemini_audio";
    }
    if transcript.is_none() && !no_stt
        && let Some(st) = transcribe_audio_stt(url, &mut warnings, stt_model)
    {
        transcript = Some(st);
        t_source = "audio_stt";
    }
    let frame_paths = if transcript.is_none() && !no_frames {
        extract_frames(url, &video_id, duration_f, max_frames, out_dir, &mut warnings)
    } else {
        Vec::new()
    };
    let (source, sources_used) = resolve_source(
        transcript.as_deref(),
        &frame_paths,
        &raw_desc,
        if t_source.is_empty() { "subtitles" } else { t_source },
    )
    .unwrap_or_else(|_| ("description_only".to_string(), vec!["metadata".to_string()]));

    let mut out = BTreeMap::new();
    out.insert("url".to_string(), JsonValue::String(url.to_string()));
    out.insert("title".to_string(), JsonValue::String(title));
    out.insert("uploader".to_string(), JsonValue::String(uploader));
    out.insert("duration".to_string(), duration_val);
    out.insert("duration_string".to_string(), JsonValue::String(duration_string));
    out.insert("upload_date".to_string(), JsonValue::String(upload_date));
    out.insert("source".to_string(), JsonValue::String(source));
    out.insert("sources_used".to_string(), JsonValue::Array(sources_used.into_iter().map(JsonValue::String).collect()));
    out.insert("transcript".to_string(), transcript.map(JsonValue::String).unwrap_or(JsonValue::Null));
    out.insert("description".to_string(), JsonValue::String(desc));
    out.insert("frame_paths".to_string(), JsonValue::Array(frame_paths.into_iter().map(JsonValue::String).collect()));
    out.insert("warnings".to_string(), JsonValue::Array(warnings.into_iter().map(JsonValue::String).collect()));
    (JsonValue::Object(out), 0)
}

pub fn format_pretty(v: &JsonValue) -> String {
    to_json_pretty(v)
}

pub fn run_selftest() -> i32 {
    let fail = |m: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {m}");
        1
    };

    // 1. Valid VTT + tag strip + HTML unescape + adjacent dedup
    let valid_vtt = "WEBVTT\nKind: captions\nLanguage: en\n\n00:00:00.120 --> 00:00:02.000 align:start\nHello <00:00:00.500><c>world</c> &amp; friends.\n\n00:00:02.000 --> 00:00:04.000\nHello world & friends.\nThis is a real transcript with plenty of useful words.\n\n00:00:04.000 --> 00:00:06.000\nThis is a real transcript with plenty of useful words.\nSecond sentence confirms deduplication works cleanly.\n";
    let Some(parsed) = clean_vtt(valid_vtt) else {
        return fail("valid VTT rejected");
    };
    let lines: Vec<&str> = parsed.lines().collect();
    if lines != vec![
        "Hello world & friends.",
        "This is a real transcript with plenty of useful words.",
        "Second sentence confirms deduplication works cleanly.",
    ] {
        return fail("unexpected VTT lines");
    }

    // 1b. CJK VTT
    let cjk = "WEBVTT\n\n00:00:00.000 --> 00:00:03.000\n這是一段測試字幕內容用來確認中文沒有空白分隔時也可以正確被辨識為有效逐字稿而且長度超過門檻。\n";
    if clean_vtt(cjk).is_none() {
        return fail("valid CJK VTT rejected");
    }

    // 2. Stub/empty VTT rejected
    let stub = "WEBVTT\nKind: captions\n\nNOTE placeholder header padding auto-generated\n\n00:00:00.000 --> 00:00:02.000\n[Music]\n\n";
    if clean_vtt(stub).is_some() || clean_vtt("").is_some() {
        return fail("stub VTT accepted");
    }

    // 3. Source priority
    let (s1, u1) = resolve_source(Some("hello"), &[], "desc", "subtitles").unwrap();
    if s1 != "subtitles" || u1 != vec!["metadata", "subtitles", "description"] {
        return fail("subtitles priority wrong");
    }
    let (s2, _) = resolve_source(Some("hello"), &["f.jpg".to_string()], "desc", "gemini_audio").unwrap();
    if s2 != "gemini_audio" {
        return fail("gemini_audio priority wrong");
    }
    let (s3, _) = resolve_source(None, &["f.jpg".to_string()], "", "subtitles").unwrap();
    if s3 != "frames" {
        return fail("frames priority wrong");
    }
    let (s4, _) = resolve_source(None, &[], "d", "subtitles").unwrap();
    if s4 != "description_only" {
        return fail("description_only priority wrong");
    }

    // 4. Key parsing & redaction & broad perms rejection
    let fake_key = ["AQ", ".TestSecretKeyValue1234567890abcd"].concat();
    let key_txt = format!("# comment\nexport GEMINI_API_KEY=\"{fake_key}\" # inline\n");
    if parse_key_env_text(&key_txt).as_deref() != Some(fake_key.as_str()) {
        return fail("key env parse failed");
    }
    let scrubbed = redact_secret(&format!("https://x?key={fake_key}&a=1"), &fake_key);
    if scrubbed.contains("TestSecretKeyValue") {
        return fail("secret leaked after redact");
    }
    let td = TempDir::new("yt-read-perm").unwrap();
    let bad_kf = td.path.join("bad.env");
    let bad_key = ["AQ", ".BadPermKey123456789012345"].concat();
    fs::write(&bad_kf, format!("GEMINI_API_KEY={bad_key}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_kf, fs::Permissions::from_mode(0o644)).unwrap();
        let mut ws = Vec::new();
        let prev = env::var("GEMINI_API_KEY").ok();
        unsafe { env::remove_var("GEMINI_API_KEY"); }
        let loaded = load_gemini_api_key(Some(&bad_kf), &mut ws);
        if let Some(p) = prev { unsafe { env::set_var("GEMINI_API_KEY", p); } }
        if loaded.is_some() || !ws.iter().any(|w| w.contains("broader than 0600")) {
            return fail("broad perms key file not rejected");
        }
    }

    // 5. Timestamps & stderr summary
    if compute_timestamps(Some(12.0), 3) != vec![2.0, 6.0, 10.0] || compute_timestamps(None, 3) != vec![0.0] {
        return fail("timestamps wrong");
    }
    if !summarize_stderr("WARNING: noisy\nERROR: HTTP Error 429\n").starts_with("ERROR:") {
        return fail("stderr summary wrong");
    }

    // 6. Gemini response extraction
    let gj = json::parse(r#"{"candidates":[{"content":{"parts":[{"thought":true,"text":"skip"},{"text":"Real transcript."}]}}]}"#).unwrap();
    if extract_gemini_text(gj.as_object().unwrap()).as_deref() != Ok("Real transcript.") {
        return fail("gemini text extraction failed");
    }

    println!("SELFTEST_OK checks=6 (vtt_parse, stub_reject, source_priority, gemini_key_redaction, frame_helpers, gemini_extract)");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_ok() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn invalid_transcript_source_rejected() {
        assert!(resolve_source(Some("x"), &[], "", "invalid").is_err());
    }
}
