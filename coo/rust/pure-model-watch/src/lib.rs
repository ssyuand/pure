//! Zero-noise daily radar for newly unlocked Antigravity models (`agy-model-watch` parity).

pub use pure_common::json;

use json::{JsonValue, push_json_str};
use pure_fsm::write_atomic_private;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const RELEASES_URL: &str = "https://antigravity.google/api/releases.json";
pub const DOCS_BASE_URL: &str = "https://antigravity.google";
pub const DOCS_MODELS_URL: &str = "https://antigravity.google/docs/models";
const CLI_TIMEOUT_S: f64 = 30.0;
const RELEASES_TIMEOUT_S: f64 = 8.0;
const DISCORD_TIMEOUT_S: f64 = 30.0;

pub fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(s)
}

pub fn default_state_path() -> PathBuf {
    home_dir().join(".local/state/pure/known-models.json")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as i64, d as i64)
}

pub fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var("PATH").ok()?;
    for dir in path_var.split(':') {
        let cand = Path::new(dir).join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

fn scrubbed_path() -> String {
    let home = home_dir();
    let extras = [
        home.join(".local/bin").to_string_lossy().into_owned(),
        home.join(".config/debian").to_string_lossy().into_owned(),
        "/usr/local/bin".to_string(),
        "/usr/bin".to_string(),
        "/bin".to_string(),
    ];
    let cur = env::var("PATH").unwrap_or_default();
    let mut parts: Vec<String> = cur
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for d in extras.iter().rev() {
        if !parts.contains(d) {
            parts.insert(0, d.clone());
        }
    }
    parts.join(":")
}

pub fn find_model_cli_candidates() -> Vec<(String, PathBuf)> {
    let home = home_dir();
    let raw_cands: Vec<(&str, Option<PathBuf>)> = vec![
        ("agy-safe", find_in_path("agy-safe")),
        ("agy-safe", Some(home.join(".local/bin/agy-safe"))),
        ("agy-safe", Some(home.join(".config/debian/agy-safe"))),
        ("agy", find_in_path("agy")),
        ("agy", Some(home.join(".local/bin/agy"))),
        ("agy", Some(PathBuf::from("/usr/local/bin/agy"))),
    ];
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (label, cand_opt) in raw_cands {
        let Some(cand) = cand_opt else {
            continue;
        };
        if !is_executable(&cand) {
            continue;
        }
        let real = fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone());
        if seen.insert(real) {
            out.push((label.to_string(), cand));
        }
    }
    out
}

fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'[' {
                // CSI sequence: ESC [ [0-9;?]* [ -/]* [@-~]
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if next == b']' {
                // OSC sequence: ESC ] ... (BEL | ESC \)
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
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_valid_model_id(mid: &str) -> bool {
    let b = mid.as_bytes();
    if b.len() < 2 || b.len() > 81 {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn split_two_or_more_spaces(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i - start >= 2 {
                return Some((&line[..start], &line[i..]));
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn parse_models_output(raw: &str) -> BTreeMap<String, String> {
    let cleaned = strip_ansi(raw);
    let mut models = BTreeMap::new();
    for raw_line in cleaned.split('\n') {
        let no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = match no_cr.rsplit_once('\r') {
            Some((_, tail)) => tail,
            None => no_cr,
        }
        .trim();
        if line.is_empty() {
            continue;
        }
        if line.to_ascii_lowercase().contains("fetching available models") {
            continue;
        }
        let pair = if let Some((l, r)) = line.split_once('\t') {
            Some((l, r))
        } else {
            split_two_or_more_spaces(line)
        };
        let Some((mid_raw, disp_raw)) = pair else {
            continue;
        };
        let mid = mid_raw.trim();
        let display = disp_raw.trim();
        if display.is_empty() || !is_valid_model_id(mid) {
            continue;
        }
        models.insert(mid.to_string(), display.to_string());
    }
    models
}

fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    timeout_s: f64,
    stdin_data: Option<&str>,
    scrub_gemini: bool,
) -> (i32, String, String) {
    let mut cmd = Command::new(program);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if scrub_gemini {
        cmd.env_remove("GEMINI_API_KEY");
        cmd.env_remove("GEMINI_BACKUP_API_KEY");
        cmd.env("PATH", scrubbed_path());
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let rc = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                1
            };
            return (rc, String::new(), e.to_string());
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
    if let Some(payload) = stdin_data
        && let Some(mut stdin_p) = child.stdin.take()
    {
        let owned = payload.as_bytes().to_vec();
        let _ = std::thread::spawn(move || {
            let _ = stdin_p.write_all(&owned);
        });
    }
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.5));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    if timed_out {
        return (124, String::new(), format!("timeout after {timeout_s:.1}s"));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    (status.and_then(|s| s.code()).unwrap_or(-1), out_s, err_s)
}

pub fn fetch_live_models() -> Result<(BTreeMap<String, String>, String), String> {
    let candidates = find_model_cli_candidates();
    if candidates.is_empty() {
        return Err("no executable agy-safe or agy CLI found".to_string());
    }
    let mut errors = Vec::new();
    for (label, path) in candidates {
        let p_str = path.to_string_lossy().into_owned();
        let (rc, out, err) = run_cmd_timeout(&p_str, &["models"], CLI_TIMEOUT_S, None, true);
        if rc != 0 {
            let snip = if err.trim().is_empty() {
                out.trim()
            } else {
                err.trim()
            }
            .replace('\n', " ");
            let snip: String = snip.chars().take(160).collect();
            errors.push(format!("{label} rc={rc}: {snip}"));
            continue;
        }
        let models = parse_models_output(&out);
        if models.is_empty() {
            errors.push(format!("{label}: returned empty or unparseable model list"));
            continue;
        }
        return Ok((models, format!("{label} models")));
    }
    Err(format!("failed to fetch live models: {}", errors.join("; ")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseMeta {
    pub version: String,
    pub date: String,
    pub url: String,
}

impl ReleaseMeta {
    fn to_json(&self) -> String {
        let mut out = String::from("{\"date\":");
        push_json_str(&mut out, &self.date);
        out.push_str(",\"url\":");
        push_json_str(&mut out, &self.url);
        out.push_str(",\"version\":");
        push_json_str(&mut out, &self.version);
        out.push('}');
        out
    }
}

pub fn normalize_release_models(val: &JsonValue) -> Option<ReleaseMeta> {
    let m = val
        .as_object()?
        .get("latest")?
        .as_object()?
        .get("models")?
        .as_object()?;
    let version = m.get("version").and_then(JsonValue::as_str).unwrap_or("").trim();
    if version.is_empty() {
        return None;
    }
    let date = m.get("date").and_then(JsonValue::as_str).unwrap_or("").trim();
    let url = m.get("url").and_then(JsonValue::as_str).unwrap_or("").trim();
    Some(ReleaseMeta {
        version: version.to_string(),
        date: date.to_string(),
        url: url.to_string(),
    })
}

pub fn fetch_releases_meta() -> Option<ReleaseMeta> {
    let (rc, out, err) = run_cmd_timeout(
        "curl",
        &[
            "-fsSL",
            "--max-time",
            &format!("{}", RELEASES_TIMEOUT_S as u64),
            "-A",
            "agy-model-watch/1.0",
            "-H",
            "Accept: application/json",
            RELEASES_URL,
        ],
        RELEASES_TIMEOUT_S + 2.0,
        None,
        false,
    );
    if rc != 0 {
        eprintln!("agy-model-watch: warning: releases.json unavailable ({})", err.trim());
        return None;
    }
    match json::parse(&out) {
        Ok(val) => normalize_release_models(&val),
        Err(e) => {
            eprintln!("agy-model-watch: warning: releases.json parse error ({})", e.message);
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModelState {
    pub source: String,
    pub models: BTreeMap<String, String>,
    pub seen_model_ids: BTreeSet<String>,
    pub releases_latest: Option<ReleaseMeta>,
    pub last_checked_at: String,
    pub last_updated_at: String,
}

impl ModelState {
    pub fn to_json_pretty(&self) -> String {
        let mut out = String::from("{\n  \"last_checked_at\": ");
        push_json_str(&mut out, &self.last_checked_at);
        out.push_str(",\n  \"last_updated_at\": ");
        push_json_str(&mut out, &self.last_updated_at);
        out.push_str(",\n  \"models\": {");
        if !self.models.is_empty() {
            out.push('\n');
            for (i, (k, v)) in self.models.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str("    ");
                push_json_str(&mut out, k);
                out.push_str(": ");
                push_json_str(&mut out, v);
            }
            out.push_str("\n  ");
        }
        out.push_str("},\n  \"releases_latest\": ");
        match &self.releases_latest {
            Some(rel) => {
                out.push_str("{\n    \"date\": ");
                push_json_str(&mut out, &rel.date);
                out.push_str(",\n    \"url\": ");
                push_json_str(&mut out, &rel.url);
                out.push_str(",\n    \"version\": ");
                push_json_str(&mut out, &rel.version);
                out.push_str("\n  }");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\n  \"schema_version\": 1,\n  \"seen_model_ids\": [");
        if !self.seen_model_ids.is_empty() {
            out.push('\n');
            for (i, id) in self.seen_model_ids.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str("    ");
                push_json_str(&mut out, id);
            }
            out.push_str("\n  ");
        }
        out.push_str("],\n  \"source\": ");
        push_json_str(&mut out, &self.source);
        out.push_str("\n}\n");
        out
    }
}

pub fn load_state(path: &Path) -> Result<Option<ModelState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline state {}: {e}", path.display()))?;
    let val = json::parse(&raw)
        .map_err(|e| format!("failed to read baseline state {}: {}", path.display(), e.message))?;
    let Some(obj) = val.as_object() else {
        return Err("state root must be a JSON object".to_string());
    };
    let Some(models_obj) = obj.get("models").and_then(JsonValue::as_object) else {
        return Err("state.models must be an object mapping model IDs to display names".to_string());
    };
    let mut models = BTreeMap::new();
    for (k, v) in models_obj {
        let Some(s) = v.as_str() else {
            return Err("state.models must be an object mapping model IDs to display names".to_string());
        };
        models.insert(k.clone(), s.to_string());
    }
    let mut seen = BTreeSet::new();
    if let Some(sv) = obj.get("seen_model_ids") {
        let Some(arr) = sv.as_array() else {
            return Err("state.seen_model_ids must be a list of strings".to_string());
        };
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err("state.seen_model_ids must be a list of strings".to_string());
            };
            seen.insert(s.to_string());
        }
    }
    let releases_latest = match obj.get("releases_latest") {
        None | Some(JsonValue::Null) => None,
        Some(rv) => {
            let Some(ro) = rv.as_object() else {
                return Err("state.releases_latest must be an object or null".to_string());
            };
            for v in ro.values() {
                if v.as_str().is_none() {
                    return Err("state.releases_latest must contain string values".to_string());
                }
            }
            let version = ro.get("version").and_then(JsonValue::as_str).unwrap_or("").to_string();
            let date = ro.get("date").and_then(JsonValue::as_str).unwrap_or("").to_string();
            let url = ro.get("url").and_then(JsonValue::as_str).unwrap_or("").to_string();
            Some(ReleaseMeta { version, date, url })
        }
    };
    let source = obj.get("source").and_then(JsonValue::as_str).unwrap_or("").to_string();
    let last_checked_at = obj.get("last_checked_at").and_then(JsonValue::as_str).unwrap_or("").to_string();
    let last_updated_at = obj.get("last_updated_at").and_then(JsonValue::as_str).unwrap_or("").to_string();
    Ok(Some(ModelState {
        source,
        models,
        seen_model_ids: seen,
        releases_latest,
        last_checked_at,
        last_updated_at,
    }))
}

pub fn build_state(
    models: BTreeMap<String, String>,
    releases_latest: Option<ReleaseMeta>,
    source: &str,
    prev: Option<&ModelState>,
    updated: bool,
) -> ModelState {
    let now = utc_now_iso();
    let mut seen = BTreeSet::new();
    if let Some(p) = prev {
        seen.extend(p.seen_model_ids.iter().cloned());
        seen.extend(p.models.keys().cloned());
    }
    seen.extend(models.keys().cloned());
    let rel = releases_latest.or_else(|| prev.and_then(|p| p.releases_latest.clone()));
    let last_updated_at = if updated {
        now.clone()
    } else {
        prev.map(|p| p.last_updated_at.clone()).unwrap_or_else(|| now.clone())
    };
    ModelState {
        source: source.to_string(),
        models,
        seen_model_ids: seen,
        releases_latest: rel,
        last_checked_at: now,
        last_updated_at,
    }
}

fn resolve_changelog_url(rel: Option<&ReleaseMeta>) -> Option<String> {
    let raw = rel?.url.trim();
    if raw.starts_with("https://") {
        Some(raw.to_string())
    } else if raw.starts_with('/') {
        Some(format!("{DOCS_BASE_URL}{raw}"))
    } else {
        None
    }
}

pub fn format_notification(
    new_models: &[(String, String)],
    prev_release: Option<&ReleaseMeta>,
    live_release: Option<&ReleaseMeta>,
    release_bumped: bool,
    total_count: usize,
) -> String {
    let mut lines = vec![
        "◎ agy-model-watch — New model update detected".to_string(),
        String::new(),
    ];
    if !new_models.is_empty() {
        lines.push(format!("▸ Newly unlocked models ({}):", new_models.len()));
        for (mid, disp) in new_models {
            lines.push(format!("  • {disp} ({mid})"));
        }
        lines.push(String::new());
    }
    if release_bumped
        && let Some(lr) = live_release
    {
        let pv = prev_release.map(|r| r.version.as_str()).filter(|s| !s.is_empty()).unwrap_or("unknown");
        let pd = prev_release.map(|r| r.date.as_str()).filter(|s| !s.is_empty()).unwrap_or("unknown");
        let nv = if lr.version.is_empty() { "unknown" } else { lr.version.as_str() };
        let nd = if lr.date.is_empty() { "unknown" } else { lr.date.as_str() };
        lines.push("▸ Releases feed:".to_string());
        lines.push(format!("  • {pv} ({pd}) → {nv} ({nd})"));
        lines.push(String::new());
    }
    lines.push("▸ Action: Review specs and rolling-update syuan-core §2 tiering if superior.".to_string());
    lines.push(format!("▸ Docs: {DOCS_MODELS_URL}"));
    if let Some(url) = resolve_changelog_url(live_release) {
        lines.push(format!("▸ Changelog: {url}"));
    }
    lines.push(format!("▸ Tracked live models: {total_count}"));
    lines.join("\n")
}

pub fn send_discord_notification(message: &str) -> Result<(), String> {
    let rust_bin = home_dir().join(".local/bin/pure-discord");
    if !is_executable(&rust_bin) {
        return Err(format!("{} not found or not executable", rust_bin.display()));
    }
    let bin_s = rust_bin.to_string_lossy().into_owned();
    let (rc, out, err) = run_cmd_timeout(&bin_s, &["send", "--stdin"], DISCORD_TIMEOUT_S, Some(message), false);
    if rc != 0 {
        let snip = if err.trim().is_empty() { out.trim() } else { err.trim() }.replace('\n', " ");
        let snip: String = snip.chars().take(200).collect();
        return Err(format!("pure-discord send failed (rc={rc}): {snip}"));
    }
    Ok(())
}

pub fn run_init_with<F, R>(state_path: &Path, fetch_models: F, fetch_rel: R) -> Result<String, String>
where
    F: FnOnce() -> Result<(BTreeMap<String, String>, String), String>,
    R: FnOnce() -> Option<ReleaseMeta>,
{
    let (models, source) = fetch_models()?;
    if models.is_empty() {
        return Err("empty live model list".to_string());
    }
    let rel = fetch_rel();
    let state = build_state(models, rel, &source, None, true);
    write_atomic_private(state_path, state.to_json_pretty().as_bytes())
        .map_err(|e| e.to_string())?;
    let rel_j = state
        .releases_latest
        .as_ref()
        .map_or_else(|| "null".to_string(), ReleaseMeta::to_json);
    let mut out = String::from("{\"action\":\"init\",\"state_path\":");
    push_json_str(&mut out, &state_path.to_string_lossy());
    out.push_str(&format!(",\"model_count\":{},\"releases_latest\":{rel_j},\"source\":", state.models.len()));
    push_json_str(&mut out, &source);
    out.push_str(",\"notified\":false}");
    Ok(out)
}

pub fn run_check_with<F, R, N>(
    state_path: &Path,
    fetch_models: F,
    fetch_rel: R,
    notify: N,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(BTreeMap<String, String>, String), String>,
    R: FnOnce() -> Option<ReleaseMeta>,
    N: FnOnce(&str) -> Result<(), String>,
{
    let prev = load_state(state_path)?;
    let (live_models, source) = fetch_models()?;
    if live_models.is_empty() {
        return Err("empty live model list".to_string());
    }
    let live_release = fetch_rel();

    let Some(prev_state) = prev else {
        let state = build_state(live_models, live_release, &source, None, true);
        let count = state.models.len();
        write_atomic_private(state_path, state.to_json_pretty().as_bytes())
        .map_err(|e| e.to_string())?;
        eprintln!("agy-model-watch: seeded baseline silently ({count} models)");
        return Ok(());
    };

    let mut known_ids: BTreeSet<&str> = prev_state.models.keys().map(String::as_str).collect();
    known_ids.extend(prev_state.seen_model_ids.iter().map(String::as_str));
    let new_models: Vec<(String, String)> = live_models
        .iter()
        .filter(|(id, _)| !known_ids.contains(id.as_str()))
        .map(|(id, disp)| (id.clone(), disp.clone()))
        .collect();

    let prev_ver = prev_state
        .releases_latest
        .as_ref()
        .map(|r| r.version.trim())
        .unwrap_or("");
    let live_ver = live_release
        .as_ref()
        .map(|r| r.version.trim())
        .unwrap_or("");
    let release_bumped = !prev_ver.is_empty() && !live_ver.is_empty() && live_ver != prev_ver;

    if new_models.is_empty() && !release_bumped {
        if prev_ver.is_empty() && !live_ver.is_empty() {
            let st = build_state(live_models, live_release, &source, Some(&prev_state), false);
            write_atomic_private(state_path, st.to_json_pretty().as_bytes())
                .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let msg = format_notification(
        &new_models,
        prev_state.releases_latest.as_ref(),
        live_release.as_ref(),
        release_bumped,
        live_models.len(),
    );
    notify(&msg)?;
    let new_state = build_state(live_models, live_release, &source, Some(&prev_state), true);
    write_atomic_private(state_path, new_state.to_json_pretty().as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn build_status_json(state_path: &Path) -> Result<(bool, String), String> {
    let Some(state) = load_state(state_path)? else {
        let mut out = String::from("{\"state_path\":");
        push_json_str(&mut out, &state_path.to_string_lossy());
        out.push_str(",\"exists\":false}");
        return Ok((false, out));
    };
    #[cfg(unix)]
    let mode_s = {
        use std::os::unix::fs::PermissionsExt;
        let m = fs::metadata(state_path).map(|mt| mt.permissions().mode() & 0o777).unwrap_or(0);
        format!("0o{m:o}")
    };
    #[cfg(not(unix))]
    let mode_s = "0o600".to_string();

    let helium: Vec<String> = state
        .models
        .keys()
        .filter(|k| k.contains("helium"))
        .map(|k| {
            let mut s = String::new();
            push_json_str(&mut s, k);
            s
        })
        .collect();
    let rel_j = state
        .releases_latest
        .as_ref()
        .map_or_else(|| "null".to_string(), ReleaseMeta::to_json);
    let mut out = String::from("{\"state_path\":");
    push_json_str(&mut out, &state_path.to_string_lossy());
    out.push_str(&format!(
        ",\"exists\":true,\"mode\":\"{mode_s}\",\"model_count\":{},\"seen_count\":{},\"has_gemini_helium\":{},\"helium_models\":[{}],\"releases_latest\":{rel_j},\"source\":",
        state.models.len(),
        state.seen_model_ids.len(),
        !helium.is_empty(),
        helium.join(","),
    ));
    push_json_str(&mut out, &state.source);
    out.push('}');
    Ok((true, out))
}

pub fn run_selftest() -> i32 {
    let dir = env::temp_dir().join(format!("agy-model-watch-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let st_p = dir.join("known-models.json");
    let mut checks = 0usize;

    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&dir);
        1
    };

    // 1. ANSI + \r parser
    let raw = "\x1b[32mFetching available models...\x1b[0m\r\ngemini-helium-high\tGemini Helium (High)\r\ngemini-neon-high  Gemini Neon (High)\n";
    let parsed = parse_models_output(raw);
    if parsed.len() != 2 || parsed.get("gemini-helium-high").map(String::as_str) != Some("Gemini Helium (High)") {
        return fail(&format!("parser failed: {parsed:?}"));
    }
    checks += 1;

    let mut base = BTreeMap::new();
    base.insert("gemini-helium-high".to_string(), "Gemini Helium (High)".to_string());
    let base_rel = ReleaseMeta { version: "gemini-helium".into(), date: "2026-12-01".into(), url: "/releases".into() };
    let mut sent: Vec<String> = Vec::new();

    // 2. Init seeds silently
    if run_init_with(&st_p, || Ok((base.clone(), "mock".into())), || Some(base_rel.clone())).is_err() {
        return fail("init failed");
    }
    checks += 1;

    // 3. Unchanged silent
    if run_check_with(&st_p, || Ok((base.clone(), "mock".into())), || Some(base_rel.clone()), |m| { sent.push(m.into()); Ok(()) }).is_err() || !sent.is_empty() {
        return fail("unchanged check alerted");
    }
    checks += 1;

    // 4. New model alerts once
    let mut ext = base.clone();
    ext.insert("gemini-5-argon-high".into(), "Gemini Argon (High)".into());
    if run_check_with(&st_p, || Ok((ext.clone(), "mock".into())), || Some(base_rel.clone()), |m| { sent.push(m.into()); Ok(()) }).is_err() || sent.len() != 1 || !sent[0].contains("gemini-5-argon-high") {
        return fail("new model did not alert");
    }
    checks += 1;

    // 5. Release bump alerts once
    let bumped = ReleaseMeta { version: "gemini-5-argon".into(), date: "2026-12-20".into(), url: "/changelog".into() };
    if run_check_with(&st_p, || Ok((ext.clone(), "mock".into())), || Some(bumped.clone()), |m| { sent.push(m.into()); Ok(()) }).is_err() || sent.len() != 2 || !sent[1].contains("gemini-5-argon") {
        return fail("release bump did not alert");
    }
    checks += 1;

    // 6. Offline releases preserves previous release silently
    if run_check_with(&st_p, || Ok((ext.clone(), "mock".into())), || None, |m| { sent.push(m.into()); Ok(()) }).is_err() || sent.len() != 2 {
        return fail("offline releases alerted");
    }
    let after_off = load_state(&st_p).unwrap().unwrap();
    if after_off.releases_latest.as_ref().map(|r| r.version.as_str()) != Some("gemini-5-argon") {
        return fail("offline releases clobbered previous release");
    }
    checks += 1;

    // 7. Notify failure preserves baseline
    let pre_bytes = fs::read(&st_p).unwrap();
    let mut ext2 = ext.clone();
    ext2.insert("gemini-6-xenon-high".into(), "Gemini Xenon (High)".into());
    if run_check_with(&st_p, || Ok((ext2, "mock".into())), || Some(bumped.clone()), |_| Err("down".into())).is_ok() || fs::read(&st_p).unwrap() != pre_bytes {
        return fail("notify failure did not preserve baseline");
    }
    checks += 1;

    // 8. CLI failure & empty model list preserve baseline
    if run_check_with(&st_p, || Err("timeout".into()), || Some(bumped.clone()), |_| Ok(())).is_ok()
        || run_check_with(&st_p, || Ok((BTreeMap::new(), "mock".into())), || Some(bumped), |_| Ok(())).is_ok()
        || fs::read(&st_p).unwrap() != pre_bytes
    {
        return fail("cli/empty failure did not preserve baseline");
    }
    checks += 1;

    // 9. Corrupt JSON preserves raw bytes
    let bad_p = dir.join("bad.json");
    fs::write(&bad_p, b"{not-json").unwrap();
    if run_check_with(&bad_p, || Ok((base.clone(), "mock".into())), || Some(base_rel.clone()), |_| Ok(())).is_ok()
        || fs::read(&bad_p).unwrap() != b"{not-json"
    {
        return fail("corrupt JSON not preserved");
    }
    checks += 1;

    // 10. Missing baseline seeds silently, backfill release silent
    let fresh_p = dir.join("fresh.json");
    if run_check_with(&fresh_p, || Ok((base.clone(), "mock".into())), || None, |m| { sent.push(m.into()); Ok(()) }).is_err()
        || run_check_with(&fresh_p, || Ok((base, "mock".into())), || Some(base_rel), |m| { sent.push(m.into()); Ok(()) }).is_err()
        || sent.len() != 2
    {
        return fail("missing baseline / backfill not silent");
    }
    checks += 1;

    let _ = fs::remove_dir_all(&dir);
    println!("SELFTEST_OK checks={checks}");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_checks() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn run_cmd_timeout_does_not_block_on_grandchild_pipes() {
        let start = Instant::now();
        let (rc, _, _) = run_cmd_timeout("sh", &["-c", "sleep 4 & sleep 10"], 0.5, None, false);
        assert_eq!(rc, 124);
        assert!(
            start.elapsed() < Duration::from_millis(2200),
            "run_cmd_timeout blocked on grandchild pipes: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_cmd_timeout_nulls_stdin() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("stdin") {
            let (_, out, _) = run_cmd_timeout("sh", &["-c", "cat"], 1.5, None, false);
            assert!(out.is_empty(), "child stole parent stdin: {out:?}");
            return;
        }
        let exe = env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::run_cmd_timeout_nulls_stdin"])
            .env("PURE_W2C_CHILD", "stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(b"SECRET_STDIN\n");
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "stdin child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn run_cmd_timeout_large_bidirectional_pipe_no_deadlock() {
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("pipe") {
            let payload = "B".repeat(131_072);
            let (rc, out, err) = run_cmd_timeout(
                "python3",
                &[
                    "-c",
                    "import sys; sys.stdout.write('A'*131072); sys.stdout.flush(); sys.stdin.read()",
                ],
                3.0,
                Some(&payload),
                false,
            );
            assert_eq!(rc, 0, "err={err}");
            assert_eq!(out.len(), 131_072);
            return;
        }
        let exe = env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "tests::run_cmd_timeout_large_bidirectional_pipe_no_deadlock",
            ])
            .env("PURE_W2C_CHILD", "pipe")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        let st = loop {
            match child.try_wait().unwrap() {
                Some(s) => break Some(s),
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        assert!(
            st.is_some_and(|s| s.success()),
            "large bidirectional pipe deadlocked or failed"
        );
    }
}
