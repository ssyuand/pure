//! Zero-dependency markdown doc digest & drift tracker (`pure-learn.py` parity).

pub use pure_common::json;
pub use pure_common::sha256;

use json::{JsonValue, push_json_str};
use pure_fsm::{redact_secrets, write_atomic_private};
use sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "__pycache__", ".venv", "venv"];

pub fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    if s == "~"
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home);
    }
    PathBuf::from(s)
}

pub fn default_config_path() -> PathBuf {
    expand_tilde("~/.config/pure/learn-sources.json")
}

pub fn default_state_path() -> PathBuf {
    expand_tilde("~/.local/state/pure/doc-learn-state.json")
}

pub fn default_out_path() -> PathBuf {
    expand_tilde("~/.config/pure/LEARNED-INDEX.local.md")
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

fn format_date(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

fn format_datetime_min(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", sod / 3600, (sod % 3600) / 60)
}

fn format_iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    Ok(sha256_hex(&data))
}

pub fn load_config(path: &Path) -> Result<(Vec<String>, Option<String>), String> {
    if !path.exists() {
        return Ok((Vec::new(), None));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed reading config {}: {e}", path.display()))?;
    let val = json::parse(&raw)
        .map_err(|e| format!("invalid config JSON {}: {}", path.display(), e.message))?;
    let Some(obj) = val.as_object() else {
        return Err(format!("Config must be a JSON object: {}", path.display()));
    };
    let sources = obj
        .get("sources")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let out = obj
        .get("out")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((sources, out))
}

pub struct LoadedState {
    pub out: Option<String>,
    pub hashes: BTreeMap<String, String>,
}

pub fn load_state(path: &Path) -> LoadedState {
    let Ok(raw) = fs::read_to_string(path) else {
        return LoadedState {
            out: None,
            hashes: BTreeMap::new(),
        };
    };
    let Ok(val) = json::parse(&raw) else {
        return LoadedState {
            out: None,
            hashes: BTreeMap::new(),
        };
    };
    let Some(obj) = val.as_object() else {
        return LoadedState {
            out: None,
            hashes: BTreeMap::new(),
        };
    };
    let out = obj
        .get("out")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let mut hashes = BTreeMap::new();
    if let Some(files) = obj.get("files").and_then(JsonValue::as_object) {
        for (k, v) in files {
            if let Some(fo) = v.as_object()
                && let Some(h) = fo.get("sha256").and_then(JsonValue::as_str)
            {
                hashes.insert(k.clone(), h.to_string());
            } else if let Some(h) = v.as_str() {
                hashes.insert(k.clone(), h.to_string());
            }
        }
    }
    LoadedState { out, hashes }
}

fn has_md_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("md"))
        .unwrap_or(false)
}

fn walk_dir_md(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_dir() {
            if !SKIP_DIRS.contains(&name_s.as_ref()) {
                walk_dir_md(&p, found);
            }
            continue;
        }
        if has_md_ext(&p)
            && let Ok(canon) = fs::canonicalize(&p)
            && canon.is_file()
        {
            found.insert(canon);
        }
    }
}

/// Expands source paths into sorted unique canonical `.md` paths plus missing raw sources.
pub fn discover_markdown_files_checked(sources: &[String]) -> (Vec<PathBuf>, Vec<String>) {
    let mut found = BTreeSet::new();
    let mut missing = Vec::new();
    for raw in sources {
        let p = expand_tilde(raw);
        let Ok(rp) = fs::canonicalize(&p) else {
            missing.push(raw.clone());
            continue;
        };
        if rp.is_file() {
            if has_md_ext(&p) || has_md_ext(&rp) {
                found.insert(rp);
            }
            continue;
        }
        if rp.is_dir() {
            walk_dir_md(&rp, &mut found);
        }
    }
    (found.into_iter().collect(), missing)
}

#[derive(Debug, Clone)]
pub struct DocEntry {
    pub path: String,
    pub title: String,
    pub h2: Vec<String>,
    pub mtime: String,
    pub sha256: String,
}

fn parse_fence_open(stripped: &str) -> Option<(char, usize)> {
    let mut chars = stripped.chars();
    let first = chars.next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = stripped.chars().take_while(|&c| c == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

pub fn extract_doc_metadata(path: &Path) -> Result<DocEntry, String> {
    let raw_bytes = fs::read(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let digest_hex = sha256_hex(&raw_bytes);
    let raw = String::from_utf8_lossy(&raw_bytes);
    let redacted = redact_secrets(&raw);

    let mut title = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("doc")
        .to_string();
    let mut title_found = false;
    let mut h2s = Vec::new();
    let mut fence: Option<(char, usize)> = None;

    for line in redacted.lines() {
        let stripped = line.trim();
        if let Some((fc, flen)) = fence {
            if !stripped.is_empty()
                && stripped.chars().count() >= flen
                && stripped.chars().all(|c| c == fc)
            {
                fence = None;
            }
            continue;
        }
        if let Some(open) = parse_fence_open(stripped) {
            fence = Some(open);
            continue;
        }
        if let Some(rest) = stripped.strip_prefix("# ")
            && !title_found
        {
            let cand = rest.trim();
            if !cand.is_empty() {
                title = cand.to_string();
                title_found = true;
            }
        } else if let Some(rest) = stripped.strip_prefix("## ") {
            let heading = rest.trim();
            if !heading.is_empty() {
                h2s.push(heading.to_string());
            }
        }
    }

    let mtime_secs = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64);

    Ok(DocEntry {
        path: path.to_string_lossy().into_owned(),
        title: redact_secrets(&title),
        h2: h2s.into_iter().map(|h| redact_secrets(&h)).collect(),
        mtime: format_date(mtime_secs),
        sha256: digest_hex,
    })
}

pub fn compute_diff(
    current: &BTreeMap<String, String>,
    previous: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();
    for (k, v) in current {
        match previous.get(k) {
            None => added.push(k.clone()),
            Some(pv) if pv != v => modified.push(k.clone()),
            Some(_) => {}
        }
    }
    for k in previous.keys() {
        if !current.contains_key(k) {
            removed.push(k.clone());
        }
    }
    (added, modified, removed)
}

pub fn render_digest(entries: &[DocEntry]) -> String {
    let generated = format_datetime_min(now_epoch_secs());
    let mut lines = vec![
        "# Learned Documentation Index (auto-generated)".to_string(),
        String::new(),
        format!("> Generated by `pure-learn` at {generated}."),
        format!(
            "> Sources indexed: {} markdown file(s). Sensitive values redacted.",
            entries.len()
        ),
        String::new(),
    ];
    if entries.is_empty() {
        lines.push("_No markdown sources configured or found._".to_string());
        lines.push(String::new());
        return lines.join("\n");
    }
    for e in entries {
        lines.push(format!("## {}", e.title));
        lines.push(format!("- Path: `{}`", e.path));
        lines.push(format!("- Last modified: `{}`", e.mtime));
        if !e.h2.is_empty() {
            lines.push(format!("- Sections: {}", e.h2.join(" | ")));
        }
        lines.push(String::new());
    }
    lines.join("\n")
}

pub fn cmd_init(config_path: &Path, force: bool) -> i32 {
    if config_path.exists() && !force {
        println!(
            "Config already exists: {} (use --force to overwrite)",
            config_path.display()
        );
        return 0;
    }
    let out_s = default_out_path().to_string_lossy().into_owned();
    let mut payload = String::from("{\n  \"sources\": [],\n  \"out\": ");
    push_json_str(&mut payload, &out_s);
    payload.push_str("\n}\n");
    if let Err(err) = write_atomic_private(config_path, payload.as_bytes()) {
        eprintln!("ERROR: {err}");
        return 1;
    }
    println!("Initialized config: {}", config_path.display());
    0
}

pub fn cmd_check(sources: &[String], state_path: &Path, out_path: &Path) -> i32 {
    let (files, missing) = discover_markdown_files_checked(sources);
    for ms in &missing {
        eprintln!("WARN: missing source: {ms}");
    }
    let mut current = BTreeMap::new();
    for p in &files {
        match sha256_file(p) {
            Ok(h) => {
                current.insert(p.to_string_lossy().into_owned(), h);
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                return 1;
            }
        }
    }
    let prev = load_state(state_path);
    let (added, modified, removed) = compute_diff(&current, &prev.hashes);
    if added.is_empty()
        && modified.is_empty()
        && removed.is_empty()
        && out_path.exists()
        && missing.is_empty()
    {
        println!("OK: digest up to date ({} file(s)).", current.len());
        return 0;
    }
    let mut parts = Vec::new();
    if !added.is_empty() {
        parts.push(format!("+{} added", added.len()));
    }
    if !modified.is_empty() {
        parts.push(format!("~{} modified", modified.len()));
    }
    if !removed.is_empty() {
        parts.push(format!("-{} removed", removed.len()));
    }
    if !missing.is_empty() {
        parts.push(format!("!{} missing source(s)", missing.len()));
    }
    if !out_path.exists() && parts.is_empty() {
        parts.push("digest missing".to_string());
    }
    println!("DRIFT: {}", parts.join(", "));
    for p in added {
        println!("  + {p}");
    }
    for p in modified {
        println!("  ~ {p}");
    }
    for p in removed {
        println!("  - {p}");
    }
    1
}

pub fn cmd_sync(
    sources: &[String],
    state_path: &Path,
    out_path: &Path,
    allow_empty: bool,
    config_missing: bool,
) -> i32 {
    let (files, missing) = discover_markdown_files_checked(sources);
    for ms in &missing {
        eprintln!("WARN: missing source: {ms}");
    }
    let prev = load_state(state_path);
    if files.is_empty()
        && !allow_empty
        && (!prev.hashes.is_empty() || !missing.is_empty() || config_missing)
    {
        eprintln!(
            "ERROR: 0 markdown files resolved with missing/empty sources; refusing to wipe existing digest (pass --allow-empty to override)."
        );
        return 1;
    }

    let mut entries = Vec::with_capacity(files.len());
    let mut current = BTreeMap::new();
    for p in &files {
        match extract_doc_metadata(p) {
            Ok(e) => {
                current.insert(e.path.clone(), e.sha256.clone());
                entries.push(e);
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                return 1;
            }
        }
    }

    let out_s = out_path.to_string_lossy().into_owned();
    if current == prev.hashes
        && out_path.exists()
        && state_path.exists()
        && prev.out.as_deref() == Some(out_s.as_str())
    {
        println!(
            "UNCHANGED: {} file(s) already synced -> {}",
            entries.len(),
            out_path.display()
        );
        return 0;
    }

    let digest = render_digest(&entries);
    if let Err(err) = write_atomic_private(out_path, digest.as_bytes()) {
        eprintln!("ERROR: {err}");
        return 1;
    }

    let mut state_json = String::from("{\n  \"files\": {\n");
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            state_json.push_str(",\n");
        }
        state_json.push_str("    ");
        push_json_str(&mut state_json, &e.path);
        state_json.push_str(": {\n      \"mtime\": ");
        push_json_str(&mut state_json, &e.mtime);
        state_json.push_str(",\n      \"sha256\": ");
        push_json_str(&mut state_json, &e.sha256);
        state_json.push_str("\n    }");
    }
    state_json.push_str("\n  },\n  \"out\": ");
    push_json_str(&mut state_json, &out_s);
    state_json.push_str(",\n  \"updated_at\": ");
    push_json_str(&mut state_json, &format_iso_utc(now_epoch_secs()));
    state_json.push_str(",\n  \"version\": 1\n}\n");

    if let Err(err) = write_atomic_private(state_path, state_json.as_bytes()) {
        eprintln!("ERROR: {err}");
        return 1;
    }
    println!(
        "SYNCED: {} file(s) -> {} (state: {})",
        entries.len(),
        out_path.display(),
        state_path.display()
    );
    0
}

pub fn run_selftest() -> i32 {
    let root = env::temp_dir().join(format!("pure-learn-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let docs_dir = root.join("docs");
    let state_path = root.join("state/doc-learn-state.json");
    let out_path = root.join("out/LEARNED-INDEX.local.md");
    if fs::create_dir_all(&docs_dir).is_err() {
        return 1;
    }

    let pem_sample = ["-----BEGIN ", "PRIVATE KEY-----\nSYNTHETICKEYDATA\n-----END ", "PRIVATE KEY-----"].concat();
    let rsa_sample = ["-----BEGIN ", "RSA PRIVATE KEY-----\nMIIE_SYNTHETIC\n-----END ", "RSA PRIVATE KEY-----"].concat();
    let fake_sk = ["sk-", "abcdefghijklmnop1234567890"].concat();
    let fake_gkey = ["AIza", "Sy", "0123456789abcdef0123456789abcde"].concat();
    let fake_wh = ["https://discord", ".com/api/", "webhooks/123456789/SyntheticWebhookTokenXYZ"].concat();

    let doc1 = docs_dir.join("runbook.md");
    let doc2 = docs_dir.join("notes.md");
    fs::write(
        &doc1,
        format!("# Service Runbook\n\n## Deployment\napi_key=SYNTHETIC_SECRET_VALUE_123456\nToken: {fake_sk}\n{pem_sample}\n\n## Rollback\nRevert to previous tag.\n"),
    )
    .unwrap();
    fs::write(&doc2, "# Ops Notes\n\n## Checks\nAll green.\n").unwrap();

    let sources = vec![docs_dir.to_string_lossy().into_owned()];
    let fail = |msg: &str| {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&root);
        1
    };

    // 1. Fresh docs -> drift (1)
    if cmd_check(&sources, &state_path, &out_path) != 1 {
        return fail("check fresh docs != 1");
    }
    // 2. Sync builds 0600 files
    if cmd_sync(&sources, &state_path, &out_path, false, false) != 0 {
        return fail("sync failed");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m_out = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        let m_st = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        if m_out != 0o600 || m_st != 0o600 {
            return fail(&format!("expected 0600 modes, got {m_out:o}/{m_st:o}"));
        }
    }
    // 3. Digest contents + check OK + idempotent second sync (mtime preserved)
    let txt = fs::read_to_string(&out_path).unwrap();
    for needle in ["Service Runbook", "Deployment", "Rollback", "Ops Notes"] {
        if !txt.contains(needle) {
            return fail(&format!("missing {needle} in digest"));
        }
    }
    if cmd_check(&sources, &state_path, &out_path) != 0 {
        return fail("check after sync != 0");
    }
    let mt_out = fs::metadata(&out_path).unwrap().modified().unwrap();
    let mt_st = fs::metadata(&state_path).unwrap().modified().unwrap();
    if cmd_sync(&sources, &state_path, &out_path, false, false) != 0 {
        return fail("second sync failed");
    }
    if fs::metadata(&out_path).unwrap().modified().unwrap() != mt_out
        || fs::metadata(&state_path).unwrap().modified().unwrap() != mt_st
    {
        return fail("non-idempotent rewrite");
    }

    // 4. Secret redaction in headings + PEM
    fs::write(
        docs_dir.join("secret-heading.md"),
        format!(
            "# Key Guide\n## Using {fake_sk}\n## api_key=SYNTHETIC_SECRET_VALUE_123456\n## DISCORD_BOT_TOKEN=SYNTHETIC_BOT_TOKEN_987654\n## GEMINI_API_KEY={fake_gkey}\n## DB_PASSWORD=SyntheticPassword999\n## Hook {fake_wh}\n"
        ),
    )
    .unwrap();
    if cmd_sync(&sources, &state_path, &out_path, false, false) != 0 {
        return fail("secret doc sync failed");
    }
    let sec_txt = fs::read_to_string(&out_path).unwrap();
    for leaked in [
        fake_sk.as_str(),
        "SYNTHETIC_SECRET_VALUE_123456",
        "SYNTHETIC_BOT_TOKEN_987654",
        fake_gkey.as_str(),
        "SyntheticPassword999",
        "SyntheticWebhookTokenXYZ",
    ] {
        if sec_txt.contains(leaked) {
            return fail(&format!("secret leaked: {leaked}"));
        }
    }
    if redact_secrets(&rsa_sample).contains("MIIE_SYNTHETIC") {
        return fail("PEM leaked");
    }

    // 5. Broken symlink & symlink loop
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(docs_dir.join("does-not-exist.md"), docs_dir.join("broken.md"));
        let la = docs_dir.join("loop_a.md");
        let lb = docs_dir.join("loop_b.md");
        let _ = std::os::unix::fs::symlink(&lb, &la);
        let _ = std::os::unix::fs::symlink(&la, &lb);
    }
    if cmd_check(&sources, &state_path, &out_path) != 0 {
        return fail("broken symlink broke check");
    }

    // 6. Nested tilde/backtick fences
    fs::write(
        docs_dir.join("fenced.md"),
        "# Real Title\n~~~~markdown\n```bash\n# Not A Title\n## Not A Section\n```\n## Still Inside Tilde Fence\n~~~~\n## Real Section\n",
    )
    .unwrap();
    if cmd_sync(&sources, &state_path, &out_path, false, false) != 0 {
        return fail("fenced sync failed");
    }
    let f_txt = fs::read_to_string(&out_path).unwrap();
    if !f_txt.contains("Real Section")
        || f_txt.contains("Not A Section")
        || f_txt.contains("Still Inside Tilde Fence")
    {
        return fail("fence handling wrong");
    }

    // 7. Modified doc detected
    let orig = fs::read_to_string(&doc1).unwrap();
    fs::write(&doc1, format!("{orig}\n## Postmortem\n")).unwrap();
    if cmd_check(&sources, &state_path, &out_path) != 1 {
        return fail("modified doc not detected");
    }
    if cmd_sync(&sources, &state_path, &out_path, false, false) != 0 {
        return fail("resync after modify failed");
    }

    // 8. Deleted doc detected
    fs::remove_file(&doc2).unwrap();
    if cmd_check(&sources, &state_path, &out_path) != 1 {
        return fail("deleted doc not detected");
    }
    if cmd_sync(&sources, &state_path, &out_path, false, false) != 0 {
        return fail("resync after delete failed");
    }

    // 9. Missing sources refuse wipe unless --allow-empty
    let saved = fs::read_to_string(&out_path).unwrap();
    let bad_src = vec![root.join("nonexistent-dir").to_string_lossy().into_owned()];
    if cmd_sync(&bad_src, &state_path, &out_path, false, false) != 1 {
        return fail("expected wipe refusal");
    }
    if fs::read_to_string(&out_path).unwrap() != saved {
        return fail("digest wiped despite refusal");
    }
    if cmd_sync(&bad_src, &state_path, &out_path, true, false) != 0 {
        return fail("--allow-empty failed");
    }

    let _ = fs::remove_dir_all(&root);
    println!("SELFTEST PASS: 9/9 checks passed.");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_nine_checks() {
        assert_eq!(run_selftest(), 0);
    }
}
