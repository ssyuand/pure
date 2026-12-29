//! Zero-token upstream GitHub commit watcher (`watch-upstream-repos.py` parity).
//! Zero hardcoded repo names.

pub use pure_common::json;

use json::{JsonValue, push_json_str};
use pure_common::events::{CHIEF_EVENTS_DEFAULT_REL, append_chief_event, fnv1a_short};
use pure_fsm::write_atomic_private;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GH_TIMEOUT_S: f64 = 20.0;
const EVENT_ID_MAX_LEN: usize = 80;
const TITLE_MAX_LEN: usize = 160;

fn home_dir() -> PathBuf {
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

pub fn default_config_path() -> PathBuf {
    home_dir().join(".config/pure/upstream-repos.json")
}

pub fn default_state_path() -> PathBuf {
    home_dir().join(".local/state/pure/upstream-repos.json")
}

pub fn default_events_path() -> PathBuf {
    home_dir().join(CHIEF_EVENTS_DEFAULT_REL)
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

pub fn utc_iso_secs(epoch_s: f64) -> String {
    let secs = epoch_s.max(0.0).floor() as i64;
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

fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

pub fn sanitize_one_line(text: &str, max_len: usize) -> String {
    let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.chars().count() > max_len {
        let mut s: String = cleaned.chars().take(max_len.saturating_sub(1)).collect();
        s = s.trim_end().to_string();
        s.push('…');
        s
    } else {
        cleaned
    }
}

pub fn is_valid_repo_slug(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    if owner == "." || owner == ".." || name == "." || name == ".." {
        return false;
    }
    let ok_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    owner.bytes().all(ok_char) && name.bytes().all(ok_char)
}

pub fn is_valid_sha(sha: &str) -> bool {
    let s = sha.trim();
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn make_event_id(repo: &str, new_sha: &str) -> String {
    let short: String = new_sha.chars().take(12).collect();
    let cand = format!("upstream-watch:{repo}:{short}");
    if cand.len() <= EVENT_ID_MAX_LEN {
        cand
    } else {
        format!("upstream-watch:{}:{short}", fnv1a_short(&format!("{repo}|{new_sha}")))
    }
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub sha: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct RepoState {
    pub sha: String,
    pub title: String,
    pub url: String,
    pub seeded_at: String,
    pub updated_at: String,
}

pub fn load_repos(config_path: &Path) -> Result<Vec<String>, String> {
    let raw = fs::read_to_string(config_path)
        .map_err(|e| format!("failed reading config {}: {e}", config_path.display()))?;
    let val = json::parse(&raw)
        .map_err(|e| format!("invalid config JSON {}: {}", config_path.display(), e.message))?;
    let Some(arr) = val.as_array() else {
        return Err(format!("config must be a JSON array of owner/repo strings: {}", config_path.display()));
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err("invalid repo entry (not a string)".to_string());
        };
        let repo = s.trim();
        if seen.insert(repo.to_string()) {
            out.push(repo.to_string());
        }
    }
    Ok(out)
}

pub fn load_state(state_path: &Path) -> Result<BTreeMap<String, RepoState>, String> {
    if !state_path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(state_path)
        .map_err(|e| format!("failed reading state {}: {e}", state_path.display()))?;
    let val = json::parse(&raw)
        .map_err(|e| format!("invalid state JSON {}: {}", state_path.display(), e.message))?;
    let Some(obj) = val.as_object() else {
        return Err(format!("state file must be a JSON object: {}", state_path.display()));
    };
    let mut out = BTreeMap::new();
    for (repo, entry) in obj {
        match entry {
            JsonValue::String(s) if is_valid_sha(s) => {
                out.insert(
                    repo.clone(),
                    RepoState {
                        sha: s.trim().to_ascii_lowercase(),
                        title: String::new(),
                        url: String::new(),
                        seeded_at: String::new(),
                        updated_at: String::new(),
                    },
                );
            }
            JsonValue::Object(map) => {
                if let Some(sha_s) = map.get("sha").and_then(JsonValue::as_str)
                    && is_valid_sha(sha_s)
                {
                    let get_s = |k: &str| {
                        map.get(k)
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    out.insert(
                        repo.clone(),
                        RepoState {
                            sha: sha_s.trim().to_ascii_lowercase(),
                            title: get_s("title"),
                            url: get_s("url"),
                            seeded_at: get_s("seeded_at"),
                            updated_at: get_s("updated_at"),
                        },
                    );
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn state_to_json(state: &BTreeMap<String, RepoState>) -> String {
    let mut out = String::from("{");
    if !state.is_empty() {
        out.push('\n');
        for (i, (repo, st)) in state.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("  ");
            push_json_str(&mut out, repo);
            out.push_str(": {\n    \"seeded_at\": ");
            push_json_str(&mut out, &st.seeded_at);
            out.push_str(",\n    \"sha\": ");
            push_json_str(&mut out, &st.sha);
            out.push_str(",\n    \"title\": ");
            push_json_str(&mut out, &st.title);
            out.push_str(",\n    \"updated_at\": ");
            push_json_str(&mut out, &st.updated_at);
            out.push_str(",\n    \"url\": ");
            push_json_str(&mut out, &st.url);
            out.push_str("\n  }");
        }
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

fn build_alert_event(repo: &str, old_sha: &str, commit: &CommitInfo, now_ts: f64) -> JsonValue {
    let old_short = &old_sha[..old_sha.len().min(7)];
    let new_short = &commit.sha[..commit.sha.len().min(7)];
    let title = if commit.title.is_empty() {
        "(no commit message)".to_string()
    } else {
        sanitize_one_line(&commit.title, TITLE_MAX_LEN)
    };
    let url = if commit.url.is_empty() {
        format!("https://github.com/{repo}/commit/{}", commit.sha)
    } else {
        commit.url.clone()
    };
    let summary = format!("{repo}: {old_short} -> {new_short} | {title} | {url}");
    let detail = format!("{repo}: {old_short} -> {new_short}\n{title}\n{url}");
    let alert_title = format!("Upstream update: {repo} ({old_short}..{new_short})");
    let eid = make_event_id(repo, &commit.sha);
    let ts_iso = utc_iso_secs(now_ts);

    let mut ev = BTreeMap::new();
    ev.insert("detail".to_string(), JsonValue::String(detail));
    ev.insert("epoch".to_string(), JsonValue::Number((now_ts as i64) as f64));
    ev.insert("event".to_string(), JsonValue::String("SYSTEM_ALERT".to_string()));
    ev.insert("event_id".to_string(), JsonValue::String(eid));
    ev.insert("key".to_string(), JsonValue::String(format!("upstream:{repo}")));
    ev.insert("level".to_string(), JsonValue::String("info".to_string()));
    ev.insert("source".to_string(), JsonValue::String("upstream-watch".to_string()));
    ev.insert("summary".to_string(), JsonValue::String(summary));
    ev.insert("title".to_string(), JsonValue::String(alert_title));
    ev.insert("ts".to_string(), JsonValue::String(ts_iso));
    JsonValue::Object(ev)
}

pub fn fetch_latest_commit_gh(repo: &str) -> Result<CommitInfo, String> {
    if !is_valid_repo_slug(repo) {
        return Err(format!("invalid repo slug: '{repo}'"));
    }
    let endpoint = format!("repos/{repo}/commits?per_page=1");
    let mut child = Command::new("gh")
        .args(["api", &endpoint])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning gh: {e}"))?;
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
    let deadline = Instant::now() + Duration::from_secs_f64(GH_TIMEOUT_S);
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
        return Err(format!("gh api timeout for {repo}"));
    }
    let out_s = String::from_utf8_lossy(&out_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let err_s = String::from_utf8_lossy(&err_h.and_then(|h| h.join().ok()).unwrap_or_default()).into_owned();
    let rc = status.and_then(|s| s.code()).unwrap_or(1);
    if rc != 0 {
        let msg = if !err_s.trim().is_empty() {
            err_s.trim()
        } else {
            out_s.trim()
        };
        return Err(format!(
            "gh api failed for {repo} (rc={rc}): {}",
            sanitize_one_line(msg, 200)
        ));
    }
    let val = json::parse(&out_s).map_err(|e| format!("invalid gh JSON for {repo}: {}", e.message))?;
    let Some(item) = val.as_array().and_then(|a| a.first()).and_then(JsonValue::as_object) else {
        return Err(format!("unexpected commit payload for {repo}"));
    };
    let sha = item
        .get("sha")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !is_valid_sha(&sha) {
        return Err(format!("invalid sha for {repo}: '{sha}'"));
    }
    let msg_first = item
        .get("commit")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("message"))
        .and_then(JsonValue::as_str)
        .and_then(|m| m.lines().next())
        .unwrap_or("");
    let url = item
        .get("html_url")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{repo}/commit/{sha}"));
    Ok(CommitInfo {
        sha,
        title: sanitize_one_line(msg_first, TITLE_MAX_LEN),
        url,
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunStats {
    pub checked: usize,
    pub seeded: usize,
    pub alerted: usize,
    pub unchanged: usize,
    pub errors: usize,
}

pub fn run_once_with<F>(
    config_path: &Path,
    state_path: &Path,
    events_path: &Path,
    mut fetcher: F,
    now_ts: Option<f64>,
) -> Result<RunStats, String>
where
    F: FnMut(&str) -> Result<CommitInfo, String>,
{
    let repos = load_repos(config_path)?;
    let mut state = load_state(state_path)?;
    let ts = now_ts.unwrap_or_else(now_epoch_secs);
    let ts_iso = utc_iso_secs(ts);
    let mut stats = RunStats::default();
    let mut dirty = false;

    for repo in repos {
        if !is_valid_repo_slug(&repo) {
            eprintln!("ERROR: invalid repo slug '{repo}'");
            stats.errors += 1;
            continue;
        }
        let commit = match fetcher(&repo) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("ERROR: {repo}: {}", sanitize_one_line(&err, 240));
                stats.errors += 1;
                continue;
            }
        };
        let new_sha = commit.sha.trim().to_ascii_lowercase();
        if !is_valid_sha(&new_sha) {
            eprintln!("ERROR: {repo}: invalid sha '{new_sha}'");
            stats.errors += 1;
            continue;
        }
        stats.checked += 1;
        let title = sanitize_one_line(&commit.title, TITLE_MAX_LEN);
        let url = if commit.url.trim().is_empty() {
            format!("https://github.com/{repo}/commit/{new_sha}")
        } else {
            commit.url.trim().to_string()
        };
        let normalized = CommitInfo {
            sha: new_sha.clone(),
            title: title.clone(),
            url: url.clone(),
        };

        if let Some(prev) = state.get(&repo).cloned() {
            if prev.sha == new_sha {
                stats.unchanged += 1;
                continue;
            }
            let ev = build_alert_event(&repo, &prev.sha, &normalized, ts);
            append_chief_event(events_path, &ev)
                .map_err(|e| format!("failed appending alert to {}: {e}", events_path.display()))?;
            state.insert(
                repo,
                RepoState {
                    sha: new_sha,
                    title,
                    url,
                    seeded_at: if prev.seeded_at.is_empty() {
                        ts_iso.clone()
                    } else {
                        prev.seeded_at
                    },
                    updated_at: ts_iso.clone(),
                },
            );
            dirty = true;
            stats.alerted += 1;
        } else {
            state.insert(
                repo,
                RepoState {
                    sha: new_sha,
                    title,
                    url,
                    seeded_at: ts_iso.clone(),
                    updated_at: ts_iso.clone(),
                },
            );
            dirty = true;
            stats.seeded += 1;
        }
    }

    if dirty {
        write_atomic_private(state_path, state_to_json(&state).as_bytes())
            .map_err(|e| e.to_string())?;
    }
    Ok(stats)
}

pub fn run_selftest() -> i32 {
    let dir = env::temp_dir().join(format!("pure-upstream-watch-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("upstream-repos.json");
    let st = dir.join("state/upstream-repos.json");
    let ev = dir.join("events/chief-events.jsonl");

    let sha_a1 = "1111111111111111111111111111111111111111";
    let sha_a2 = "2222222222222222222222222222222222222222";
    let sha_b1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_b2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fs::write(&cfg, "[\"owner/repo-a\",\"owner/repo-b\"]").unwrap();
    let fail = |msg: &str| -> i32 {
        eprintln!("SELFTEST_FAIL: {msg}");
        let _ = fs::remove_dir_all(&dir);
        1
    };

    // (a) Baseline silent + 0600 state
    let s1 = run_once_with(
        &cfg,
        &st,
        &ev,
        |r| {
            let (sha, title) = if r == "owner/repo-a" {
                (sha_a1, "init a")
            } else {
                (sha_b1, "init b")
            };
            Ok(CommitInfo { sha: sha.into(), title: title.into(), url: format!("https://github.com/{r}/commit/{sha}") })
        },
        Some(1_700_000_000.0),
    )
    .unwrap();
    if s1 != (RunStats { checked: 2, seeded: 2, alerted: 0, unchanged: 0, errors: 0 }) || ev.exists() {
        return fail(&format!("(a) baseline failed: {s1:?}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&st).unwrap().permissions().mode() & 0o777 != 0o600 {
            return fail("(a) state mode != 0600");
        }
    }

    // (b) Unchanged silent & mtime preserved
    let mt_before = fs::metadata(&st).unwrap().modified().unwrap();
    let s2 = run_once_with(
        &cfg,
        &st,
        &ev,
        |r| {
            let sha = if r == "owner/repo-a" { sha_a1 } else { sha_b1 };
            Ok(CommitInfo { sha: sha.into(), title: "init".into(), url: String::new() })
        },
        Some(1_700_000_100.0),
    )
    .unwrap();
    if s2.unchanged != 2 || ev.exists() || fs::metadata(&st).unwrap().modified().unwrap() != mt_before {
        return fail("(b) unchanged check rewrote state or emitted alert");
    }

    // (c) Changed SHA emits 1 alert + re-run silent
    let s3 = run_once_with(
        &cfg,
        &st,
        &ev,
        |r| {
            let sha = if r == "owner/repo-a" { sha_a2 } else { sha_b1 };
            Ok(CommitInfo { sha: sha.into(), title: "feat: add watcher".into(), url: format!("https://github.com/{r}/commit/{sha}") })
        },
        Some(1_700_000_200.0),
    )
    .unwrap();
    let ev_txt = fs::read_to_string(&ev).unwrap_or_default();
    if s3.alerted != 1 || ev_txt.lines().count() != 1 || !ev_txt.contains("feat: add watcher") {
        return fail(&format!("(c) alert failed: {s3:?} ev={ev_txt}"));
    }
    let s3b = run_once_with(
        &cfg,
        &st,
        &ev,
        |r| {
            let sha = if r == "owner/repo-a" { sha_a2 } else { sha_b1 };
            Ok(CommitInfo { sha: sha.into(), title: "feat".into(), url: String::new() })
        },
        Some(1_700_000_300.0),
    )
    .unwrap();
    if s3b.alerted != 0 || fs::read_to_string(&ev).unwrap().lines().count() != 1 {
        return fail("(c) duplicate alert emitted");
    }

    // (d) Bad repo / API error non-fatal & isolated
    let st_before = fs::read(&st).unwrap();
    let ev_before = fs::read(&ev).unwrap();
    let s4 = run_once_with(
        &cfg,
        &st,
        &ev,
        |r| {
            if r == "owner/repo-a" {
                Err("HTTP 502 Bad Gateway".into())
            } else {
                Ok(CommitInfo { sha: "not-a-sha!!".into(), title: "bad".into(), url: String::new() })
            }
        },
        Some(1_700_000_400.0),
    )
    .unwrap();
    if s4.errors != 2 || fs::read(&st).unwrap() != st_before || fs::read(&ev).unwrap() != ev_before {
        return fail("(d) API/validation error mutated state or events");
    }

    // Mixed invalid slug + valid sibling update
    let cfg_m = dir.join("mixed.json");
    fs::write(&cfg_m, "[\"../bad/slug\",\"owner/repo-b\"]").unwrap();
    let s5 = run_once_with(
        &cfg_m,
        &st,
        &ev,
        |r| Ok(CommitInfo { sha: sha_b2.into(), title: "fix: sibling".into(), url: format!("https://github.com/{r}/commit/{sha_b2}") }),
        Some(1_700_000_500.0),
    )
    .unwrap();
    if s5.errors != 1 || s5.alerted != 1 || fs::read(&st).unwrap() == st_before {
        return fail("(d) mixed sibling update failed");
    }

    let _ = fs::remove_dir_all(&dir);
    println!("SELFTEST PASS: (a) baseline silent, (b) unchanged silent, (c) changed emits 1 alert, (d) bad repo/API error non-fatal & isolated");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_checks() {
        assert_eq!(run_selftest(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn fetch_latest_commit_gh_nulls_stdin() {
        use std::os::unix::fs::PermissionsExt;
        if env::var("PURE_W2C_CHILD").as_deref() == Ok("gh") {
            let _ = fetch_latest_commit_gh("owner/repo");
            return;
        }
        let dir = env::temp_dir().join(format!("pure-upstream-gh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("gh.log");
        let fake = dir.join("gh");
        fs::write(
            &fake,
            "#!/bin/sh\ncat > \"$FAKE_GH_LOG.tmp\" && mv \"$FAKE_GH_LOG.tmp\" \"$FAKE_GH_LOG\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let path_val = format!("{}:{}", dir.display(), env::var("PATH").unwrap_or_default());
        let exe = env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::fetch_latest_commit_gh_nulls_stdin"])
            .env("PURE_W2C_CHILD", "gh")
            .env("FAKE_GH_LOG", &log)
            .env("PATH", path_val)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(b"SECRET_STDIN\n");
        }
        let out = child.wait_with_output().unwrap();
        let content = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert!(out.status.success(), "gh child failed");
        assert!(
            !content.contains("SECRET_STDIN"),
            "gh stole parent stdin: {content:?}"
        );
    }
}
