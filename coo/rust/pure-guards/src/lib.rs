//! Zero-dependency multi-call Rust replacement for `ssh-guard.sh`, `scp-guard.sh`,
//! `sync-agent-rules.sh`, `pre-tool-guard.py`, `check-ci-pins.py`, and
//! `check-worktree-isolation.py`.

pub mod ci_pins;
pub mod pre_tool_guard;
pub mod worktree_isolation;

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

pub fn home_dir() -> PathBuf {
    env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

// ---------------------------------------------------------------------------
// Shared SSH/SCP ControlMaster target resolver
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct GuardTarget {
    pub alias: String,
    pub ip: String,
    pub user: String,
}

pub fn resolve_target() -> GuardTarget {
    let alias = env::var("SSH_GUARD_HOST")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "win-dev".to_string());
    let mut ip = env::var("SSH_GUARD_TARGET_IP").unwrap_or_default();
    let mut user = env::var("SSH_GUARD_TARGET_USER").unwrap_or_default();
    if ip.is_empty() || user.is_empty() {
        let cfg = env::var("SSH_GUARD_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home_dir().join(".ssh/config"));
        if let Ok(raw) = fs::read_to_string(&cfg) {
            let mut in_host = false;
            for raw_line in raw.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                let (k, v) = if let Some((lk, lv)) = line.split_once('=') {
                    let k_trim = lk.trim();
                    if k_trim.chars().all(|c| c.is_ascii_alphanumeric()) && !k_trim.is_empty() {
                        (k_trim.to_ascii_lowercase(), lv.trim())
                    } else {
                        let mut sp = line.split_whitespace();
                        let fk = sp.next().unwrap_or("").to_ascii_lowercase();
                        let rest = line[fk.len()..].trim();
                        (fk, rest)
                    }
                } else {
                    let mut sp = line.split_whitespace();
                    let fk = sp.next().unwrap_or("").to_ascii_lowercase();
                    let rest = line[fk.len()..].trim();
                    (fk, rest)
                };
                if k == "host" {
                    in_host = v.split_whitespace().any(|h| h == alias);
                } else if k == "match" {
                    in_host = false;
                } else if in_host {
                    if k == "hostname" && ip.is_empty() {
                        ip = v.to_string();
                    } else if k == "user" && user.is_empty() {
                        user = v.to_string();
                    }
                }
            }
        }
    }
    GuardTarget { alias, ip, user }
}

pub fn check_blocked_opt(opt: &str) -> bool {
    let lower = opt.to_ascii_lowercase();
    let norm = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    let (k, v) = if let Some((k, v)) = norm.split_once('=') {
        (k.trim(), v.trim())
    } else if let Some((k, v)) = norm.split_once(' ') {
        (k.trim(), v.trim())
    } else {
        return false;
    };
    let v = v.trim_matches(|c| c == '"' || c == '\'').trim();
    if k == "controlpath" && v == "none" {
        return true;
    }
    if k == "controlmaster" && (v == "no" || v == "false" || v.ends_with("no")) {
        return true;
    }
    false
}

pub fn is_guarded_host(tgt: &GuardTarget, host: &str) -> bool {
    host == tgt.alias || (!tgt.ip.is_empty() && host == tgt.ip)
}

pub fn normalize_dest(tgt: &GuardTarget, dest: &str) -> String {
    if !tgt.ip.is_empty() {
        if dest == tgt.ip {
            return tgt.alias.clone();
        }
        if !tgt.user.is_empty() && dest == format!("{}@{}", tgt.user, tgt.ip) {
            return tgt.alias.clone();
        }
    }
    dest.to_string()
}

fn is_ssh_value_char(c: char) -> bool {
    matches!(
        c,
        'B' | 'b'
            | 'c'
            | 'D'
            | 'E'
            | 'e'
            | 'F'
            | 'I'
            | 'i'
            | 'J'
            | 'L'
            | 'l'
            | 'm'
            | 'O'
            | 'o'
            | 'p'
            | 'Q'
            | 'R'
            | 'S'
            | 'W'
            | 'w'
    )
}

fn is_scp_value_char(c: char) -> bool {
    matches!(c, 'c' | 'D' | 'F' | 'i' | 'J' | 'l' | 'o' | 'P' | 'S' | 'X')
}

pub fn rewrite_ssh_args(tgt: &GuardTarget, args: &[String]) -> Result<Vec<String>, (String, String)> {
    let mut out = args.to_vec();
    let mut i = 0;
    let mut dest_idx: Option<usize> = None;
    let mut blocked: Option<String> = None;
    while i < out.len() {
        let a = out[i].as_str();
        if a == "--" {
            if i + 1 < out.len() {
                dest_idx = Some(i + 1);
            }
            break;
        }
        if let Some(flags) = a.strip_prefix('-')
            && !flags.is_empty()
        {
            let mut consumed_next = false;
            for (pos, ch) in flags.char_indices() {
                if is_ssh_value_char(ch) {
                    let tail = &flags[pos + ch.len_utf8()..];
                    let val = if !tail.is_empty() {
                        Some(tail)
                    } else if i + 1 < out.len() {
                        consumed_next = true;
                        Some(out[i + 1].as_str())
                    } else {
                        None
                    };
                    if let Some(v) = val {
                        if ch == 'o' && check_blocked_opt(v) {
                            blocked = Some(v.to_string());
                        } else if ch == 'S' && v.trim().eq_ignore_ascii_case("none") {
                            blocked = Some(format!("-S {v}"));
                        }
                    }
                    break;
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        dest_idx = Some(i);
        break;
    }
    if let Some(idx) = dest_idx {
        let dest = out[idx].clone();
        let host = dest.rsplit_once('@').map(|(_, h)| h).unwrap_or(&dest);
        if is_guarded_host(tgt, host) {
            if let Some(b) = blocked {
                return Err((b, dest));
            }
            out[idx] = normalize_dest(tgt, &dest);
        }
    }
    Ok(out)
}

pub fn rewrite_scp_args(tgt: &GuardTarget, args: &[String]) -> Result<Vec<String>, (String, String)> {
    let mut out = args.to_vec();
    let mut i = 0;
    let mut blocked: Option<String> = None;
    let mut op_idxs = Vec::new();
    while i < out.len() {
        let a = out[i].as_str();
        if a == "--" {
            for j in (i + 1)..out.len() {
                op_idxs.push(j);
            }
            break;
        }
        if let Some(flags) = a.strip_prefix('-')
            && !flags.is_empty()
        {
            let mut consumed_next = false;
            for (pos, ch) in flags.char_indices() {
                if is_scp_value_char(ch) {
                    let tail = &flags[pos + ch.len_utf8()..];
                    let val = if !tail.is_empty() {
                        Some(tail)
                    } else if i + 1 < out.len() {
                        consumed_next = true;
                        Some(out[i + 1].as_str())
                    } else {
                        None
                    };
                    if let Some(v) = val
                        && ch == 'o'
                        && check_blocked_opt(v)
                    {
                        blocked = Some(v.to_string());
                    }
                    break;
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        op_idxs.push(i);
        i += 1;
    }

    for idx in op_idxs {
        let op = out[idx].clone();
        if let Some(rest) = op.strip_prefix("scp://") {
            let (authority, path_part) = match rest.find('/') {
                Some(p) => (&rest[..p], &rest[p..]),
                None => (rest, ""),
            };
            let (hostspec, port_part) = match authority.find(':') {
                Some(p) => (&authority[..p], &authority[p..]),
                None => (authority, ""),
            };
            let host = hostspec.rsplit_once('@').map(|(_, h)| h).unwrap_or(hostspec);
            if is_guarded_host(tgt, host) {
                if let Some(ref b) = blocked {
                    return Err((b.clone(), hostspec.to_string()));
                }
                let norm = normalize_dest(tgt, hostspec);
                out[idx] = format!("scp://{norm}{port_part}{path_part}");
            }
        } else if let Some((hostspec, rempath)) = op.split_once(':')
            && !hostspec.is_empty()
            && !hostspec.contains('/')
        {
            let host = hostspec.rsplit_once('@').map(|(_, h)| h).unwrap_or(hostspec);
            if is_guarded_host(tgt, host) {
                if let Some(ref b) = blocked {
                    return Err((b.clone(), hostspec.to_string()));
                }
                let norm = normalize_dest(tgt, hostspec);
                out[idx] = format!("{norm}:{rempath}");
            }
        }
    }
    Ok(out)
}

fn exec_passthrough(bin: &str, args: &[String]) -> i32 {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    #[cfg(unix)]
    {
        let err = cmd.exec();
        eprintln!("exec {bin} failed: {err}");
        127
    }
    #[cfg(not(unix))]
    {
        cmd.status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
    }
}

pub fn run_ssh_guard(args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "--selftest") {
        return run_ssh_selftest();
    }
    let tgt = resolve_target();
    let final_args = match rewrite_ssh_args(&tgt, args) {
        Ok(a) => a,
        Err((opt, dest)) => {
            eprintln!("ssh-guard: blocked {opt} for {dest} (Single SSH ControlMaster rule)");
            return 2;
        }
    };
    let bin = env::var("SSH_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/bin/ssh".to_string());
    exec_passthrough(&bin, &final_args)
}

pub fn run_scp_guard(args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "--selftest") {
        return run_scp_selftest();
    }
    let tgt = resolve_target();
    let final_args = match rewrite_scp_args(&tgt, args) {
        Ok(a) => a,
        Err((opt, hostspec)) => {
            eprintln!("scp-guard: blocked {opt} for {hostspec} (Single SSH ControlMaster rule)");
            return 2;
        }
    };
    let bin = env::var("SCP_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/bin/scp".to_string());
    exec_passthrough(&bin, &final_args)
}

// ---------------------------------------------------------------------------
// sync-agent-rules
// ---------------------------------------------------------------------------

fn timestamp_compact() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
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
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", sod / 3600, (sod % 3600) / 60, sod % 60)
}

fn is_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

fn path_exists_or_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

fn atomic_copy_0644(src: &Path, dst: &Path) -> Result<(), String> {
    let data = fs::read(src).map_err(|e| format!("read {} failed: {e}", src.display()))?;
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!(".agents-tmp-{}-{nanos}", std::process::id()));
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create tmp failed: {e}"))?;
    f.write_all(&data).map_err(|e| format!("write tmp failed: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync tmp failed: {e}"))?;
    drop(f);
    #[cfg(unix)]
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename failed: {e}")
    })
}

fn make_symlink(target: &Path, link: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if path_exists_or_symlink(link) {
            let _ = fs::remove_file(link);
        }
        std::os::unix::fs::symlink(target, link)
            .map_err(|e| format!("symlink {} -> {} failed: {e}", link.display(), target.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (target, link);
        Err("symlinks unsupported on this platform".to_string())
    }
}

fn resolve_master_rules_path(home: &Path) -> PathBuf {
    if let Ok(ov) = env::var("AGENT_RULES_MASTER")
        && !ov.trim().is_empty()
    {
        return PathBuf::from(ov.trim());
    }
    if let Ok(repo) = env::var("PURE_REPO")
        && !repo.trim().is_empty()
    {
        return PathBuf::from(repo.trim()).join("coo/gemini/plugins/syuan-core/rules/AGENTS.md");
    }
    let home_master = home.join("pure/coo/gemini/plugins/syuan-core/rules/AGENTS.md");
    if home_master.is_file() {
        return home_master;
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("coo/gemini/plugins/syuan-core/rules/AGENTS.md"))
        .unwrap_or(home_master)
}

struct SyncRulesOverrides<'a> {
    home: &'a Path,
    master: Option<&'a Path>,
    skills_src: Option<&'a Path>,
    skills_dst: Option<&'a Path>,
    overlay: Option<&'a Path>,
}

pub fn run_sync_rules(args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "--selftest") {
        return run_sync_rules_selftest();
    }
    let home = home_dir();
    run_sync_rules_with_env(
        args,
        &SyncRulesOverrides {
            home: &home,
            master: None,
            skills_src: None,
            skills_dst: None,
            overlay: None,
        },
    )
}

fn run_sync_rules_with_env(args: &[String], ov: &SyncRulesOverrides<'_>) -> i32 {
    let mut mode = "sync";
    let mut mode_set = false;
    let mut arg_path = String::new();
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => {
                if mode_set { eprintln!("Usage: sync-agent-rules [--check | --export <dest> [--force] | --import <src>]"); return 2; }
                mode = "check"; mode_set = true; i += 1;
            }
            "--export" => {
                if mode_set { eprintln!("Usage: sync-agent-rules [--check | --export <dest> [--force] | --import <src>]"); return 2; }
                let Some(dest) = args.get(i + 1).filter(|s| !s.is_empty() && !s.starts_with("--")) else {
                    eprintln!("[FAIL] --export requires a destination path");
                    return 2;
                };
                mode = "export"; mode_set = true; arg_path = dest.clone(); i += 2;
            }
            "--import" => {
                if mode_set { eprintln!("Usage: sync-agent-rules [--check | --export <dest> [--force] | --import <src>]"); return 2; }
                let Some(src) = args.get(i + 1).filter(|s| !s.is_empty() && !s.starts_with("--")) else {
                    eprintln!("[FAIL] --import requires a source file path");
                    return 2;
                };
                mode = "import"; mode_set = true; arg_path = src.clone(); i += 2;
            }
            "--force" => { force = true; i += 1; }
            "-h" | "--help" => {
                println!("Usage: sync-agent-rules [--check | --export <dest> [--force] | --import <src>]");
                return 0;
            }
            _ => {
                eprintln!("Usage: sync-agent-rules [--check | --export <dest> [--force] | --import <src>]");
                return 2;
            }
        }
    }
    if force && mode != "export" {
        eprintln!("[FAIL] --force is only valid with --export");
        return 2;
    }

    let home = ov.home;
    let master = ov
        .master
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_master_rules_path(home));
    if !master.is_file() {
        eprintln!("[FAIL] master rules file missing: {}", master.display());
        return 1;
    }
    let Ok(master_real) = fs::canonicalize(&master) else {
        eprintln!("[FAIL] cannot resolve master rules file: {}", master.display());
        return 1;
    };

    let targets = [
        home.join(".gemini/config/plugins/syuan-core/rules/AGENTS.md"),
        home.join(".claude/CLAUDE.md"),
        home.join("CLAUDE.md"),
        home.join(".codex/AGENTS.md"),
    ];
    let gemini_md = home.join(".gemini/GEMINI.md");
    let skills_src = ov
        .skills_src
        .map(Path::to_path_buf)
        .or_else(|| env::var("AGENT_SKILLS_SRC").ok().map(PathBuf::from))
        .unwrap_or_else(|| {
            master_real
                .parent()
                .and_then(Path::parent)
                .map(|p| p.join("skills"))
                .unwrap_or_default()
        });
    let skills_dst = ov
        .skills_dst
        .map(Path::to_path_buf)
        .or_else(|| env::var("AGENT_SKILLS_DST").ok().map(PathBuf::from))
        .unwrap_or_else(|| home.join(".gemini/config/plugins/syuan-core/skills"));
    let overlay = ov
        .overlay
        .map(Path::to_path_buf)
        .or_else(|| env::var("AGENT_RULES_OVERLAY").ok().map(PathBuf::from))
        .unwrap_or_else(|| home.join(".gemini/config/plugins/syuan-core/rules/VOICE.local.md"));

    if mode == "export" {
        let dest = PathBuf::from(&arg_path);
        if dest.is_dir() {
            eprintln!("[FAIL] export destination is a directory: {}", dest.display());
            return 1;
        }
        if path_exists_or_symlink(&dest) && !force {
            eprintln!("[FAIL] export destination already exists (use --force to overwrite): {}", dest.display());
            return 1;
        }
        if fs::canonicalize(&dest).is_ok_and(|dr| dr == master_real) {
            eprintln!("[FAIL] export destination resolves to master rules file: {}", dest.display());
            return 1;
        }
        if let Err(e) = atomic_copy_0644(&master_real, &dest) {
            eprintln!("[FAIL] {e}");
            return 1;
        }
        println!("[EXPORT] {} -> {}", master_real.display(), dest.display());
        println!("RULES_EXPORT_OK dest={} master={}", dest.display(), master_real.display());
        return 0;
    }

    if mode == "import" {
        let src = PathBuf::from(&arg_path);
        if !path_exists_or_symlink(&src) { eprintln!("[FAIL] import source missing: {}", src.display()); return 1; }
        if src.is_dir() { eprintln!("[FAIL] import source is a directory: {}", src.display()); return 1; }
        if !src.is_file() { eprintln!("[FAIL] import source is not a regular file: {}", src.display()); return 1; }
        let Ok(raw) = fs::read_to_string(&src) else { eprintln!("[FAIL] import source is not readable: {}", src.display()); return 1; };
        if raw.is_empty() { eprintln!("[FAIL] import source is empty: {}", src.display()); return 1; }
        if raw.trim().is_empty() { eprintln!("[FAIL] import source contains only whitespace: {}", src.display()); return 1; }
        if fs::canonicalize(&src).is_ok_and(|sr| sr == master_real) {
            eprintln!("[FAIL] import source is the master rules file itself: {}", src.display());
            return 1;
        }
        let mut bak = master_real.with_file_name(format!(
            "{}.bak.{}",
            master_real.file_name().unwrap_or_default().to_string_lossy(),
            timestamp_compact()
        ));
        if path_exists_or_symlink(&bak) {
            bak = bak.with_file_name(format!("{}.{}", bak.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
        }
        if let Err(e) = fs::copy(&master_real, &bak) {
            eprintln!("[FAIL] backup failed: {e}");
            return 1;
        }
        println!("[BACKUP] {} -> {}", master_real.display(), bak.display());
        if let Err(e) = atomic_copy_0644(&src, &master_real) {
            eprintln!("[FAIL] {e}");
            return 1;
        }
        println!("[IMPORT] {} -> {}", src.display(), master_real.display());
        return run_sync_rules_with_env(&["--check".to_string()], ov);
    }

    if mode == "check" {
        let mut fails = 0usize;
        for t in &targets {
            if !is_symlink(t) {
                println!("[FAIL] not a symlink: {}", t.display());
                fails += 1;
                continue;
            }
            match fs::canonicalize(t) {
                Ok(res) if res == master_real => {
                    println!("[OK]   {} -> {}", t.display(), master_real.display());
                }
                Ok(res) => {
                    println!("[FAIL] drifted symlink: {} -> {} (expected {})", t.display(), res.display(), master_real.display());
                    fails += 1;
                }
                Err(_) => {
                    println!("[FAIL] drifted symlink: {} -> broken (expected {})", t.display(), master_real.display());
                    fails += 1;
                }
            }
        }
        if path_exists_or_symlink(&gemini_md) {
            println!("[FAIL] forbidden duplicate file exists: {}", gemini_md.display());
            fails += 1;
        }
        let overlay_state = if path_exists_or_symlink(&overlay) {
            if overlay.is_file() && fs::File::open(&overlay).is_ok() {
                println!("[OK]   private overlay present: {}", overlay.display());
                "ok"
            } else {
                println!("[FAIL] private overlay is dangling/unreadable: {}", overlay.display());
                fails += 1;
                "broken"
            }
        } else {
            println!("[INFO] no private overlay (optional): {}", overlay.display());
            "none"
        };
        let mut skills_total = 0usize;
        let mut skills_ok = 0usize;
        if skills_src.is_dir()
            && let Ok(rd) = fs::read_dir(&skills_src)
        {
            let mut files: Vec<PathBuf> = rd
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().is_some_and(|ex| ex == "md"))
                .collect();
            files.sort();
            for ssrc in files {
                skills_total += 1;
                let Ok(sreal) = fs::canonicalize(&ssrc) else { fails += 1; continue; };
                let sdst = skills_dst.join(ssrc.file_name().unwrap_or_default());
                if is_symlink(&sdst) {
                    match fs::canonicalize(&sdst) {
                        Ok(r) if r == sreal => {
                            println!("[OK]   skill {} -> {}", sdst.display(), sreal.display());
                            skills_ok += 1;
                        }
                        Ok(r) => {
                            println!("[FAIL] drifted skill symlink: {} -> {} (expected {})", sdst.display(), r.display(), sreal.display());
                            fails += 1;
                        }
                        Err(_) => {
                            println!("[FAIL] drifted skill symlink: {} -> broken (expected {})", sdst.display(), sreal.display());
                            fails += 1;
                        }
                    }
                } else if sdst.is_file() && fs::read(&sreal).ok() == fs::read(&sdst).ok() {
                    println!("[OK]   skill copy current: {}", sdst.display());
                    skills_ok += 1;
                } else {
                    println!("[FAIL] skill missing or stale: {} (expected {})", sdst.display(), sreal.display());
                    fails += 1;
                }
            }
        }
        if fails > 0 {
            println!("RULES_CHECK_FAIL failures={fails}");
            return 1;
        }
        if skills_total > 0 {
            println!(
                "RULES_CHECK_OK linked={}/{} skills={}/{} overlay={} master={}",
                targets.len(),
                targets.len(),
                skills_ok,
                skills_total,
                overlay_state,
                master_real.display()
            );
        } else {
            println!(
                "RULES_CHECK_OK linked={}/{} overlay={} master={}",
                targets.len(),
                targets.len(),
                overlay_state,
                master_real.display()
            );
        }
        return 0;
    }

    // Sync mode (idempotent)
    for t in &targets {
        if let Some(p) = t.parent() {
            let _ = fs::create_dir_all(p);
        }
        if is_symlink(t) && fs::canonicalize(t).is_ok_and(|r| r == master_real) {
            println!("[OK]   already linked: {}", t.display());
            continue;
        }
        if path_exists_or_symlink(t) && !is_symlink(t) {
            let bak = t.with_file_name(format!(
                "{}.bak.{}",
                t.file_name().unwrap_or_default().to_string_lossy(),
                timestamp_compact()
            ));
            if let Err(e) = fs::rename(t, &bak) {
                eprintln!("[FAIL] backup rename failed ({} -> {}): {e}", t.display(), bak.display());
                return 1;
            }
            println!("[BACKUP] {} -> {}", t.display(), bak.display());
        }
        if let Err(e) = make_symlink(&master_real, t) {
            eprintln!("[FAIL] {e}");
            return 1;
        }
        println!("[SYNC] linked: {} -> {}", t.display(), master_real.display());
    }
    if skills_src.is_dir()
        && let Ok(rd) = fs::read_dir(&skills_src)
    {
        let _ = fs::create_dir_all(&skills_dst);
        let mut files: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|ex| ex == "md"))
            .collect();
        files.sort();
        for ssrc in files {
            let Ok(sreal) = fs::canonicalize(&ssrc) else { continue; };
            let sdst = skills_dst.join(ssrc.file_name().unwrap_or_default());
            if is_symlink(&sdst) && fs::canonicalize(&sdst).is_ok_and(|r| r == sreal) {
                println!("[OK]   skill already linked: {}", sdst.display());
                continue;
            }
            if path_exists_or_symlink(&sdst) && !is_symlink(&sdst) && fs::read(&sreal).ok() != fs::read(&sdst).ok() {
                let bak = sdst.with_file_name(format!(
                    "{}.bak.{}",
                    sdst.file_name().unwrap_or_default().to_string_lossy(),
                    timestamp_compact()
                ));
                if let Err(e) = fs::rename(&sdst, &bak) {
                    eprintln!("[FAIL] skill backup rename failed ({} -> {}): {e}", sdst.display(), bak.display());
                    return 1;
                }
            }
            if let Err(e) = make_symlink(&sreal, &sdst) {
                eprintln!("[FAIL] {e}");
                return 1;
            }
            println!("[SYNC] skill linked: {} -> {}", sdst.display(), sreal.display());
        }
    }
    0
}

// ---------------------------------------------------------------------------
// Selftests (parity with ssh-guard.sh + scp-guard.sh + sync-agent-rules.sh)
// ---------------------------------------------------------------------------

fn test_target() -> GuardTarget {
    GuardTarget {
        alias: "win-dev".to_string(),
        ip: "203.0.113.2".to_string(),
        user: "testuser".to_string(),
    }
}

pub fn run_ssh_selftest() -> i32 {
    let tgt = test_target();
    let v = |ss: &[&str]| ss.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut pass = 0;
    let cases_ok = [
        (&["win-dev", "echo", "ok"][..], &["win-dev", "echo", "ok"][..]),
        (&["testuser@203.0.113.2", "echo", "ok"][..], &["win-dev", "echo", "ok"][..]),
        (&["203.0.113.2", "echo", "ok"][..], &["win-dev", "echo", "ok"][..]),
        (&["other-host", "echo", "ok"][..], &["other-host", "echo", "ok"][..]),
        (&["-o", "ControlMaster=no", "other-host", "echo", "ok"][..], &["-o", "ControlMaster=no", "other-host", "echo", "ok"][..]),
    ];
    for (inp, exp) in cases_ok {
        match rewrite_ssh_args(&tgt, &v(inp)) {
            Ok(got) if got == v(exp) => pass += 1,
            other => { eprintln!("FAIL ssh ok {inp:?}: {other:?}"); return 1; }
        }
    }
    let cases_blk = [
        &["-o", "ControlMaster=no", "win-dev", "echo", "ok"][..],
        &["-o", "ControlPath=none", "testuser@203.0.113.2", "echo", "ok"][..],
        &["-oControlMaster=no", "win-dev", "echo", "ok"][..],
        &["-o", "ControlMaster no", "win-dev", "echo", "ok"][..],
    ];
    for inp in cases_blk {
        if rewrite_ssh_args(&tgt, &v(inp)).is_err() {
            pass += 1;
        } else {
            eprintln!("FAIL ssh block {inp:?}");
            return 1;
        }
    }
    let empty_tgt = GuardTarget { alias: "win-dev".into(), ip: String::new(), user: String::new() };
    if rewrite_ssh_args(&empty_tgt, &v(&["-o", "ControlMaster=no", "win-dev", "echo", "ok"])).is_err() {
        pass += 1;
    } else {
        eprintln!("FAIL ssh missing config fallback");
        return 1;
    }
    println!("SELFTEST PASS: {pass} passed, 0 failed");
    0
}

pub fn run_scp_selftest() -> i32 {
    let tgt = test_target();
    let v = |ss: &[&str]| ss.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut pass = 0;
    let cases_ok = [
        (&["local.txt", "win-dev:/tmp/"][..], &["local.txt", "win-dev:/tmp/"][..]),
        (&["local.txt", "testuser@203.0.113.2:/tmp/"][..], &["local.txt", "win-dev:/tmp/"][..]),
        (&["203.0.113.2:/tmp/out.log", "./out.log"][..], &["win-dev:/tmp/out.log", "./out.log"][..]),
        (&["local.txt", "scp://testuser@203.0.113.2/tmp/"][..], &["local.txt", "scp://win-dev/tmp/"][..]),
        (&["-r", "a.txt", "b.txt", "testuser@203.0.113.2:/tmp/"][..], &["-r", "a.txt", "b.txt", "win-dev:/tmp/"][..]),
        (&["local.txt", "other-host:/tmp/"][..], &["local.txt", "other-host:/tmp/"][..]),
        (&["-o", "ControlMaster=no", "local.txt", "other-host:/tmp/"][..], &["-o", "ControlMaster=no", "local.txt", "other-host:/tmp/"][..]),
        (&["./dir/a:b.txt", "./dest/"][..], &["./dir/a:b.txt", "./dest/"][..]),
    ];
    for (inp, exp) in cases_ok {
        match rewrite_scp_args(&tgt, &v(inp)) {
            Ok(got) if got == v(exp) => pass += 1,
            other => { eprintln!("FAIL scp ok {inp:?}: {other:?}"); return 1; }
        }
    }
    let cases_blk = [
        &["-o", "ControlMaster=no", "local.txt", "win-dev:/tmp/"][..],
        &["-o", "ControlPath=none", "local.txt", "testuser@203.0.113.2:/tmp/"][..],
        &["-oControlMaster=no", "203.0.113.2:/tmp/a.txt", "./"][..],
        &["-o", "ControlMaster no", "local.txt", "win-dev:/tmp/"][..],
    ];
    for inp in cases_blk {
        if rewrite_scp_args(&tgt, &v(inp)).is_err() {
            pass += 1;
        } else {
            eprintln!("FAIL scp block {inp:?}");
            return 1;
        }
    }
    println!("SELFTEST PASS: {pass} passed, 0 failed");
    0
}

pub fn run_sync_rules_selftest() -> i32 {
    if !check_blocked_opt("ControlMaster=no") || check_blocked_opt("ControlMaster=auto") {
        return 1;
    }
    // 1. Fail closed if resolved master rules file (honoring PURE_REPO / AGENT_RULES_MASTER) is missing.
    let master = resolve_master_rules_path(&home_dir());
    if !master.is_file() {
        eprintln!("[FAIL] master rules file missing: {}", master.display());
        return 1;
    }
    // 2. Isolated temp-HOME positive + negative check (works on clean CI runners without touching real $HOME).
    let tmp = env::temp_dir().join(format!("pure-guards-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let tmp_home = tmp.join("home");
    let tmp_master = tmp.join("repo/coo/gemini/plugins/syuan-core/rules/AGENTS.md");
    let tmp_skills_src = tmp.join("repo/coo/gemini/plugins/syuan-core/skills");
    let tmp_skills_dst = tmp_home.join(".gemini/config/plugins/syuan-core/skills");
    let tmp_overlay = tmp_home.join(".gemini/config/plugins/syuan-core/rules/VOICE.local.md");
    if fs::create_dir_all(tmp_master.parent().unwrap()).is_err()
        || fs::create_dir_all(&tmp_skills_src).is_err()
        || fs::write(&tmp_master, "# rules\n").is_err()
        || fs::write(tmp_skills_src.join("demo.md"), "# demo\n").is_err()
    {
        let _ = fs::remove_dir_all(&tmp);
        return 1;
    }
    let ov_ok = SyncRulesOverrides {
        home: &tmp_home,
        master: Some(&tmp_master),
        skills_src: Some(&tmp_skills_src),
        skills_dst: Some(&tmp_skills_dst),
        overlay: Some(&tmp_overlay),
    };
    let link_rc = run_sync_rules_with_env(&[], &ov_ok);
    let ok_rc = run_sync_rules_with_env(&["--check".to_string()], &ov_ok);
    // Negative: removing one symlink must fail closed.
    let _ = fs::remove_file(tmp_home.join("CLAUDE.md"));
    let bad_link_rc = run_sync_rules_with_env(&["--check".to_string()], &ov_ok);
    // Negative: missing master file must fail closed.
    let missing_master = tmp.join("does-not-exist/AGENTS.md");
    let ov_bad = SyncRulesOverrides {
        home: &tmp_home,
        master: Some(&missing_master),
        skills_src: Some(&tmp_skills_src),
        skills_dst: Some(&tmp_skills_dst),
        overlay: Some(&tmp_overlay),
    };
    let missing_master_rc = run_sync_rules_with_env(&["--check".to_string()], &ov_bad);
    let _ = fs::remove_dir_all(&tmp);
    if link_rc != 0 || ok_rc != 0 || bad_link_rc == 0 || missing_master_rc == 0 {
        eprintln!(
            "[FAIL] sync_rules selftest: link={link_rc} ok={ok_rc} bad_link={bad_link_rc} missing_master={missing_master_rc}"
        );
        return 1;
    }
    0
}

pub fn run_check_ci_pins(args: &[String]) -> i32 {
    ci_pins::run_cli(args)
}

pub fn run_check_worktree_isolation(args: &[String]) -> i32 {
    worktree_isolation::run_cli(args)
}

pub fn run_selftest() -> i32 {
    if run_ssh_selftest() != 0 { return 1; }
    if run_scp_selftest() != 0 { return 1; }
    if run_sync_rules_selftest() != 0 { return 1; }
    if ci_pins::run_selftest() != 0 { return 1; }
    if worktree_isolation::run_selftest() != 0 { return 1; }
    println!("PURE_GUARDS_SELFTEST_OK");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_and_scp_selftests() {
        assert_eq!(run_ssh_selftest(), 0);
        assert_eq!(run_scp_selftest(), 0);
    }
}
