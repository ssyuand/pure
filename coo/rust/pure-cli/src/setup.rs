//! Native zero-dependency Rust user setup & dotfile sync (`pure setup [--check|--dry-run]`).
//!
//! Replaces the non-root user flow of `launch.sh`:
//! - Verifies prerequisites (`git`, `curl`, `openssl`, `tmux`, optional `fzf`, `ffmpeg`).
//! - Ensures user directories (`~/.local/bin`, `~/.config/debian`, `~/.config/systemd/user`,
//!   `~/.local/state/{assistant,tmux-ai}` mode `0700`).
//! - Syncs dotfiles, user systemd units, and Gemini skills with backups under
//!   `~/.config/debian/.backups/` before overwriting changed files.
//! - Ensures `~/.bashrc` sources `.config/debian/bashrc`.
//! - Reports installed Rust binaries & `tmux-hub -> pure-hub` link status.
//! - Never restarts `chief-core.service` or touches `~/.config/debian/chief-portal`.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const REQUIRED_TOOLS: [&str; 4] = ["git", "curl", "openssl", "tmux"];
const OPTIONAL_TOOLS: [&str; 2] = ["fzf", "ffmpeg"];
const CORE_BINS: [&str; 4] = ["pure", "pure-discord", "pure-hub", "pure-slim"];

const DEBIAN_DOTFILES: [&str; 4] = [
    "tmux.conf",
    "chief-tmux.conf",
    "bashrc",
    "assistant-brief.md",
];

#[cfg(target_os = "linux")]
const USER_SYSTEMD_UNITS: [&str; 13] = [
    "chief-discord.service",
    "tmux-fleet-patrol.service",
    "tmux-fleet-patrol.timer",
    "chief-proactive.service",
    "chief-proactive.timer",
    "agy-model-watch.service",
    "agy-model-watch.timer",
    "chief-context-backup.service",
    "chief-context-backup.timer",
    "chief-auto-compact.service",
    "chief-auto-compact.timer",
    "pure-reflect.service",
    "pure-reflect.path",
];

#[cfg(target_os = "linux")]
const ENABLE_TIMERS: [&str; 3] = [
    "agy-model-watch.timer",
    "chief-context-backup.timer",
    "chief-auto-compact.timer",
];

#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub check: bool,
    pub dry_run: bool,
    pub repo_dir: PathBuf,
    pub home_dir: PathBuf,
    pub path_env: Option<String>,
}

impl SetupOptions {
    pub fn from_env(check: bool, dry_run: bool) -> Self {
        Self {
            check,
            dry_run,
            repo_dir: crate::detect_pure_repo(),
            home_dir: crate::home_dir(),
            path_env: env::var("PATH").ok(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupItem {
    pub category: &'static str,
    pub status: &'static str, // "OK" | "SYNC" | "DRIFT" | "WARN" | "FAIL"
    pub detail: String,
}

fn find_in_path(tool: &str, path_env: Option<&str>) -> bool {
    let Some(raw) = path_env else {
        return false;
    };
    for dir in raw.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(tool);
        if is_exec(&cand) {
            return true;
        }
    }
    false
}

fn is_exec(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn ensure_dir(path: &Path, mode: u32, mutate: bool) -> Result<&'static str, String> {
    if path.is_dir() {
        return Ok("OK");
    }
    if !mutate {
        return Ok("DRIFT");
    }
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(mode);
        builder
            .create(path)
            .map_err(|e| format!("mkdir {} failed: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::create_dir_all(path).map_err(|e| format!("mkdir {} failed: {e}", path.display()))?;
    }
    Ok("SYNC")
}

fn fsync_dir(dir: &Path) -> Result<(), String> {
    let f = File::open(dir).map_err(|e| format!("open dir {} failed: {e}", dir.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync dir {} failed: {e}", dir.display()))?;
    Ok(())
}

fn next_backup_path(backup_dir: &Path, name: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let base = backup_dir.join(format!("{name}.bak.{ts}"));
    if fs::symlink_metadata(&base).is_err() {
        return base;
    }
    let mut seq: u64 = 1;
    loop {
        let cand = backup_dir.join(format!("{name}.bak.{ts}-{seq}"));
        if fs::symlink_metadata(&cand).is_err() {
            return cand;
        }
        seq += 1;
    }
}

fn write_atomic_file(dst: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    }
    let fname = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let (tmp_path, mut file) = loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let cand = parent.join(format!(".{fname}.stage.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(mode);
        match opts.open(&cand) {
            Ok(f) => break (cand, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp {} failed: {e}", cand.display())),
        }
    };
    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {} failed: {e}", tmp_path.display()))?;
        file.write_all(content)
            .map_err(|e| format!("write {} failed: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("fsync {} failed: {e}", tmp_path.display()))?;
        drop(file);
        fs::rename(&tmp_path, dst)
            .map_err(|e| format!("rename {} -> {} failed: {e}", tmp_path.display(), dst.display()))?;
        fsync_dir(parent)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn replace_symlink_atomic(target: &Path, dst: &Path) -> Result<(), String> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("link");
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_link = parent.join(format!(".{fname}.sym.{pid}.{seq}"));
    let _ = fs::remove_file(&tmp_link);
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, &tmp_link)
        .map_err(|e| format!("symlink {} failed: {e}", tmp_link.display()))?;
    if let Err(e) = fs::rename(&tmp_link, dst) {
        let _ = fs::remove_file(&tmp_link);
        return Err(format!("rename symlink {} -> {} failed: {e}", tmp_link.display(), dst.display()));
    }
    fsync_dir(parent)
}

fn backup_and_install(
    src: &Path,
    dst: &Path,
    backup_dir: &Path,
    mode: u32,
    mutate: bool,
) -> Result<&'static str, String> {
    let src_bytes = fs::read(src).map_err(|e| format!("read {} failed: {e}", src.display()))?;
    let existing: Option<(Vec<u8>, u32)> = match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink destination: {}", dst.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!("refusing non-regular destination: {}", dst.display()));
            }
            let dst_bytes = fs::read(dst)
                .map_err(|e| format!("read {} failed: {e}", dst.display()))?;
            if dst_bytes == src_bytes {
                return Ok("OK");
            }
            #[cfg(unix)]
            let old_mode = meta.permissions().mode() & 0o7777;
            #[cfg(not(unix))]
            let old_mode = mode;
            Some((dst_bytes, old_mode))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("metadata {} failed: {e}", dst.display())),
    };
    if !mutate {
        return Ok("DRIFT");
    }
    if let Some(parent) = dst.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    }
    if let Some((old_bytes, bak_mode)) = existing {
        fs::create_dir_all(backup_dir)
            .map_err(|e| format!("mkdir {} failed: {e}", backup_dir.display()))?;
        let name = dst
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("dotfile");
        let bak = next_backup_path(backup_dir, name);
        write_atomic_file(&bak, &old_bytes, bak_mode)?;
    }
    write_atomic_file(dst, &src_bytes, mode)?;
    Ok("SYNC")
}

pub fn check_prereqs(path_env: Option<&str>) -> Vec<SetupItem> {
    let mut items = Vec::new();
    for tool in REQUIRED_TOOLS {
        let ok = find_in_path(tool, path_env);
        items.push(SetupItem {
            category: "prereq",
            status: if ok { "OK" } else { "FAIL" },
            detail: if ok {
                format!("{tool} available")
            } else {
                format!("missing required tool: {tool}")
            },
        });
    }
    for tool in OPTIONAL_TOOLS {
        let ok = find_in_path(tool, path_env);
        items.push(SetupItem {
            category: "prereq",
            status: if ok { "OK" } else { "WARN" },
            detail: if ok {
                format!("{tool} available (optional)")
            } else {
                format!("missing optional tool: {tool}")
            },
        });
    }
    items
}

pub fn run_setup(opts: &SetupOptions) -> Result<(Vec<SetupItem>, i32), String> {
    let mutate = !opts.check && !opts.dry_run;
    let mut items = check_prereqs(opts.path_env.as_deref());

    let local_bin = opts.home_dir.join(".local/bin");
    let debian_dir = opts.home_dir.join(".config/debian");
    let backup_dir = debian_dir.join(".backups");
    let systemd_user = opts.home_dir.join(".config/systemd/user");
    let state_assistant = opts.home_dir.join(".local/state/assistant");
    let state_tmux = opts.home_dir.join(".local/state/tmux-ai");

    for (dir, mode, label) in [
        (&local_bin, 0o755, "~/.local/bin"),
        (&debian_dir, 0o755, "~/.config/debian"),
        (&systemd_user, 0o755, "~/.config/systemd/user"),
        (&state_assistant, 0o700, "~/.local/state/assistant"),
        (&state_tmux, 0o700, "~/.local/state/tmux-ai"),
    ] {
        let st = ensure_dir(dir, mode, mutate)?;
        items.push(SetupItem {
            category: "dir",
            status: if st == "DRIFT" && opts.check {
                "WARN"
            } else {
                st
            },
            detail: format!("{label} ({st})"),
        });
    }

    // Core Rust binaries check
    for bin in CORE_BINS {
        let p = local_bin.join(bin);
        let ok = is_exec(&p);
        items.push(SetupItem {
            category: "bin",
            status: if ok { "OK" } else { "FAIL" },
            detail: if ok {
                format!("~/.local/bin/{bin} installed")
            } else {
                format!("missing core binary: ~/.local/bin/{bin}")
            },
        });
    }

    // Ensure tmux-hub symlink points to pure-hub when pure-hub is installed
    let pure_hub = local_bin.join("pure-hub");
    let tmux_hub_link = local_bin.join("tmux-hub");
    if is_exec(&pure_hub) {
        let link_ok = fs::symlink_metadata(&tmux_hub_link)
            .is_ok_and(|m| m.file_type().is_symlink())
            && fs::read_link(&tmux_hub_link)
                .is_ok_and(|t| t == Path::new("pure-hub") || t == pure_hub);
        if link_ok {
            items.push(SetupItem {
                category: "bin",
                status: "OK",
                detail: "~/.local/bin/tmux-hub -> pure-hub".into(),
            });
        } else if mutate {
            replace_symlink_atomic(Path::new("pure-hub"), &tmux_hub_link)?;
            items.push(SetupItem {
                category: "bin",
                status: "SYNC",
                detail: "linked ~/.local/bin/tmux-hub -> pure-hub".into(),
            });
        } else {
            items.push(SetupItem {
                category: "bin",
                status: "DRIFT",
                detail: "~/.local/bin/tmux-hub not linked to pure-hub".into(),
            });
        }
    }

    // Dotfiles under coo/debian
    let src_debian = opts.repo_dir.join("coo/debian");
    for f in DEBIAN_DOTFILES {
        let src = src_debian.join(f);
        if !src.is_file() {
            continue;
        }
        let dst = debian_dir.join(f);
        let st = backup_and_install(&src, &dst, &backup_dir, 0o644, mutate)?;
        items.push(SetupItem {
            category: "dotfile",
            status: st,
            detail: format!("~/.config/debian/{f}"),
        });
    }

    // User systemd units (Linux)
    #[cfg(target_os = "linux")]
    for u in USER_SYSTEMD_UNITS {
        let src = src_debian.join(u);
        if !src.is_file() {
            continue;
        }
        let dst = systemd_user.join(u);
        let st = backup_and_install(&src, &dst, &backup_dir, 0o644, mutate)?;
        items.push(SetupItem {
            category: "unit",
            status: st,
            detail: format!("~/.config/systemd/user/{u}"),
        });
    }

    // ~/.tmux.conf and ~/.gitconfig (only install .gitconfig when absent)
    let src_tmux = opts.repo_dir.join("coo/.tmux.conf");
    if src_tmux.is_file() {
        let st = backup_and_install(
            &src_tmux,
            &opts.home_dir.join(".tmux.conf"),
            &backup_dir,
            0o644,
            mutate,
        )?;
        items.push(SetupItem {
            category: "dotfile",
            status: st,
            detail: "~/.tmux.conf".into(),
        });
    }
    let src_gitcfg = opts.repo_dir.join("coo/.gitconfig");
    let dst_gitcfg = opts.home_dir.join(".gitconfig");
    if src_gitcfg.is_file() && !dst_gitcfg.exists() {
        let st = backup_and_install(&src_gitcfg, &dst_gitcfg, &backup_dir, 0o644, mutate)?;
        items.push(SetupItem {
            category: "dotfile",
            status: st,
            detail: "~/.gitconfig (initial)".into(),
        });
    }

    // Gemini plugin manifest and skills
    let src_plugin = opts
        .repo_dir
        .join("coo/gemini/plugins/syuan-core/plugin.json");
    if src_plugin.is_file() {
        let dst = opts
            .home_dir
            .join(".gemini/config/plugins/syuan-core/plugin.json");
        let st = backup_and_install(&src_plugin, &dst, &backup_dir, 0o644, mutate)?;
        items.push(SetupItem {
            category: "skill",
            status: st,
            detail: "syuan-core/plugin.json".into(),
        });
    }
    let src_skills = opts.repo_dir.join("coo/gemini/plugins/syuan-core/skills");
    if src_skills.is_dir()
        && let Ok(entries) = fs::read_dir(&src_skills)
    {
        let mut skill_files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md"))
            .collect();
        skill_files.sort();
        for sf in skill_files {
            if let Some(name) = sf.file_name() {
                let dst = opts
                    .home_dir
                    .join(".gemini/config/plugins/syuan-core/skills")
                    .join(name);
                let st = backup_and_install(&sf, &dst, &backup_dir, 0o644, mutate)?;
                items.push(SetupItem {
                    category: "skill",
                    status: st,
                    detail: format!("skills/{}", name.to_string_lossy()),
                });
            }
        }
    }

    // ~/.bashrc sourcing line
    let bashrc = opts.home_dir.join(".bashrc");
    let source_line = "[[ -r \"$HOME/.config/debian/bashrc\" ]] && source \"$HOME/.config/debian/bashrc\"";
    let bashrc_mode = match fs::symlink_metadata(&bashrc) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink destination: {}", bashrc.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!("refusing non-regular destination: {}", bashrc.display()));
            }
            #[cfg(unix)]
            {
                meta.permissions().mode() & 0o7777
            }
            #[cfg(not(unix))]
            {
                0o644
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0o644,
        Err(e) => return Err(format!("metadata {} failed: {e}", bashrc.display())),
    };
    let bashrc_txt = match fs::read_to_string(&bashrc) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("read {} failed: {e}", bashrc.display())),
    };
    if bashrc_txt.contains(".config/debian/bashrc") {
        items.push(SetupItem {
            category: "shell",
            status: "OK",
            detail: "~/.bashrc sources .config/debian/bashrc".into(),
        });
    } else if mutate {
        let mut next = bashrc_txt;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push('\n');
        next.push_str(source_line);
        next.push('\n');
        write_atomic_file(&bashrc, next.as_bytes(), bashrc_mode)?;
        items.push(SetupItem {
            category: "shell",
            status: "SYNC",
            detail: "added .config/debian/bashrc source line to ~/.bashrc".into(),
        });
    } else {
        items.push(SetupItem {
            category: "shell",
            status: "DRIFT",
            detail: "~/.bashrc missing .config/debian/bashrc source line".into(),
        });
    }

    // Apply live post-sync hooks only when mutating (never touch chief-core.service or chief-portal).
    if mutate {
        let sync_rules = local_bin.join("sync-agent-rules");
        let master = opts
            .repo_dir
            .join("coo/gemini/plugins/syuan-core/rules/AGENTS.md");
        if is_exec(&sync_rules) && master.is_file() {
            let ok = Command::new(&sync_rules)
                .env("AGENT_RULES_MASTER", &master)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            items.push(SetupItem {
                category: "rules",
                status: if ok { "OK" } else { "WARN" },
                detail: if ok {
                    "sync-agent-rules ok".into()
                } else {
                    "sync-agent-rules reported drift".into()
                },
            });
        }

        #[cfg(target_os = "linux")]
        if find_in_path("systemctl", opts.path_env.as_deref()) {
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            for tmr in ENABLE_TIMERS {
                if systemd_user.join(tmr).is_file() {
                    let ok = Command::new("systemctl")
                        .args(["--user", "enable", "--now", tmr])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    items.push(SetupItem {
                        category: "systemd",
                        status: if ok { "OK" } else { "WARN" },
                        detail: format!("enable --now {tmr}"),
                    });
                }
            }
        }

        // Reload tmux config only if server is already running.
        let tmux_conf = opts.home_dir.join(".tmux.conf");
        if find_in_path("tmux", opts.path_env.as_deref()) && tmux_conf.is_file() {
            let server_up = Command::new("tmux")
                .arg("info")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if server_up {
                let ok = Command::new("tmux")
                    .args(["source-file", &tmux_conf.to_string_lossy()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                items.push(SetupItem {
                    category: "tmux",
                    status: if ok { "OK" } else { "WARN" },
                    detail: "tmux source-file ~/.tmux.conf".into(),
                });
            }
        }
    }

    let fails = items.iter().filter(|it| it.status == "FAIL").count();
    Ok((items, if fails > 0 { 1 } else { 0 }))
}

pub fn cmd_setup(args: &[String]) -> i32 {
    let mut check = false;
    let mut dry_run = false;
    for arg in args {
        match arg.as_str() {
            "--check" => check = true,
            "--dry-run" => dry_run = true,
            "-h" | "--help" => {
                println!("usage: pure setup [--check | --dry-run]");
                return 0;
            }
            other => {
                eprintln!("ERROR: unknown setup flag: {other} (expected --check or --dry-run)");
                return 2;
            }
        }
    }
    let opts = SetupOptions::from_env(check, dry_run);
    let mode = if check {
        "check"
    } else if dry_run {
        "dry-run"
    } else {
        "apply"
    };
    match run_setup(&opts) {
        Ok((items, rc)) => {
            println!("PURE SETUP ({mode})");
            let (mut ok, mut sync, mut drift, mut warn, mut fail) = (0usize, 0usize, 0usize, 0usize, 0usize);
            for it in &items {
                match it.status {
                    "OK" => ok += 1,
                    "SYNC" => sync += 1,
                    "DRIFT" => drift += 1,
                    "WARN" => warn += 1,
                    _ => fail += 1,
                }
                if it.status != "OK" || check || dry_run {
                    println!("  [{:<5}] {:<8} {}", it.status, it.category, it.detail);
                }
            }
            println!(
                "SETUP_{} ok={ok} sync={sync} drift={drift} warn={warn} fail={fail}",
                if rc == 0 { "OK" } else { "FAIL" }
            );
            rc
        }
        Err(err) => {
            eprintln!("ERROR: pure setup failed: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SETUP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let seq = SETUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!(
            "pure-setup-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_repo(repo: &Path) {
        let deb = repo.join("coo/debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(deb.join("tmux.conf"), "# new tmux conf\n").unwrap();
        fs::write(deb.join("bashrc"), "# new bashrc\n").unwrap();
        fs::write(repo.join("coo/.tmux.conf"), "source-file ~/.config/debian/tmux.conf\n").unwrap();
    }

    fn seed_core_bins(home: &Path) {
        let lb = home.join(".local/bin");
        fs::create_dir_all(&lb).unwrap();
        for b in CORE_BINS {
            let p = lb.join(b);
            fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn check_reports_missing_prereq_and_missing_bins_read_only() {
        let root = temp_root("missing");
        let repo = root.join("repo");
        let home = root.join("home");
        seed_repo(&repo);
        fs::create_dir_all(&home).unwrap();

        let opts = SetupOptions {
            check: true,
            dry_run: false,
            repo_dir: repo,
            home_dir: home.clone(),
            path_env: Some("/nonexistent/bin".to_string()),
        };
        let (items, rc) = run_setup(&opts).unwrap();
        assert_eq!(rc, 1);
        assert!(items.iter().any(|i| i.category == "prereq" && i.status == "FAIL"));
        assert!(items.iter().any(|i| i.category == "bin" && i.status == "FAIL"));
        assert!(!home.join(".config/debian/tmux.conf").exists(), "--check must be read-only");
        assert!(!home.join(".bashrc").exists(), "--check must not create .bashrc");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dry_run_makes_no_changes_and_apply_backs_up_then_idempotent() {
        let root = temp_root("apply");
        let repo = root.join("repo");
        let home = root.join("home");
        seed_repo(&repo);
        seed_core_bins(&home);

        let old_deb = home.join(".config/debian");
        fs::create_dir_all(&old_deb).unwrap();
        fs::write(old_deb.join("tmux.conf"), "# old tmux conf\n").unwrap();

        // dry-run reports DRIFT without modifying disk
        let dry_opts = SetupOptions {
            check: false,
            dry_run: true,
            repo_dir: repo.clone(),
            home_dir: home.clone(),
            path_env: Some("/nonexistent/bin".to_string()),
        };
        let (dry_items, _) = run_setup(&dry_opts).unwrap();
        assert!(dry_items.iter().any(|i| i.status == "DRIFT" && i.detail.contains("tmux.conf")));
        assert_eq!(fs::read_to_string(old_deb.join("tmux.conf")).unwrap(), "# old tmux conf\n");
        assert!(!old_deb.join(".backups").exists());

        // apply syncs dotfiles, creates backup, links tmux-hub -> pure-hub, updates .bashrc
        let apply_opts = SetupOptions {
            check: false,
            dry_run: false,
            repo_dir: repo.clone(),
            home_dir: home.clone(),
            path_env: Some("/nonexistent/bin".to_string()),
        };
        let (ap_items, _) = run_setup(&apply_opts).unwrap();
        assert!(ap_items.iter().any(|i| i.status == "SYNC" && i.detail.contains("tmux.conf")));
        assert_eq!(fs::read_to_string(old_deb.join("tmux.conf")).unwrap(), "# new tmux conf\n");
        assert!(old_deb.join(".backups").is_dir());
        assert!(fs::read_to_string(home.join(".bashrc")).unwrap().contains(".config/debian/bashrc"));
        #[cfg(unix)]
        assert!(fs::symlink_metadata(home.join(".local/bin/tmux-hub")).unwrap().file_type().is_symlink());

        // second apply is idempotent (zero SYNC items)
        let (ap2_items, _) = run_setup(&apply_opts).unwrap();
        assert!(
            ap2_items.iter().all(|i| i.status != "SYNC"),
            "second run should be idempotent, got {ap2_items:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
