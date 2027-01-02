//! Path normalization, tilde/`~user` expansion, POSIX realpath resolution,
//! bounded `O_NONBLOCK` + `fstat` file reading, unit matching, and protected-path matching.

use crate::pre_tool_guard::config::ProtectedRule;
use std::collections::VecDeque;
use std::env;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const SYSTEM_DIR_GUARD_EXEMPT: &[&str] = &[
    "/",
    "/etc",
    "/etc/systemd",
    "/etc/systemd/system",
    "/usr",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
];

pub const UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".timer",
    ".socket",
    ".path",
    ".mount",
    ".target",
    ".slice",
    ".scope",
    ".service.d",
];

const MAX_PASSWD_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub enum SafeReadError {
    NotFound(String),
    NotRegularFile(String),
    TooLarge { path: String, max_bytes: usize },
    Io(String),
}

impl fmt::Display for SafeReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) | Self::NotRegularFile(msg) | Self::Io(msg) => f.write_str(msg),
            Self::TooLarge { path, max_bytes } => {
                write!(f, "{path} exceeds max allowed size ({max_bytes} bytes)")
            }
        }
    }
}

/// Safely reads a regular file with `O_NONBLOCK`, `fstat` regular-file verification (eliminating
/// FIFO/device hangs and TOCTOU), and a strict byte read cap (guarding against procfs/sysfs
/// pseudo-files whose `st_size == 0` while streaming megabytes).
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SafeReadError> {
    let disp = path.display().to_string();

    // lstat first so ENOENT is distinct from broken symlinks and permission-denied parent dirs.
    if let Err(err) = fs::symlink_metadata(path) {
        return if err.kind() == ErrorKind::NotFound {
            Err(SafeReadError::NotFound(format!("{disp}: {err}")))
        } else {
            Err(SafeReadError::Io(format!("{disp}: {err}")))
        };
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(pure_common::fs::O_NONBLOCK);

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => {
            // symlink_metadata succeeded above, so NotFound on open means a broken symlink.
            if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::IsADirectory {
                return Err(SafeReadError::NotRegularFile(format!(
                    "{disp} is not a regular file"
                )));
            }
            return Err(SafeReadError::Io(format!("{disp}: {err}")));
        }
    };

    // fstat on the opened FD eliminates TOCTOU and rejects FIFOs, devices, sockets, and dirs.
    let meta = file
        .metadata()
        .map_err(|err| SafeReadError::Io(format!("{disp}: {err}")))?;
    if !meta.file_type().is_file() {
        return Err(SafeReadError::NotRegularFile(format!(
            "{disp} is not a regular file"
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(SafeReadError::TooLarge {
            path: disp,
            max_bytes,
        });
    }

    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| SafeReadError::Io(format!("{disp}: {err}")))?;
    if buf.len() > max_bytes {
        return Err(SafeReadError::TooLarge {
            path: disp,
            max_bytes,
        });
    }
    Ok(buf)
}

/// Returns the final path component matching Python `pathlib.Path(s).name`.
pub fn basename(raw: &str) -> &str {
    Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
}

fn resolve_user_home(username: &str) -> Option<String> {
    if username.is_empty() || username.contains([':', '\n', '\r', '\0']) {
        return None;
    }
    if let Ok(bytes) = read_regular_file_bounded(Path::new("/etc/passwd"), MAX_PASSWD_BYTES)
        && let Ok(text) = std::str::from_utf8(&bytes)
    {
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split(':');
            let user = fields.next().unwrap_or("");
            if user == username {
                // passwd fields: name:pw:uid:gid:gecos:home:shell
                let home = fields.nth(4).unwrap_or("");
                if !home.is_empty() {
                    return Some(home.to_string());
                }
            }
        }
    }
    // Fallback when /etc/passwd doesn't list the user (e.g. LDAP/NSS/custom test env).
    let matches_env_user = env::var("USER").ok().as_deref() == Some(username)
        || env::var("LOGNAME").ok().as_deref() == Some(username);
    if matches_env_user
        && let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return Some(home);
    }
    None
}

/// Expands leading `~`, `~/...`, and `~<user>/...` matching Python `os.path.expanduser`.
pub fn expand_tilde_str(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(after_tilde) = trimmed.strip_prefix('~') else {
        return trimmed.to_string();
    };
    let (user_part, rest_opt) = match after_tilde.find('/') {
        Some(idx) => (&after_tilde[..idx], Some(&after_tilde[idx + 1..])),
        None => (after_tilde, None),
    };
    let home = if user_part.is_empty() {
        env::var("HOME").ok().filter(|h| !h.is_empty())
    } else {
        resolve_user_home(user_part)
    };
    let Some(home) = home else {
        return trimmed.to_string();
    };
    match rest_opt {
        None => home,
        Some(rest) => {
            let h = home.trim_end_matches('/');
            if h.is_empty() {
                format!("/{rest}")
            } else {
                format!("{h}/{rest}")
            }
        }
    }
}

/// Expands tilde (`~`/`~user`) and joins relative paths with `cwd` WITHOUT collapsing `..`,
/// so `realpath_posix` resolves symlinks before `..` identically to POSIX/Linux VFS.
pub fn expand_join_path(raw: &str, cwd: &str) -> String {
    let expanded = expand_tilde_str(raw);
    if !cwd.is_empty() && !expanded.starts_with('/') {
        let base = cwd.trim_end_matches('/');
        if base.is_empty() {
            format!("/{expanded}")
        } else {
            format!("{base}/{expanded}")
        }
    } else {
        expanded
    }
}

/// Lexical POSIX path normalization matching Python `os.path.normpath`.
pub fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let leading_slashes = path.bytes().take_while(|&b| b == b'/').count();
    // POSIX preserves exactly two leading slashes (implementation-defined), collapses 3+ to 1.
    let initial_slashes = if leading_slashes == 2 {
        2
    } else if leading_slashes >= 1 {
        1
    } else {
        0
    };

    let mut comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." {
            comps.push(comp);
        } else if initial_slashes == 0 && (comps.is_empty() || comps.last() == Some(&"..")) {
            comps.push("..");
        } else if !comps.is_empty() {
            comps.pop();
        }
    }

    let mut out = String::new();
    for _ in 0..initial_slashes {
        out.push('/');
    }
    out.push_str(&comps.join("/"));
    if out.is_empty() {
        ".".to_string()
    } else {
        out
    }
}

/// Normalizes a candidate path with tilde expansion, optional `cwd` join, and POSIX `normpath`.
pub fn norm_path(raw: &str, cwd: &str) -> String {
    posix_normpath(&expand_join_path(raw, cwd))
}

/// Resolves symlinks component-by-component matching Python `os.path.realpath(path, strict=False)`.
///
/// Unlike `std::fs::canonicalize`, this resolves symlinked ancestors and dangling symlinks even
/// when the final path component does not exist on disk. Pass pre-collapsed paths so `slink/..`
/// follows `slink` before applying `..`, matching POSIX VFS traversal semantics.
pub fn realpath_posix(raw: &str) -> String {
    if raw.is_empty() {
        return env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_string());
    }
    let start_abs = if raw.starts_with('/') {
        raw.to_string()
    } else if let Ok(cd) = env::current_dir() {
        format!("{}/{raw}", cd.to_string_lossy().trim_end_matches('/'))
    } else {
        raw.to_string()
    };

    let mut resolved: Vec<String> = Vec::new();
    let mut queue: VecDeque<String> = start_abs
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let mut hops = 0usize;
    const MAX_SYMLINK_HOPS: usize = 40;

    while let Some(comp) = queue.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        let mut candidate = String::from("/");
        if !resolved.is_empty() {
            candidate.push_str(&resolved.join("/"));
            candidate.push('/');
        }
        candidate.push_str(&comp);

        if hops < MAX_SYMLINK_HOPS
            && let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&candidate)
        {
            hops += 1;
            let target_str = target.to_string_lossy();
            let target_parts: Vec<String> = target_str
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if target.is_absolute() {
                resolved.clear();
            }
            for part in target_parts.into_iter().rev() {
                queue.push_front(part);
            }
            continue;
        }
        resolved.push(comp);
    }

    if resolved.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", resolved.join("/"))
    }
}

pub fn is_under_prefix(norm: &str, real: &str, prefix_norm: &str, prefix_real: &str) -> bool {
    let pfx_norm = prefix_norm.trim_end_matches('/');
    let pfx_real = prefix_real.trim_end_matches('/');
    if pfx_norm.is_empty() {
        return false;
    }
    norm == pfx_norm
        || (norm.len() > pfx_norm.len()
            && norm.starts_with(pfx_norm)
            && norm.as_bytes()[pfx_norm.len()] == b'/')
        || real == pfx_real
        || (real.len() > pfx_real.len()
            && real.starts_with(pfx_real)
            && real.as_bytes()[pfx_real.len()] == b'/')
}

pub fn match_protected_path(
    candidate: &str,
    rules: &[ProtectedRule],
    allow_parent_dir: bool,
    is_read: bool,
    cwd: &str,
) -> Option<(String, String)> {
    if candidate.is_empty() || candidate.starts_with('-') {
        return None;
    }
    // Why: keep `expanded` uncollapsed for `realpath_posix` so `slink/../secret.conf`
    // resolves `slink` before traversing `..`, matching kernel VFS semantics (P0-2).
    let expanded = expand_join_path(candidate, cwd);
    let norm = posix_normpath(&expanded);
    let real = if expanded.starts_with('/') {
        realpath_posix(&expanded)
    } else {
        norm.clone()
    };
    let is_exempt = SYSTEM_DIR_GUARD_EXEMPT.contains(&norm.as_str());
    let norm_parent = format!("{}/", norm.trim_end_matches('/'));
    let real_parent = format!("{}/", real.trim_end_matches('/'));

    for rule in rules {
        if is_read && !rule.block_reads {
            continue;
        }
        for (idx, pp) in rule.paths.iter().enumerate() {
            let pp_real = rule
                .paths_real
                .get(idx)
                .map(String::as_str)
                .unwrap_or(pp.as_str());
            if norm == *pp || real == pp_real {
                return Some((pp.clone(), rule.reason.clone()));
            }
            if allow_parent_dir
                && !is_exempt
                && (pp.starts_with(&norm_parent) || pp_real.starts_with(&real_parent))
            {
                return Some((pp.clone(), rule.reason.clone()));
            }
        }
        for (idx, pfx) in rule.path_prefixes.iter().enumerate() {
            let pfx_real = rule
                .path_prefixes_real
                .get(idx)
                .map(String::as_str)
                .unwrap_or(pfx.as_str());
            if is_under_prefix(&norm, &real, pfx, pfx_real) {
                return Some((pfx.clone(), rule.reason.clone()));
            }
            if allow_parent_dir && !is_exempt {
                let pfx_norm = pfx.trim_end_matches('/');
                let pfx_real_trim = pfx_real.trim_end_matches('/');
                if pfx_norm.starts_with(&norm_parent) || pfx_real_trim.starts_with(&real_parent) {
                    return Some((pfx.clone(), rule.reason.clone()));
                }
            }
        }
    }
    None
}

pub fn is_remote_spec(arg: &str) -> bool {
    if arg.is_empty()
        || arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
    {
        return false;
    }
    let Some(colon) = arg.find(':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    match arg.find('/') {
        None => true,
        Some(slash) => colon < slash,
    }
}

pub fn extract_transfer_paths(
    args: &[String],
    value_flags: &[&str],
) -> (Vec<String>, Option<String>) {
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let t = args[i].as_str();
        if t == "--" {
            positionals.extend(args[i + 1..].iter().cloned());
            break;
        }
        if value_flags.contains(&t) && i + 1 < args.len() {
            i += 2;
            continue;
        }
        if value_flags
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
        positionals.push(args[i].clone());
        i += 1;
    }
    if positionals.len() < 2 {
        return (positionals, None);
    }
    let dest = positionals.pop();
    (positionals, dest)
}

pub fn unit_matches(candidate: &str, protected_unit: &str) -> bool {
    let c = candidate.trim();
    let p = protected_unit.trim();
    if c == p {
        return true;
    }
    if UNIT_SUFFIXES.iter().any(|sfx| p.ends_with(sfx)) {
        return false;
    }
    UNIT_SUFFIXES
        .iter()
        .any(|sfx| c.len() == p.len() + sfx.len() && c.starts_with(p) && c.ends_with(sfx))
}

pub fn match_protected_unit(
    candidate: &str,
    rules: &[ProtectedRule],
) -> Option<(String, String)> {
    for rule in rules {
        for pu in &rule.units {
            if unit_matches(candidate, pu) {
                return Some((pu.clone(), rule.reason.clone()));
            }
        }
    }
    None
}

/// Returns a best-effort resolved PathBuf for filesystem checks (e.g. `is_dir`), preserving
/// symlink-before-`..` traversal semantics.
pub fn resolve_fs_path(raw: &str, cwd: &str) -> PathBuf {
    let expanded = expand_join_path(raw, cwd);
    if expanded.starts_with('/') {
        PathBuf::from(realpath_posix(&expanded))
    } else {
        PathBuf::from(posix_normpath(&expanded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normpath_matches_posix() {
        assert_eq!(posix_normpath(""), ".");
        assert_eq!(posix_normpath("/"), "/");
        assert_eq!(posix_normpath("///a//b/./c/.."), "/a/b");
        assert_eq!(posix_normpath("/a/../../b"), "/b");
        assert_eq!(posix_normpath("a/../b"), "b");
        assert_eq!(posix_normpath("../a/b"), "../a/b");
        assert_eq!(posix_normpath("//double"), "//double");
    }

    #[test]
    fn tilde_user_expansion_resolves_root() {
        let root_expanded = expand_tilde_str("~root/.ssh");
        assert!(
            root_expanded.starts_with('/') && root_expanded.ends_with("/.ssh"),
            "expected ~root/.ssh to resolve to an absolute home path, got {root_expanded:?}"
        );
        assert_eq!(
            expand_tilde_str("~nonexistent_user_xyz_99999/foo"),
            "~nonexistent_user_xyz_99999/foo"
        );
    }

    #[test]
    fn remote_spec_detection() {
        assert!(is_remote_spec("host:/tmp/a"));
        assert!(is_remote_spec("user@host:file"));
        assert!(!is_remote_spec("/tmp/a:b"));
        assert!(!is_remote_spec("./a:b"));
        assert!(!is_remote_spec("../a:b"));
        assert!(!is_remote_spec("dir/a:b"));
        assert!(!is_remote_spec(":leading"));
    }

    #[test]
    fn unit_matching_rules() {
        assert!(unit_matches("demo-guard.service", "demo-guard"));
        assert!(unit_matches("demo-guard.timer", "demo-guard"));
        assert!(unit_matches("demo-guard", "demo-guard"));
        assert!(!unit_matches("demo-guard-other.service", "demo-guard"));
        assert!(!unit_matches("demo-guard.timer", "demo-guard.service"));
    }
}
