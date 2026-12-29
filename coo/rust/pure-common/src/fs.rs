//! Shared filesystem, home/tilde, symlink-resolved flock(2), and 0600 append helpers.

use crate::json::{JsonValue, to_json_compact};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_NB: c_int = 4;
#[cfg(unix)]
const LOCK_UN: c_int = 8;
#[cfg(unix)]
unsafe extern "C" { fn flock(fd: c_int, operation: c_int) -> c_int; }

pub fn home_dir() -> PathBuf {
    env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("~/") { return home_dir().join(rest); }
    if s == "~" { return home_dir(); }
    PathBuf::from(s)
}

pub fn resolve_real_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) { return canon; }
    let mut cur = path.to_path_buf();
    for _ in 0..16 {
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&cur)
        {
            cur = if target.is_absolute() { target } else { cur.parent().unwrap_or_else(|| Path::new(".")).join(target) };
            if let Ok(canon) = fs::canonicalize(&cur) { return canon; }
            continue;
        }
        break;
    }
    if let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
        let p = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
        if let Ok(cp) = fs::canonicalize(p) { return cp.join(name); }
    }
    cur
}

pub fn resolve_lock_path(target_path: &Path) -> PathBuf {
    let real = resolve_real_path(target_path);
    let name = real.file_name().map(|n| format!("{}.lock", n.to_string_lossy())).unwrap_or_else(|| "pure.lock".to_string());
    real.with_file_name(name)
}

pub struct FlockGuard { file: Option<File>, pub acquired: bool }
impl FlockGuard {
    pub fn acquire(lock_path: &Path, blocking: bool) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() && !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).read(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts.open(lock_path).map_err(|e| format!("open lock failed: {e}"))?;
        #[cfg(unix)]
        {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            let op = if blocking { LOCK_EX } else { LOCK_EX | LOCK_NB };
            loop {
                if unsafe { flock(file.as_raw_fd(), op) } == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if !blocking && err.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(Self { file: Some(file), acquired: false });
                }
                return Err(format!("flock failed: {err}"));
            }
        }
        Ok(Self { file: Some(file), acquired: true })
    }
}
impl Drop for FlockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.acquired && let Some(ref f) = self.file {
            unsafe { let _ = flock(f.as_raw_fd(), LOCK_UN); }
        }
    }
}

pub fn append_jsonl_0600(path: &Path, record: &JsonValue) -> Result<(), String> {
    let real = resolve_real_path(path);
    if let Some(parent) = real.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    }
    let _g = FlockGuard::acquire(&resolve_lock_path(&real), true)?;
    let mut payload = to_json_compact(record);
    payload.push('\n');
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&real).map_err(|e| format!("open failed: {e}"))?;
    #[cfg(unix)]
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    f.write_all(payload.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
    Ok(())
}
