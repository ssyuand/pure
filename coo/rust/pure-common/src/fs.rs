//! Shared filesystem, home/tilde, symlink-resolved flock(2), and 0600 append helpers.

use crate::json::{JsonValue, to_json_compact};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_NB: c_int = 4;
#[cfg(unix)]
const LOCK_UN: c_int = 8;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
pub const O_NOFOLLOW: c_int = 0x0100;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
pub const O_NOFOLLOW: c_int = 0o100000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
pub const O_NOFOLLOW: c_int = 0o400000;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn fchown(fd: c_int, owner: u32, group: u32) -> c_int;
    fn geteuid() -> u32;
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
pub fn current_euid() -> u32 {
    unsafe { geteuid() }
}

#[cfg(not(unix))]
pub fn current_euid() -> u32 {
    1000
}

pub fn fchown_file(file: &File, uid: u32, gid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        if unsafe { fchown(file.as_raw_fd(), uid, gid) } != 0 {
            return Err(format!("fchown failed: {}", std::io::Error::last_os_error()));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, uid, gid);
    }
    Ok(())
}

pub fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn ensure_private_dir_owned(dir: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink directory: {}", dir.display()));
        }
        if !meta.is_dir() {
            return Err(format!("path is not a directory: {}", dir.display()));
        }
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && fs::symlink_metadata(cur).is_err() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    missing.reverse();
    for d in missing {
        #[cfg(unix)]
        {
            match fs::DirBuilder::new().mode(0o700).create(&d) {
                Ok(()) => {
                    if let Some((uid, gid)) = owner && current_euid() == 0 {
                        let meta = fs::symlink_metadata(&d)
                            .map_err(|e| format!("lstat dir {} failed: {e}", d.display()))?;
                        if !meta.file_type().is_dir() {
                            return Err(format!("created path is not a directory: {}", d.display()));
                        }
                        let mut opts = OpenOptions::new();
                        opts.read(true).custom_flags(O_NOFOLLOW);
                        let df = opts.open(&d).map_err(|e| format!("open dir {} failed: {e}", d.display()))?;
                        let fmeta = df.metadata().map_err(|e| format!("fstat dir {} failed: {e}", d.display()))?;
                        if !fmeta.is_dir() {
                            return Err(format!("opened path is not a directory: {}", d.display()));
                        }
                        fchown_file(&df, uid, gid)?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&d)
                        .map_err(|le| format!("lstat dir {} failed: {le}", d.display()))?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(format!("existing path is not a non-symlink directory: {}", d.display()));
                    }
                }
                Err(e) => return Err(format!("mkdir {} failed: {e}", d.display())),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = owner;
            match fs::create_dir(&d) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && d.is_dir() => {}
                Err(e) => return Err(format!("mkdir {} failed: {e}", d.display())),
            }
        }
    }
    Ok(())
}

pub fn create_unique_temp_0600(target_or_dir: &Path, is_dir: bool, prefix: &str) -> Result<(PathBuf, File), String> {
    let parent = if is_dir {
        target_or_dir
    } else {
        match target_or_dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    };
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let cand = parent.join(format!(".{prefix}.{pid}.{seq}.{nanos}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
        match opts.open(&cand) {
            Ok(file) => {
                #[cfg(unix)]
                if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                    drop(file);
                    let _ = fs::remove_file(&cand);
                    return Err(format!("chmod temp failed: {e}"));
                }
                return Ok((cand, file));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp {} failed: {e}", cand.display())),
        }
    }
    Err(format!("exhausted unique temp filenames in {}", parent.display()))
}

pub fn write_atomic_0600_owned(path: &Path, content: &[u8], owner: Option<(u32, u32)>) -> Result<(), String> {
    let real = resolve_real_path(path);
    if let Some(parent) = real.parent() && !parent.as_os_str().is_empty() {
        ensure_private_dir_owned(parent, owner)?;
    }
    let prefix = real.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let (tmp_path, mut file) = create_unique_temp_0600(&real, false, prefix)?;
    let res: Result<(), String> = (|| {
        #[cfg(unix)]
        if let Some((uid, gid)) = owner && current_euid() == 0 {
            fchown_file(&file, uid, gid)?;
        }
        file.write_all(content).map_err(|e| format!("write failed: {e}"))?;
        file.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp_path, &real).map_err(|e| format!("rename failed: {e}"))?;
        sync_parent_dir(&real);
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

pub fn write_atomic_0600(path: &Path, content: &[u8]) -> Result<(), String> {
    write_atomic_0600_owned(path, content, None)
}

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
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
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

    pub fn fchown(&self, uid: u32, gid: u32) -> Result<(), String> {
        if let Some(ref f) = self.file {
            fchown_file(f, uid, gid)?;
        }
        Ok(())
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
    let mut f = {
        #[cfg(unix)]
        opts.custom_flags(O_NOFOLLOW);
        opts.open(&real).map_err(|e| format!("open failed: {e}"))?
    };
    #[cfg(unix)]
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    f.write_all(payload.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
    Ok(())
}
