//! Shared filesystem, home/tilde, symlink-resolved flock(2), and 0600 append helpers.

use crate::json::{JsonValue, to_json_compact};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::{CString, c_char, c_int};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_NB: c_int = 4;
#[cfg(unix)]
const LOCK_UN: c_int = 8;

#[cfg(unix)]
pub const O_RDONLY: c_int = 0;
#[cfg(unix)]
pub const O_WRONLY: c_int = 1;
#[cfg(unix)]
pub const O_RDWR: c_int = 2;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
pub const O_NOFOLLOW: c_int = 0x0100;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
pub const O_NOFOLLOW: c_int = 0o100000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
pub const O_NOFOLLOW: c_int = 0o400000;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
pub const O_NONBLOCK: c_int = 0x0004;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))))]
pub const O_NONBLOCK: c_int = 0o4000;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios")))]
pub const O_DIRECTORY: c_int = 0x100000;
#[cfg(all(unix, target_os = "freebsd"))]
pub const O_DIRECTORY: c_int = 0x20000;
#[cfg(all(unix, target_os = "netbsd"))]
pub const O_DIRECTORY: c_int = 0x200000;
#[cfg(all(unix, target_os = "openbsd"))]
pub const O_DIRECTORY: c_int = 0x20000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
pub const O_DIRECTORY: c_int = 0o40000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
pub const O_DIRECTORY: c_int = 0o200000;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
pub const O_CREAT: c_int = 0x0200;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))))]
pub const O_CREAT: c_int = 0o100;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
pub const O_EXCL: c_int = 0x0800;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))))]
pub const O_EXCL: c_int = 0o200;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios")))]
pub const O_CLOEXEC: c_int = 0x1000000;
#[cfg(all(unix, target_os = "freebsd"))]
pub const O_CLOEXEC: c_int = 0x100000;
#[cfg(all(unix, target_os = "netbsd"))]
pub const O_CLOEXEC: c_int = 0x400000;
#[cfg(all(unix, target_os = "openbsd"))]
pub const O_CLOEXEC: c_int = 0x10000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))))]
pub const O_CLOEXEC: c_int = 0o2000000;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
type ModeT = u16;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))))]
type ModeT = u32;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn fchown(fd: c_int, owner: u32, group: u32) -> c_int;
    fn geteuid() -> u32;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: ModeT) -> c_int;
    fn renameat(olddirfd: c_int, oldpath: *const c_char, newdirfd: c_int, newpath: *const c_char) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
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

#[cfg(unix)]
fn cstring_component(name: &std::ffi::OsStr) -> Result<CString, String> {
    CString::new(name.as_bytes()).map_err(|_| "path component contains NUL byte".to_string())
}

#[cfg(unix)]
enum ChainError {
    NotFound(String),
    Other(String),
}

#[cfg(unix)]
impl ChainError {
    fn into_string(self) -> String {
        match self {
            Self::NotFound(s) | Self::Other(s) => s,
        }
    }
}

#[cfg(unix)]
fn open_dir_nofollow_chain_typed(
    dir: &Path,
    owner: Option<(u32, u32)>,
    create_missing: bool,
) -> Result<File, ChainError> {
    let mut is_abs = false;
    let mut normals = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ChainError::Other(format!(
                    "refusing '..' in strict path: {}",
                    dir.display()
                )));
            }
            Component::Normal(c) => normals.push(c),
            Component::Prefix(_) => {
                return Err(ChainError::Other(format!(
                    "unsupported path prefix: {}",
                    dir.display()
                )));
            }
        }
    }

    if owner.is_some() && !is_abs {
        return Err(ChainError::Other(format!(
            "refusing relative path with owner constraint: {}",
            dir.display()
        )));
    }

    let root_c = CString::new(if is_abs { "/" } else { "." }).expect("valid root path");
    let root_fd = unsafe { open(root_c.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if root_fd < 0 {
        return Err(ChainError::Other(format!(
            "open dir {} failed: {}",
            if is_abs { "/" } else { "." },
            std::io::Error::last_os_error()
        )));
    }
    let mut cur = unsafe { File::from_raw_fd(root_fd) };
    let total = normals.len();
    for (idx, name) in normals.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let c_name = cstring_component(name).map_err(ChainError::Other)?;
        let flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;
        let mut created = false;
        let next_fd = unsafe { openat(cur.as_raw_fd(), c_name.as_ptr(), flags) };
        let next_file = if next_fd >= 0 {
            unsafe { File::from_raw_fd(next_fd) }
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound && create_missing {
                let mk_rc = unsafe { mkdirat(cur.as_raw_fd(), c_name.as_ptr(), 0o700) };
                if mk_rc == 0 {
                    created = true;
                } else {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(ChainError::Other(format!(
                            "mkdir {} in {} failed: {mk_err}",
                            name.to_string_lossy(),
                            dir.display()
                        )));
                    }
                }
                let retry_fd = unsafe { openat(cur.as_raw_fd(), c_name.as_ptr(), flags) };
                if retry_fd < 0 {
                    return Err(ChainError::Other(format!(
                        "refusing symlink or non-directory ancestor {} in {}: {}",
                        name.to_string_lossy(),
                        dir.display(),
                        std::io::Error::last_os_error()
                    )));
                }
                unsafe { File::from_raw_fd(retry_fd) }
            } else if err.kind() == std::io::ErrorKind::NotFound {
                return Err(ChainError::NotFound(format!(
                    "directory {} not found in {}: {err}",
                    name.to_string_lossy(),
                    dir.display()
                )));
            } else {
                return Err(ChainError::Other(format!(
                    "refusing symlink or invalid ancestor {} in {}: {err}",
                    name.to_string_lossy(),
                    dir.display()
                )));
            }
        };

        let meta = next_file.metadata().map_err(|e| {
            ChainError::Other(format!("fstat dir {} failed: {e}", name.to_string_lossy()))
        })?;
        if !meta.is_dir() {
            return Err(ChainError::Other(format!(
                "ancestor path is not a directory: {}",
                name.to_string_lossy()
            )));
        }
        if let Some((uid, gid)) = owner {
            if created && current_euid() == 0 {
                if meta.uid() != 0 || (meta.mode() & 0o7777) != 0o700 || meta.nlink() != 2 {
                    return Err(ChainError::Other(format!(
                        "refusing fchown on unexpectedly modified directory {} (uid={}, mode={:#o}, nlink={})",
                        name.to_string_lossy(),
                        meta.uid(),
                        meta.mode() & 0o7777,
                        meta.nlink()
                    )));
                }
                fchown_file(&next_file, uid, gid).map_err(ChainError::Other)?;
            } else {
                let actual_uid = meta.uid();
                let allowed = if is_last {
                    actual_uid == uid
                } else {
                    actual_uid == uid || actual_uid == 0
                };
                if !allowed {
                    return Err(ChainError::Other(format!(
                        "owner mismatch on directory {} in {} (actual uid={actual_uid}, expected uid={uid})",
                        name.to_string_lossy(),
                        dir.display()
                    )));
                }
            }
        }
        cur = next_file;
    }

    if total == 0
        && let Some((uid, _)) = owner
    {
        let meta = cur
            .metadata()
            .map_err(|e| ChainError::Other(format!("fstat dir {} failed: {e}", dir.display())))?;
        if meta.uid() != uid {
            return Err(ChainError::Other(format!(
                "owner mismatch on directory {} (actual uid={}, expected uid={uid})",
                dir.display(),
                meta.uid()
            )));
        }
    }
    Ok(cur)
}

/// Walks `dir` component-by-component with `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`
/// so no symlink ancestor can redirect directory creation, lockfiles, or writes.
/// When `owner` is `Some((uid, gid))`, relative paths are rejected, intermediate ancestors must be
/// owned by `uid` or root (`0`), and the final directory must be owned by `uid` (freshly created dirs
/// are verified and `fchown`ed when `euid == 0`).
#[cfg(unix)]
pub fn open_dir_nofollow_chain(
    dir: &Path,
    owner: Option<(u32, u32)>,
    create_missing: bool,
) -> Result<File, String> {
    open_dir_nofollow_chain_typed(dir, owner, create_missing).map_err(ChainError::into_string)
}

#[cfg(unix)]
fn verify_leaf_nofollow_owned(parent_fd: c_int, leaf_c: &CString, leaf_disp: &str, owner_uid: u32) -> Result<(), String> {
    let fd = unsafe {
        openat(
            parent_fd,
            leaf_c.as_ptr(),
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!("refusing unsafe target {leaf_disp}: {err}"));
    }
    let f = unsafe { File::from_raw_fd(fd) };
    let meta = f
        .metadata()
        .map_err(|e| format!("fstat target {leaf_disp} failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular target: {leaf_disp}"));
    }
    if meta.nlink() != 1 {
        return Err(format!(
            "refusing hardlinked target {leaf_disp} (nlink={})",
            meta.nlink()
        ));
    }
    if meta.uid() != owner_uid {
        return Err(format!(
            "owner mismatch on target {leaf_disp} (actual uid={}, expected uid={owner_uid})",
            meta.uid()
        ));
    }
    Ok(())
}

pub fn ensure_private_dir_owned(dir: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    if owner.is_some() {
        let _ = open_dir_nofollow_chain(dir, owner, true)?;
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
                Ok(()) => {}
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
    #[cfg(unix)]
    if let Some((uid, gid)) = owner {
        let leaf_os = path
            .file_name()
            .ok_or_else(|| format!("path has no filename: {}", path.display()))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_dir = open_dir_nofollow_chain(parent, Some((uid, gid)), true)?;
        let parent_fd = parent_dir.as_raw_fd();
        let leaf_c = cstring_component(leaf_os)?;
        let leaf_disp = path.display().to_string();
        verify_leaf_nofollow_owned(parent_fd, &leaf_c, &leaf_disp, uid)?;

        let prefix = leaf_os.to_str().unwrap_or("tmp");
        let pid = std::process::id();
        let mut created: Option<(CString, File)> = None;
        for _ in 0..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let tmp_name = format!(".{prefix}.{pid}.{seq}.{nanos}.tmp");
            let tmp_c = CString::new(tmp_name.as_str()).map_err(|_| "temp name invalid".to_string())?;
            let fd = unsafe {
                openat(
                    parent_fd,
                    tmp_c.as_ptr(),
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0o600 as c_int,
                )
            };
            if fd >= 0 {
                created = Some((tmp_c, unsafe { File::from_raw_fd(fd) }));
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(format!("create temp {tmp_name} failed: {err}"));
        }
        let (tmp_c, mut file) =
            created.ok_or_else(|| format!("exhausted unique temp filenames in {}", parent.display()))?;
        let res: Result<(), String> = (|| {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod temp failed: {e}"))?;
            if current_euid() == 0 {
                fchown_file(&file, uid, gid)?;
            }
            file.write_all(content).map_err(|e| format!("write failed: {e}"))?;
            file.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
            drop(file);
            if unsafe { renameat(parent_fd, tmp_c.as_ptr(), parent_fd, leaf_c.as_ptr()) } != 0 {
                return Err(format!("rename failed: {}", std::io::Error::last_os_error()));
            }
            let _ = parent_dir.sync_all();
            Ok(())
        })();
        if res.is_err() {
            unsafe {
                let _ = unlinkat(parent_fd, tmp_c.as_ptr(), 0);
            }
        }
        return res;
    }

    let real = resolve_real_path(path);
    if let Some(parent) = real.parent() && !parent.as_os_str().is_empty() {
        ensure_private_dir_owned(parent, owner)?;
    }
    let prefix = real.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let (tmp_path, mut file) = create_unique_temp_0600(&real, false, prefix)?;
    let res: Result<(), String> = (|| {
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
    let base = if current_euid() == 0 {
        target_path.to_path_buf()
    } else {
        resolve_real_path(target_path)
    };
    let name = base.file_name().map(|n| format!("{}.lock", n.to_string_lossy())).unwrap_or_else(|| "pure.lock".to_string());
    base.with_file_name(name)
}

pub fn read_file_nofollow_owned(path: &Path, owner: Option<(u32, u32)>, max_bytes: usize) -> Result<Option<String>, String> {
    #[cfg(unix)]
    {
        let leaf_os = path
            .file_name()
            .ok_or_else(|| format!("path has no filename: {}", path.display()))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_dir = match open_dir_nofollow_chain_typed(parent, owner, false) {
            Ok(d) => d,
            Err(ChainError::NotFound(_)) => return Ok(None),
            Err(ChainError::Other(e)) => return Err(e),
        };
        let leaf_c = cstring_component(leaf_os)?;
        let fd = unsafe {
            openat(
                parent_dir.as_raw_fd(),
                leaf_c.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(format!("refusing unsafe read {}: {err}", path.display()));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .map_err(|e| format!("fstat {} failed: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("refusing non-regular file: {}", path.display()));
        }
        if meta.nlink() != 1 {
            return Err(format!(
                "refusing hardlinked file {} (nlink={})",
                path.display(),
                meta.nlink()
            ));
        }
        if let Some((uid, _)) = owner
            && meta.uid() != uid
        {
            return Err(format!(
                "owner mismatch on {} (actual uid={}, expected uid={uid})",
                path.display(),
                meta.uid()
            ));
        }
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
        if buf.len() > max_bytes {
            return Err(format!("file exceeds max size ({max_bytes} bytes): {}", path.display()));
        }
        String::from_utf8(buf)
            .map(Some)
            .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (owner, max_bytes);
        match fs::read_to_string(path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read {} failed: {e}", path.display())),
        }
    }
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
        opts.mode(0o600).custom_flags(O_NOFOLLOW | O_NONBLOCK);
        let file = opts.open(lock_path).map_err(|e| format!("open lock failed: {e}"))?;
        #[cfg(unix)]
        {
            let meta = file.metadata().map_err(|e| format!("fstat lock failed: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(format!("refusing non-regular lockfile: {}", lock_path.display()));
            }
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

    pub fn acquire_nofollow_owned(
        target_path: &Path,
        blocking: bool,
        owner: Option<(u32, u32)>,
    ) -> Result<Self, String> {
        #[cfg(unix)]
        {
            let leaf_os = target_path
                .file_name()
                .ok_or_else(|| format!("path has no filename: {}", target_path.display()))?;
            let parent = match target_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let parent_dir = open_dir_nofollow_chain(parent, owner, true)?;
            let parent_fd = parent_dir.as_raw_fd();
            if let Some((uid, _)) = owner {
                let leaf_c = cstring_component(leaf_os)?;
                verify_leaf_nofollow_owned(parent_fd, &leaf_c, &target_path.display().to_string(), uid)?;
            } else {
                let leaf_c = cstring_component(leaf_os)?;
                let fd = unsafe {
                    openat(
                        parent_fd,
                        leaf_c.as_ptr(),
                        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                    )
                };
                if fd >= 0 {
                    let f = unsafe { File::from_raw_fd(fd) };
                    let meta = f.metadata().map_err(|e| format!("fstat target failed: {e}"))?;
                    if !meta.file_type().is_file() {
                        return Err(format!("refusing non-regular target: {}", target_path.display()));
                    }
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(format!("refusing unsafe target {}: {err}", target_path.display()));
                    }
                }
            }
            let lock_name = format!("{}.lock", leaf_os.to_string_lossy());
            let lock_c = CString::new(lock_name.as_str()).map_err(|_| "lock name invalid".to_string())?;
            let create_fd = unsafe {
                openat(
                    parent_fd,
                    lock_c.as_ptr(),
                    O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                    0o600 as c_int,
                )
            };
            let (file, created) = if create_fd >= 0 {
                (unsafe { File::from_raw_fd(create_fd) }, true)
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(format!("open lock {lock_name} failed: {err}"));
                }
                let open_fd = unsafe {
                    openat(
                        parent_fd,
                        lock_c.as_ptr(),
                        O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                    )
                };
                if open_fd < 0 {
                    return Err(format!(
                        "refusing unsafe lock {lock_name}: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                (unsafe { File::from_raw_fd(open_fd) }, false)
            };
            let meta = file.metadata().map_err(|e| format!("fstat lock failed: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(format!("refusing non-regular lockfile: {lock_name}"));
            }
            if meta.nlink() != 1 {
                return Err(format!(
                    "refusing hardlinked lockfile {lock_name} (nlink={})",
                    meta.nlink()
                ));
            }
            if let Some((uid, gid)) = owner {
                if created && current_euid() == 0 {
                    fchown_file(&file, uid, gid)?;
                } else if meta.uid() != uid {
                    return Err(format!(
                        "owner mismatch on lockfile {lock_name} (actual uid={}, expected uid={uid})",
                        meta.uid()
                    ));
                }
            }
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
            Ok(Self { file: Some(file), acquired: true })
        }
        #[cfg(not(unix))]
        {
            let _ = owner;
            let lock_path = resolve_lock_path(target_path);
            Self::acquire(&lock_path, blocking)
        }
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
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        opts.open(&real).map_err(|e| format!("open failed: {e}"))?
    };
    let meta = f.metadata().map_err(|e| format!("fstat failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular file: {}", real.display()));
    }
    #[cfg(unix)]
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    f.write_all(payload.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
    Ok(())
}
