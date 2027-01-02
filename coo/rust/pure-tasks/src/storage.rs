//! Dirfd-pinned (`openat`/`mkdirat`/`renameat`/`unlinkat`/`flock`) storage primitives
//! for `pure-tasks` and `pure-task-dispatcher`.
//!
//! Security & macOS/Linux portability invariants:
//! - Pins the resolved parent directory to an open directory file descriptor (`O_DIRECTORY | O_CLOEXEC`)
//!   and performs EVERY leaf open, lockfile open, atomic temp creation, rename, and error-path unlink
//!   strictly via `openat`/`renameat`/`unlinkat` against `parent_fd` (eliminating path-based TOCTOU).
//! - For ledger/events/state paths, canonicalizes existing ancestor directories (so macOS `/tmp -> /private/tmp`
//!   and `/var -> /private/var` or `--ledger <symlink-dir>/tasks.jsonl` work cleanly) while strictly
//!   refusing symlink/FIFO/hardlinked leaf and lockfile targets via `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
//!   and `fstat` (`S_ISREG`).
//! - For `mirror --dst`, enforces strict symlink-parent refusal via `validate_dst_path` before pinning
//!   so `sym_parent/m.jsonl` and `sym_parent/new_sub/m.jsonl` fail closed without creating directories.

use pure_common::sha256::sha256_reader;
use pure_fsm::redact_secrets;
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use pure_common::fs::{
    O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
};
#[cfg(unix)]
use std::ffi::{CString, OsStr, c_char, c_int};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};

#[cfg(unix)]
const LOCK_EX: c_int = 2;
#[cfg(unix)]
const LOCK_UN: c_int = 8;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )
))]
const O_APPEND: c_int = 0x0008;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
const O_APPEND: c_int = 0o2000;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
const ELOOP_ERRNO: i32 = 62;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))))]
const ELOOP_ERRNO: i32 = 40;

#[cfg(unix)]
const ENXIO_ERRNO: i32 = 6;

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
pub type ModeT = u16;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))))]
pub type ModeT = u32;

#[cfg(unix)]
unsafe extern "C" {
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: ModeT) -> c_int;
    fn renameat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
    ) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    Symlink(String),
    NonRegular(String),
    SizeLimit(String),
    Io(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Symlink(m)
            | StorageError::NonRegular(m)
            | StorageError::SizeLimit(m)
            | StorageError::Io(m) => f.write_str(m),
        }
    }
}

impl Error for StorageError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStatKey {
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub size: u64,
    pub ino: u64,
}

fn map_open_err(path: &Path, label: &str, err: io::Error) -> StorageError {
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        if code == ELOOP_ERRNO {
            return StorageError::Symlink(redact_secrets(&format!(
                "refusing symlink for {label}: {}",
                path.display()
            )));
        }
        if code == ENXIO_ERRNO {
            return StorageError::NonRegular(redact_secrets(&format!(
                "refusing non-regular file for {label}: {}",
                path.display()
            )));
        }
    }
    StorageError::Io(redact_secrets(&format!(
        "cannot open {label} {}: {err}",
        path.display()
    )))
}

#[cfg(unix)]
fn cstring_os(os: &OsStr) -> Result<CString, StorageError> {
    CString::new(os.as_bytes()).map_err(|_| StorageError::Io("path contains NUL byte".to_string()))
}

#[cfg(unix)]
fn leaf_cstring(path: &Path, label: &str) -> Result<CString, StorageError> {
    let leaf = path.file_name().ok_or_else(|| {
        StorageError::NonRegular(redact_secrets(&format!(
            "invalid {label} path (missing filename): {}",
            path.display()
        )))
    })?;
    if leaf == "." || leaf == ".." {
        return Err(StorageError::NonRegular(redact_secrets(&format!(
            "invalid {label} filename: {}",
            path.display()
        ))));
    }
    cstring_os(leaf)
}

/// Pins the parent directory of `path` to a directory fd (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
///
/// - When `create_missing == false`: returns `Ok(None)` if the parent directory does not exist.
/// - When `create_missing == true`: canonicalizes the closest existing ancestor directory (safely
///   supporting macOS `/tmp -> /private/tmp` and `/var -> /private/var`), pins it, and creates
///   each missing child directory via `mkdirat(cur_fd, name, 0o700 as ModeT)` + `openat(..., O_NOFOLLOW | O_DIRECTORY)`.
#[cfg(unix)]
fn pin_parent_dir(
    path: &Path,
    create_missing: bool,
    label: &str,
) -> Result<Option<File>, StorageError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    if let Ok(canon) = fs::canonicalize(parent) {
        let c_dir = cstring_os(canon.as_os_str())?;
        let fd = unsafe { open(c_dir.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound && !create_missing {
                return Ok(None);
            }
            return Err(map_open_err(parent, label, err));
        }
        return Ok(Some(unsafe { File::from_raw_fd(fd) }));
    }

    if !create_missing {
        match fs::metadata(parent) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(map_open_err(parent, label, e)),
            Ok(m) if !m.is_dir() => {
                return Err(StorageError::NonRegular(redact_secrets(&format!(
                    "parent path is not a directory for {label}: {}",
                    parent.display()
                ))));
            }
            Ok(_) => {}
        }
    }

    // Collect missing trailing directory components until we hit an existing ancestor.
    let mut missing_names: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = parent;
    let base_canon = loop {
        match fs::canonicalize(cur) {
            Ok(canon) => break canon,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Err(StorageError::Io(redact_secrets(&format!(
                        "cannot resolve parent directory for {label}: {}",
                        parent.display()
                    ))));
                };
                missing_names.push(name.to_os_string());
                match cur.parent() {
                    Some(p) if p != cur && !p.as_os_str().is_empty() => cur = p,
                    _ => break fs::canonicalize(".").map_err(|ce| map_open_err(Path::new("."), label, ce))?,
                }
            }
            Err(e) => return Err(map_open_err(cur, label, e)),
        }
    };

    let c_base = cstring_os(base_canon.as_os_str())?;
    let base_fd = unsafe { open(c_base.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if base_fd < 0 {
        return Err(map_open_err(&base_canon, label, io::Error::last_os_error()));
    }
    let mut cur_dir = unsafe { File::from_raw_fd(base_fd) };
    missing_names.reverse();
    for name in missing_names {
        let c_name = cstring_os(&name)?;
        let mk_rc = unsafe { mkdirat(cur_dir.as_raw_fd(), c_name.as_ptr(), 0o700 as ModeT) };
        if mk_rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(StorageError::Io(redact_secrets(&format!(
                    "mkdir {} failed: {err}",
                    name.to_string_lossy()
                ))));
            }
        }
        let next_fd = unsafe {
            openat(
                cur_dir.as_raw_fd(),
                c_name.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(map_open_err(parent, label, io::Error::last_os_error()));
        }
        let next_dir = unsafe { File::from_raw_fd(next_fd) };
        if mk_rc == 0 {
            let _ = next_dir.set_permissions(fs::Permissions::from_mode(0o700));
        }
        cur_dir = next_dir;
    }
    Ok(Some(cur_dir))
}

#[cfg(unix)]
fn check_leaf_regular_or_absent_at(
    parent_fd: c_int,
    leaf_c: &CString,
    display_path: &Path,
    label: &str,
) -> Result<(), StorageError> {
    let fd = unsafe {
        openat(
            parent_fd,
            leaf_c.as_ptr(),
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(map_open_err(display_path, label, err));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|e| {
        StorageError::Io(redact_secrets(&format!(
            "fstat {label} {} failed: {e}",
            display_path.display()
        )))
    })?;
    if !meta.file_type().is_file() {
        return Err(StorageError::NonRegular(redact_secrets(&format!(
            "refusing non-regular {label}: {}",
            display_path.display()
        ))));
    }
    Ok(())
}

/// Ensures `path` either does not exist or is a regular non-symlink file.
pub fn ensure_regular_or_absent(path: &Path, label: &str) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(StorageError::Symlink(redact_secrets(&format!(
                    "refusing symlink for {label}: {}",
                    path.display()
                ))))
            } else if !meta.file_type().is_file() {
                Err(StorageError::NonRegular(redact_secrets(&format!(
                    "refusing non-regular {label}: {}",
                    path.display()
                ))))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StorageError::Io(redact_secrets(&format!(
            "cannot stat {label} {}: {e}",
            path.display()
        )))),
    }
}

/// Validates a mirror destination path: rejects empty/`.`/`..` names, symlink/non-regular leaf,
/// and any symlink closest-existing parent directory (while still allowing OS-level ancestors
/// like macOS `/var -> /private/var` above existing directories).
pub fn validate_dst_path(dst: &Path, label: &str) -> Result<(), StorageError> {
    match dst.file_name().and_then(|n| n.to_str()) {
        None | Some("") | Some(".") | Some("..") => {
            return Err(StorageError::NonRegular(redact_secrets(&format!(
                "invalid {label} filename: {}",
                dst.display()
            ))));
        }
        Some(_) => {}
    }
    ensure_regular_or_absent(dst, label)?;
    let mut cur = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::Symlink(redact_secrets(&format!(
                        "refusing symlink parent directory for {label}: {}",
                        cur.display()
                    ))));
                }
                if !meta.is_dir() {
                    return Err(StorageError::NonRegular(redact_secrets(&format!(
                        "{label} parent path is not a directory: {}",
                        cur.display()
                    ))));
                }
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match cur.parent() {
                Some(p) if p != cur && !p.as_os_str().is_empty() => cur = p,
                _ => return Ok(()),
            },
            Err(e) => {
                return Err(StorageError::Io(redact_secrets(&format!(
                    "cannot stat parent of {label} {}: {e}",
                    dst.display()
                ))));
            }
        }
    }
}

/// Reads a regular file strictly via pinned dirfd + `openat(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`.
/// Returns `Ok(None)` if the file or its parent directory does not exist.
pub fn read_bytes_strict(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Vec<u8>>, StorageError> {
    ensure_regular_or_absent(path, label)?;
    #[cfg(unix)]
    {
        let Some(parent_dir) = pin_parent_dir(path, false, label)? else {
            return Ok(None);
        };
        let leaf_c = leaf_cstring(path, label)?;
        let fd = unsafe {
            openat(
                parent_dir.as_raw_fd(),
                leaf_c.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(map_open_err(path, label, err));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata().map_err(|e| {
            StorageError::Io(redact_secrets(&format!(
                "fstat {label} {} failed: {e}",
                path.display()
            )))
        })?;
        if !meta.file_type().is_file() {
            return Err(StorageError::NonRegular(redact_secrets(&format!(
                "refusing non-regular {label}: {}",
                path.display()
            ))));
        }
        if meta.len() > max_bytes as u64 {
            return Err(StorageError::SizeLimit(format!(
                "{label} exceeds max size ({max_bytes} bytes)"
            )));
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| {
                StorageError::Io(redact_secrets(&format!(
                    "read {label} {} failed: {e}",
                    path.display()
                )))
            })?;
        if buf.len() > max_bytes {
            return Err(StorageError::SizeLimit(format!(
                "{label} exceeds max size ({max_bytes} bytes)"
            )));
        }
        Ok(Some(buf))
    }
    #[cfg(not(unix))]
    {
        match fs::read(path) {
            Ok(b) if b.len() > max_bytes => Err(StorageError::SizeLimit(format!(
                "{label} exceeds max size ({max_bytes} bytes)"
            ))),
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(map_open_err(path, label, e)),
        }
    }
}

/// Computes SHA-256 hex digest of a regular file via pinned dirfd `openat`.
/// Returns `Ok(None)` if absent.
pub fn sha256_regular_file(path: &Path, label: &str) -> Result<Option<String>, StorageError> {
    ensure_regular_or_absent(path, label)?;
    #[cfg(unix)]
    {
        let Some(parent_dir) = pin_parent_dir(path, false, label)? else {
            return Ok(None);
        };
        let leaf_c = leaf_cstring(path, label)?;
        let fd = unsafe {
            openat(
                parent_dir.as_raw_fd(),
                leaf_c.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(map_open_err(path, label, err));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata().map_err(|e| {
            StorageError::Io(redact_secrets(&format!(
                "fstat {label} {} failed: {e}",
                path.display()
            )))
        })?;
        if !meta.file_type().is_file() {
            return Err(StorageError::NonRegular(redact_secrets(&format!(
                "refusing non-regular {label}: {}",
                path.display()
            ))));
        }
        let hex = sha256_reader(file).map_err(|e| {
            StorageError::Io(redact_secrets(&format!(
                "hash {label} {} failed: {e}",
                path.display()
            )))
        })?;
        Ok(Some(hex))
    }
    #[cfg(not(unix))]
    {
        match File::open(path) {
            Ok(f) => sha256_reader(f)
                .map(Some)
                .map_err(|e| map_open_err(path, label, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(map_open_err(path, label, e)),
        }
    }
}

/// Returns `(mtime_sec, mtime_nsec, size, ino)` for a regular file, `Ok(None)` if absent,
/// or fails closed on symlinks / non-regular files.
pub fn stat_regular_key(path: &Path, label: &str) -> Result<Option<FileStatKey>, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::Symlink(redact_secrets(&format!(
                    "refusing symlink for {label}: {}",
                    path.display()
                ))));
            }
            if !meta.file_type().is_file() {
                return Err(StorageError::NonRegular(redact_secrets(&format!(
                    "refusing non-regular {label}: {}",
                    path.display()
                ))));
            }
            #[cfg(unix)]
            let key = FileStatKey {
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                size: meta.len(),
                ino: meta.ino(),
            };
            #[cfg(not(unix))]
            let key = FileStatKey {
                mtime_sec: 0,
                mtime_nsec: 0,
                size: meta.len(),
                ino: 0,
            };
            Ok(Some(key))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StorageError::Io(redact_secrets(&format!(
            "cannot stat {label} {}: {e}",
            path.display()
        )))),
    }
}

/// Exclusive `flock(2)` guard on `<target>.lock` (mode `0600`), opened via pinned parent dirfd.
pub struct LedgerLock {
    file: File,
}

impl LedgerLock {
    pub fn acquire(target: &Path, label: &str) -> Result<Self, StorageError> {
        ensure_regular_or_absent(target, label)?;
        #[cfg(unix)]
        {
            let leaf_c = leaf_cstring(target, label)?;
            let parent_dir = pin_parent_dir(target, true, label)?
                .ok_or_else(|| StorageError::Io("failed to pin parent dir".to_string()))?;
            let parent_fd = parent_dir.as_raw_fd();
            // Refuse symlink or non-regular target BEFORE creating `<target>.lock`.
            check_leaf_regular_or_absent_at(parent_fd, &leaf_c, target, label)?;

            let leaf_str = target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let lock_name = format!("{leaf_str}.lock");
            let lock_c = CString::new(lock_name.as_str())
                .map_err(|_| StorageError::Io("invalid lock filename".to_string()))?;
            let lock_label = format!("{label} lock");
            let lock_disp = target.with_file_name(&lock_name);

            let fd = unsafe {
                openat(
                    parent_fd,
                    lock_c.as_ptr(),
                    O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                    0o600 as c_int,
                )
            };
            if fd < 0 {
                return Err(map_open_err(&lock_disp, &lock_label, io::Error::last_os_error()));
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let meta = file.metadata().map_err(|e| {
                StorageError::Io(redact_secrets(&format!("fstat {lock_label} failed: {e}")))
            })?;
            if !meta.file_type().is_file() {
                return Err(StorageError::NonRegular(redact_secrets(&format!(
                    "refusing non-regular {lock_label}: {}",
                    lock_disp.display()
                ))));
            }
            if meta.nlink() != 1 {
                return Err(StorageError::NonRegular(redact_secrets(&format!(
                    "refusing hardlinked {lock_label} (nlink={}): {}",
                    meta.nlink(),
                    lock_disp.display()
                ))));
            }
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    StorageError::Io(redact_secrets(&format!("fchmod {lock_label} failed: {e}")))
                })?;
            loop {
                if unsafe { flock(file.as_raw_fd(), LOCK_EX) } == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(StorageError::Io(redact_secrets(&format!(
                    "flock {lock_label} failed: {err}"
                ))));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            if let Some(p) = target.parent()
                && !p.as_os_str().is_empty()
            {
                fs::create_dir_all(p).map_err(|e| map_open_err(p, label, e))?;
            }
            let lock_path = target.with_file_name(format!(
                "{}.lock",
                target.file_name().unwrap_or_default().to_string_lossy()
            ));
            let file = fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|e| map_open_err(&lock_path, label, e))?;
            Ok(Self { file })
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

/// Atomically appends `blob` via pinned dirfd `openat(O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`
/// (mode `0600`), rolling back via `ftruncate` + `fsync` if write or `fsync` fails.
/// Caller must hold `LedgerLock::acquire(target, ...)`.
pub fn append_blob_unlocked(target: &Path, blob: &[u8], label: &str) -> Result<(), StorageError> {
    if blob.is_empty() {
        return Ok(());
    }
    ensure_regular_or_absent(target, label)?;
    #[cfg(unix)]
    {
        let leaf_c = leaf_cstring(target, label)?;
        let parent_dir = pin_parent_dir(target, true, label)?
            .ok_or_else(|| StorageError::Io("failed to pin parent dir".to_string()))?;
        let fd = unsafe {
            openat(
                parent_dir.as_raw_fd(),
                leaf_c.as_ptr(),
                O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0o600 as c_int,
            )
        };
        if fd < 0 {
            return Err(map_open_err(target, label, io::Error::last_os_error()));
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata().map_err(|e| {
            StorageError::Io(redact_secrets(&format!("fstat {label} failed: {e}")))
        })?;
        if !meta.file_type().is_file() {
            return Err(StorageError::NonRegular(redact_secrets(&format!(
                "refusing non-regular {label}: {}",
                target.display()
            ))));
        }
        let orig_size = meta.len();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| StorageError::Io(redact_secrets(&format!("fchmod {label} failed: {e}"))))?;

        let write_res: io::Result<()> = (|| {
            file.write_all(blob)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = file.set_len(orig_size);
            let _ = file.sync_all();
            return Err(StorageError::Io(redact_secrets(&format!(
                "append to {label} failed: {err}"
            ))));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(target)
            .map_err(|e| map_open_err(target, label, e))?;
        file.write_all(blob)
            .and_then(|()| file.sync_all())
            .map_err(|e| StorageError::Io(redact_secrets(&format!("append failed: {e}"))))
    }
}

/// Atomically writes `data` to `dst` via pinned dirfd `openat(O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`
/// (mode `0600`), `fsync`, `renameat`, error-path `unlinkat`, and `parent_dir.sync_all()`.
///
/// When `refuse_symlink_parent` is `true` (e.g., `mirror --dst`), refuses any symlink closest-existing
/// ancestor directory before creating directories. When `false` (e.g., dispatcher state file), allows
/// OS/user symlinked ancestor directories (such as macOS `/tmp` and `/var`) while strictly enforcing
/// `O_NOFOLLOW` on the target leaf and temp file.
pub fn write_atomic_0600(
    dst: &Path,
    data: &[u8],
    label: &str,
    refuse_symlink_parent: bool,
) -> Result<(), StorageError> {
    if refuse_symlink_parent {
        validate_dst_path(dst, label)?;
    } else {
        ensure_regular_or_absent(dst, label)?;
    }

    #[cfg(unix)]
    {
        let leaf_c = leaf_cstring(dst, label)?;
        let parent_dir = pin_parent_dir(dst, true, label)?
            .ok_or_else(|| StorageError::Io("failed to pin parent dir".to_string()))?;
        let parent_fd = parent_dir.as_raw_fd();
        check_leaf_regular_or_absent_at(parent_fd, &leaf_c, dst, label)?;

        let dst_name = dst
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let pid = std::process::id();

        let mut created: Option<(CString, File)> = None;
        for _ in 0..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let tmp_name = format!(".{dst_name}.tmp.{pid}.{seq}.{nanos}");
            let tmp_c = CString::new(tmp_name.as_str())
                .map_err(|_| StorageError::Io("invalid temp filename".to_string()))?;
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
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(map_open_err(dst, "temp file", err));
        }
        let (tmp_c, mut file) = created
            .ok_or_else(|| StorageError::Io("exhausted unique temp filenames".to_string()))?;

        let op_res: Result<(), StorageError> = (|| {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| StorageError::Io(redact_secrets(&format!("fchmod temp failed: {e}"))))?;
            file.write_all(data)
                .map_err(|e| StorageError::Io(redact_secrets(&format!("write temp failed: {e}"))))?;
            file.sync_all()
                .map_err(|e| StorageError::Io(redact_secrets(&format!("fsync temp failed: {e}"))))?;
            drop(file);
            check_leaf_regular_or_absent_at(parent_fd, &leaf_c, dst, label)?;
            if unsafe { renameat(parent_fd, tmp_c.as_ptr(), parent_fd, leaf_c.as_ptr()) } != 0 {
                return Err(StorageError::Io(redact_secrets(&format!(
                    "rename {label} failed: {}",
                    io::Error::last_os_error()
                ))));
            }
            Ok(())
        })();

        if op_res.is_err() {
            unsafe {
                let _ = unlinkat(parent_fd, tmp_c.as_ptr(), 0);
            }
            return op_res;
        }

        let _ = parent_dir.sync_all();
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if let Some(p) = dst.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p).map_err(|e| map_open_err(p, label, e))?;
        }
        fs::write(dst, data).map_err(|e| map_open_err(dst, label, e))
    }
}

/// Creates a canonicalized unique temporary directory (mode `0700`) safe on macOS (`/var -> /private/var`).
pub fn create_canonical_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = base.join(format!("{prefix}-{pid}-{seq}-{nanos}"));
        #[cfg(unix)]
        let res = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir)
        };
        #[cfg(not(unix))]
        let res = fs::create_dir(&dir);
        match res {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create temp dir {}: {e}", dir.display())),
        }
    }
    Err("exhausted unique temporary directory names".to_string())
}
