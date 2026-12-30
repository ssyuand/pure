//! Cross-process RAII advisory file locking (`flock(2)` parity with `chief-discord.py`).
//!
//! Creates `<target>.lock` with mode `0600` (inside a `0700` parent directory),
//! acquires `LOCK_EX` via raw libc `flock`, and unlocks automatically on `Drop`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(unix)]
use std::fs::DirBuilder;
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

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

/// Returns `<target>.lock`, matching `chief-discord.py`'s `_locked_registry` lock path.
pub fn lock_path_for(target: &Path) -> PathBuf {
    let mut os = OsString::from(target.as_os_str());
    os.push(".lock");
    PathBuf::from(os)
}

fn ensure_private_parent(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        #[cfg(unix)]
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        #[cfg(not(unix))]
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn open_lock_file(lock_path: &Path) -> io::Result<File> {
    ensure_private_parent(lock_path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(pure_common::fs::O_NOFOLLOW | pure_common::fs::O_NONBLOCK);
    let file = opts.open(lock_path)?;
    #[cfg(unix)]
    {
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing non-regular lockfile",
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// RAII exclusive advisory file lock backed by `flock(LOCK_EX)`.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    lock_path: PathBuf,
}

impl FileLock {
    /// Acquires an exclusive blocking `flock(LOCK_EX)` on `<target>.lock`.
    /// Retries cleanly on `EINTR`.
    pub fn acquire(target: &Path) -> io::Result<Self> {
        let lock_path = lock_path_for(target);
        let file = open_lock_file(&lock_path)?;

        #[cfg(unix)]
        {
            let fd = file.as_raw_fd();
            loop {
                // SAFETY: `fd` is an open, valid file descriptor owned by `file` for the
                // duration of this call, and `LOCK_EX` is a valid flock operation constant.
                let rc = unsafe { flock(fd, LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }

        Ok(Self { file, lock_path })
    }

    /// Attempts a non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on `<target>.lock`.
    /// Returns `Ok(None)` when another fd/process currently holds the lock.
    pub fn try_acquire(target: &Path) -> io::Result<Option<Self>> {
        let lock_path = lock_path_for(target);
        let file = open_lock_file(&lock_path)?;

        #[cfg(unix)]
        {
            let fd = file.as_raw_fd();
            loop {
                // SAFETY: `fd` is an open, valid file descriptor owned by `file`, and
                // `LOCK_EX | LOCK_NB` is a valid non-blocking flock operation.
                let rc = unsafe { flock(fd, LOCK_EX | LOCK_NB) };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                return Err(err);
            }
        }

        Ok(Some(Self { file, lock_path }))
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let fd = self.file.as_raw_fd();
            // SAFETY: `fd` is still open until `self.file` drops after `Drop::drop`.
            let _ = unsafe { flock(fd, LOCK_UN) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    static LOCK_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_target(label: &str) -> (PathBuf, PathBuf) {
        let seq = LOCK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "pure-discord-lock-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state-snapshot.json");
        (dir, target)
    }

    #[test]
    fn file_lock_blocks_competing_try_acquire_and_releases_on_drop() {
        let (dir, target) = temp_target("exclusive");
        let guard = FileLock::acquire(&target).unwrap();
        assert_eq!(guard.lock_path(), dir.join("state-snapshot.json.lock"));

        #[cfg(unix)]
        {
            let mode = fs::metadata(guard.lock_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "lock file must be mode 0600, got {mode:o}");
        }

        // Negative: competing non-blocking acquire MUST fail with Ok(None) while held.
        let competing = FileLock::try_acquire(&target).unwrap();
        assert!(
            competing.is_none(),
            "competing try_acquire must be rejected while FileLock is held"
        );

        // Positive: after Drop unlocks, re-acquire succeeds immediately.
        drop(guard);
        let reacquired = FileLock::try_acquire(&target).unwrap();
        assert!(
            reacquired.is_some(),
            "try_acquire must succeed immediately after FileLock drops"
        );
        drop(reacquired);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_lock_serializes_concurrent_writers_without_lost_updates() {
        let (dir, target) = temp_target("concurrent");
        fs::write(&target, "0").unwrap();

        let workers = 6usize;
        let iters = 25usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let t = target.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..iters {
                    let _guard = FileLock::acquire(&t).unwrap();
                    let cur: usize = fs::read_to_string(&t).unwrap().trim().parse().unwrap();
                    fs::write(&t, (cur + 1).to_string()).unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let final_val: usize = fs::read_to_string(&target).unwrap().trim().parse().unwrap();
        assert_eq!(final_val, workers * iters);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_lock_fails_cleanly_when_parent_is_not_a_directory() {
        let (dir, _) = temp_target("bad-parent");
        let blocker = dir.join("not-a-dir");
        fs::write(&blocker, b"file").unwrap();
        let bad_target = blocker.join("child.json");
        assert!(FileLock::acquire(&bad_target).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
