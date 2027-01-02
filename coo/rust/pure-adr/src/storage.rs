//! Repo-confined dirfd (`openat`/`mkdirat`/`renameat`/`flock`) storage, rendering, and validation.
//!
//! Security & macOS compatibility model:
//! - Canonicalizes the caller-supplied `--repo` root ONCE and opens `repo_fd`, allowing OS symlink
//!   ancestors above the repo (e.g. macOS `/var -> /private/var`) and relative `--repo ../pure`.
//! - Enforces `O_NOFOLLOW` strictly on EVERY path component *inside* the repo relative to `repo_fd`,
//!   eliminating ancestor symlink escapes (`repo/docs -> /outside`) and path-based TOCTOU races.

use crate::render::{render_adr_markdown, render_index_markdown};
use crate::schema::{AdrRecord, parse_adr_id_num, validate_schema_spec_json};
use crate::sources::{
    AlertEntry, SymptomMapRow, load_alert_map_for_repo, load_symptom_map_for_repo,
    resolve_alert_entry,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use pure_common::fs::{
    O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
};
#[cfg(unix)]
use std::ffi::{CString, c_char, c_int};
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

#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
type ModeT = u16;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))))]
type ModeT = u32;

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

const MAX_ADR_FILE_BYTES: usize = 512 * 1024;
const ADR_GITIGNORE_CONTENT: &[u8] = b".adr.lock\n";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Canonicalized repository root pinned to an open directory file descriptor.
pub struct RepoRoot {
    pub canon_path: PathBuf,
    #[cfg(unix)]
    dir_fd: File,
}

#[derive(Debug)]
enum DirOpenError {
    NotFound(String),
    Other(String),
}

impl DirOpenError {
    fn into_string(self) -> String {
        match self {
            Self::NotFound(s) | Self::Other(s) => s,
        }
    }
}

#[cfg(unix)]
fn cstring_name(name: &str) -> Result<CString, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(format!("invalid path component: '{name}'"));
    }
    CString::new(name).map_err(|_| format!("path component contains NUL: '{name}'"))
}

#[cfg(unix)]
fn cstring_os(os: &std::ffi::OsStr) -> Result<CString, String> {
    CString::new(os.as_bytes()).map_err(|_| "path contains NUL byte".to_string())
}

/// Canonicalize `repo` once and open a directory fd for confined `openat` operations.
pub fn open_repo_root(repo: &Path) -> Result<RepoRoot, String> {
    let canon_path = fs::canonicalize(repo)
        .map_err(|e| format!("cannot resolve repo '{}': {e}", repo.display()))?;
    let meta = fs::metadata(&canon_path)
        .map_err(|e| format!("stat repo '{}': {e}", canon_path.display()))?;
    if !meta.is_dir() {
        return Err(format!("repo path is not a directory: {}", canon_path.display()));
    }
    #[cfg(unix)]
    {
        let c_root = cstring_os(canon_path.as_os_str())?;
        let fd = unsafe { open(c_root.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if fd < 0 {
            return Err(format!(
                "open repo dir '{}' failed: {}",
                canon_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let dir_fd = unsafe { File::from_raw_fd(fd) };
        Ok(RepoRoot { canon_path, dir_fd })
    }
    #[cfg(not(unix))]
    {
        Ok(RepoRoot { canon_path })
    }
}

#[cfg(unix)]
fn open_rel_dir_nofollow(
    root: &RepoRoot,
    components: &[&str],
    create_missing: bool,
) -> Result<File, DirOpenError> {
    if components.is_empty() {
        return root
            .dir_fd
            .try_clone()
            .map_err(|e| DirOpenError::Other(format!("clone repo fd failed: {e}")));
    }
    let mut owned_cur: Option<File> = None;
    let mut cur_fd = root.dir_fd.as_raw_fd();

    for &comp in components {
        let c_name = cstring_name(comp).map_err(DirOpenError::Other)?;
        let flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;
        let fd = unsafe { openat(cur_fd, c_name.as_ptr(), flags) };
        let next = if fd >= 0 {
            unsafe { File::from_raw_fd(fd) }
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound && create_missing {
                let mk_rc = unsafe { mkdirat(cur_fd, c_name.as_ptr(), 0o755) };
                if mk_rc != 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(DirOpenError::Other(format!(
                            "mkdir '{comp}' inside repo failed: {mk_err}"
                        )));
                    }
                }
                let retry_fd = unsafe { openat(cur_fd, c_name.as_ptr(), flags) };
                if retry_fd < 0 {
                    return Err(DirOpenError::Other(format!(
                        "refusing symlink or non-directory component '{comp}' inside repo: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                unsafe { File::from_raw_fd(retry_fd) }
            } else if err.kind() == std::io::ErrorKind::NotFound {
                return Err(DirOpenError::NotFound(format!(
                    "directory component '{comp}' not found inside repo"
                )));
            } else {
                return Err(DirOpenError::Other(format!(
                    "refusing symlink or non-directory component '{comp}' inside repo: {err}"
                )));
            }
        };
        let meta = next
            .metadata()
            .map_err(|e| DirOpenError::Other(format!("fstat '{comp}' failed: {e}")))?;
        if !meta.is_dir() {
            return Err(DirOpenError::Other(format!(
                "component '{comp}' inside repo is not a directory"
            )));
        }
        cur_fd = next.as_raw_fd();
        owned_cur = Some(next);
    }

    Ok(owned_cur.expect("components non-empty"))
}

#[cfg(unix)]
fn read_file_in_dirfd(dir_fd: &File, leaf: &str, max_bytes: usize) -> Result<Option<String>, String> {
    let c_leaf = cstring_name(leaf)?;
    let fd = unsafe {
        openat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(format!("refusing unsafe read '{leaf}': {err}"));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat '{leaf}' failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular file '{leaf}'"));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read '{leaf}' failed: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("file '{leaf}' exceeds max size ({max_bytes} bytes)"));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("invalid UTF-8 in '{leaf}': {e}"))
}

#[cfg(unix)]
fn write_atomic_0644_dirfd(dir_fd: &File, leaf: &str, content: &[u8]) -> Result<(), String> {
    let c_leaf = cstring_name(leaf)?;
    // Verify existing target (if any) is a regular file and NOT a symlink.
    let existing_fd = unsafe {
        openat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        )
    };
    if existing_fd >= 0 {
        let existing = unsafe { File::from_raw_fd(existing_fd) };
        let meta = existing
            .metadata()
            .map_err(|e| format!("fstat target '{leaf}' failed: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("refusing non-regular target '{leaf}'"));
        }
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(format!("refusing symlink or unsafe target '{leaf}': {err}"));
        }
    }

    let pid = std::process::id();
    let mut created: Option<(CString, File)> = None;
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp_name = format!(".{leaf}.{pid}.{seq}.{ns}.tmp");
        let tmp_c = CString::new(tmp_name.as_str()).map_err(|_| "invalid temp name".to_string())?;
        let fd = unsafe {
            openat(
                dir_fd.as_raw_fd(),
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
        return Err(format!("create temp '{tmp_name}' failed: {err}"));
    }

    let (tmp_c, mut file) =
        created.ok_or_else(|| format!("exhausted temp filenames for '{leaf}'"))?;
    let res: Result<(), String> = (|| {
        file.write_all(content)
            .map_err(|e| format!("write '{leaf}' failed: {e}"))?;
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod 0644 '{leaf}' failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("fsync '{leaf}' failed: {e}"))?;
        drop(file);
        if unsafe {
            renameat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                c_leaf.as_ptr(),
            )
        } != 0
        {
            return Err(format!(
                "rename '{leaf}' failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _ = dir_fd.sync_all();
        Ok(())
    })();
    if res.is_err() {
        unsafe {
            let _ = unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
    }
    res
}

#[cfg(unix)]
fn unlink_in_dirfd(dir_fd: &File, leaf: &str) {
    if let Ok(c_leaf) = cstring_name(leaf) {
        unsafe {
            let _ = unlinkat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), 0);
        }
    }
}

#[cfg(unix)]
struct DirFlockGuard {
    file: File,
}

#[cfg(unix)]
impl DirFlockGuard {
    fn acquire(dir_fd: &File, lock_name: &str) -> Result<Self, String> {
        let c_lock = cstring_name(lock_name)?;
        let fd = unsafe {
            openat(
                dir_fd.as_raw_fd(),
                c_lock.as_ptr(),
                O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0o600 as c_int,
            )
        };
        if fd < 0 {
            return Err(format!(
                "refusing unsafe lock '{lock_name}': {}",
                std::io::Error::last_os_error()
            ));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .map_err(|e| format!("fstat lock '{lock_name}' failed: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("refusing non-regular lockfile '{lock_name}'"));
        }
        if meta.nlink() != 1 {
            return Err(format!(
                "refusing hardlinked lockfile '{lock_name}' (nlink={})",
                meta.nlink()
            ));
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        loop {
            if unsafe { flock(file.as_raw_fd(), LOCK_EX) } == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("flock '{lock_name}' failed: {err}"));
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for DirFlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

/// Read a file inside `root` strictly enforcing `O_NOFOLLOW` on every internal component.
pub fn read_rel_file_nofollow(
    root: &RepoRoot,
    rel_components: &[&str],
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let Some((&leaf, parents)) = rel_components.split_last() else {
        return Err("empty relative file path".to_string());
    };
    #[cfg(unix)]
    {
        let dir_fd = match open_rel_dir_nofollow(root, parents, false) {
            Ok(d) => d,
            Err(DirOpenError::NotFound(_)) => return Ok(None),
            Err(DirOpenError::Other(e)) => return Err(e),
        };
        read_file_in_dirfd(&dir_fd, leaf, max_bytes)
    }
    #[cfg(not(unix))]
    {
        let mut p = root.canon_path.clone();
        for c in rel_components {
            p.push(c);
        }
        match fs::read_to_string(&p) {
            Ok(s) if s.len() <= max_bytes => Ok(Some(s)),
            Ok(_) => Err(format!("file exceeds max size ({max_bytes} bytes)")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read {} failed: {e}", p.display())),
        }
    }
}

/// Read matching regular files from a repo-internal subdirectory using `O_NOFOLLOW`.
pub fn read_rel_subdir_files_nofollow<F>(
    root: &RepoRoot,
    dir_components: &[&str],
    pred: F,
    max_bytes: usize,
) -> Vec<(String, String)>
where
    F: Fn(&str) -> bool,
{
    let mut sub_path = root.canon_path.clone();
    for c in dir_components {
        sub_path.push(c);
    }
    #[cfg(unix)]
    let dir_fd = match open_rel_dir_nofollow(root, dir_components, false) {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };

    let Ok(rd) = fs::read_dir(&sub_path) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| pred(n))
        .collect();
    names.sort();

    let mut out = Vec::new();
    for name in names {
        #[cfg(unix)]
        if let Ok(Some(txt)) = read_file_in_dirfd(&dir_fd, &name, max_bytes) {
            out.push((name, txt));
        }
        #[cfg(not(unix))]
        if let Ok(txt) = fs::read_to_string(sub_path.join(&name))
            && txt.len() <= max_bytes
        {
            out.push((name, txt));
        }
    }
    out
}

/// Read an explicit external CLI file override (e.g. `--symptom-map` / `--alert-map`),
/// canonicalizing its parent dir (so macOS `/var` works) while refusing a symlink leaf.
pub fn read_explicit_file_nofollow(
    path: &Path,
    max_bytes: usize,
    flag_label: &str,
) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("explicit {flag_label} not found: {}", path.display())
        } else {
            format!("stat {flag_label} '{}': {e}", path.display())
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink for {flag_label}: {}",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular file for {flag_label}: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid filename for {flag_label}: {}", path.display()))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| format!("canonicalize parent of {flag_label}: {e}"))?;
        let c_parent = cstring_os(canon_parent.as_os_str())?;
        let pfd = unsafe { open(c_parent.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if pfd < 0 {
            return Err(format!(
                "open parent of {flag_label} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let parent_file = unsafe { File::from_raw_fd(pfd) };
        read_file_in_dirfd(&parent_file, leaf, max_bytes)?
            .ok_or_else(|| format!("explicit {flag_label} disappeared: {}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read {flag_label} '{}': {e}", path.display()))?;
        if raw.len() > max_bytes {
            return Err(format!("{flag_label} exceeds max size ({max_bytes} bytes)"));
        }
        Ok(raw)
    }
}

pub fn adr_dir_path(root: &RepoRoot) -> PathBuf {
    root.canon_path.join("docs").join("adr")
}

#[derive(Debug)]
pub struct LoadedRepoAdrs {
    pub records: Vec<AdrRecord>,
    pub errors: Vec<String>,
}

fn load_adrs_from_dir(root: &RepoRoot, #[cfg(unix)] dir_fd: &File) -> LoadedRepoAdrs {
    let dir_path = adr_dir_path(root);
    let mut records = Vec::new();
    let mut errors = Vec::new();

    let entries = match fs::read_dir(&dir_path) {
        Ok(rd) => rd,
        Err(e) => {
            errors.push(format!("read_dir {} failed: {e}", dir_path.display()));
            return LoadedRepoAdrs { records, errors };
        }
    };

    let mut names = Vec::new();
    for item in entries {
        match item {
            Ok(ent) => names.push(ent.file_name().to_string_lossy().into_owned()),
            Err(e) => errors.push(format!("read_dir entry failed: {e}")),
        }
    }
    names.sort();

    let mut json_stems: BTreeSet<String> = BTreeSet::new();
    let mut md_files: Vec<String> = Vec::new();
    let mut seen_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_slugs: BTreeMap<String, String> = BTreeMap::new();

    for name in &names {
        let entry_path = dir_path.join(name);
        match fs::symlink_metadata(&entry_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    errors.push(format!("docs/adr/{name}: symlink entries are forbidden"));
                    continue;
                }
                if name.starts_with('.') {
                    if !meta.file_type().is_file() {
                        errors.push(format!("docs/adr/{name}: unexpected non-file dot-entry"));
                    }
                    continue;
                }
                if !meta.file_type().is_file() {
                    errors.push(format!("docs/adr/{name}: unexpected non-file entry"));
                    continue;
                }
            }
            Err(e) => {
                errors.push(format!("docs/adr/{name}: lstat failed: {e}"));
                continue;
            }
        }

        if let Some(stem) = name.strip_suffix(".json") {
            if !stem.starts_with("ADR-") {
                errors.push(format!(
                    "docs/adr/{name}: invalid ADR json filename (expected ADR-XXXX-<slug>.json)"
                ));
                continue;
            }
            json_stems.insert(stem.to_string());
            #[cfg(unix)]
            let raw_res = read_file_in_dirfd(dir_fd, name, MAX_ADR_FILE_BYTES);
            #[cfg(not(unix))]
            let raw_res = fs::read_to_string(&entry_path)
                .map(Some)
                .map_err(|e| e.to_string());
            let raw = match raw_res {
                Ok(Some(s)) => s,
                Ok(None) => {
                    errors.push(format!("docs/adr/{name}: file disappeared"));
                    continue;
                }
                Err(e) => {
                    errors.push(format!("docs/adr/{name}: {e}"));
                    continue;
                }
            };
            match AdrRecord::from_json_str(&raw, Some(name)) {
                Ok(rec) => {
                    if let Some(prev) = seen_ids.insert(rec.id.clone(), name.clone()) {
                        errors.push(format!(
                            "duplicate ADR id '{}': '{}' and '{}'",
                            rec.id, prev, name
                        ));
                    }
                    if let Some(prev) = seen_slugs.insert(rec.slug.clone(), name.clone()) {
                        errors.push(format!(
                            "duplicate ADR slug '{}': '{}' and '{}'",
                            rec.slug, prev, name
                        ));
                    }
                    records.push(rec);
                }
                Err(rec_errs) => {
                    for re in rec_errs {
                        errors.push(format!("docs/adr/{name}: {re}"));
                    }
                }
            }
        } else if name.ends_with(".md") {
            md_files.push(name.clone());
        } else {
            errors.push(format!(
                "docs/adr/{name}: unexpected file type (only ADR-XXXX-<slug>.json, paired .md, INDEX.md allowed)"
            ));
        }
    }

    for md in &md_files {
        if md == "INDEX.md" || md == "README.md" {
            continue;
        }
        let stem = md.strip_suffix(".md").unwrap_or("");
        if !json_stems.contains(stem) {
            errors.push(format!(
                "docs/adr/{md}: orphan Markdown file with no canonical '{stem}.json' source"
            ));
        }
    }

    records.sort_by(|a, b| a.id.cmp(&b.id));
    LoadedRepoAdrs { records, errors }
}

/// Load all ADR records from `<repo>/docs/adr/`, rejecting any symlink ancestor inside repo.
pub fn load_repo_adrs(repo: &Path) -> LoadedRepoAdrs {
    let root = match open_repo_root(repo) {
        Ok(r) => r,
        Err(e) => {
            return LoadedRepoAdrs {
                records: Vec::new(),
                errors: vec![e],
            };
        }
    };
    #[cfg(unix)]
    {
        match open_rel_dir_nofollow(&root, &["docs", "adr"], false) {
            Ok(dir_fd) => load_adrs_from_dir(&root, &dir_fd),
            Err(e) => LoadedRepoAdrs {
                records: Vec::new(),
                errors: vec![e.into_string()],
            },
        }
    }
    #[cfg(not(unix))]
    {
        if !adr_dir_path(&root).is_dir() {
            return LoadedRepoAdrs {
                records: Vec::new(),
                errors: vec![format!("docs/adr directory not found")],
            };
        }
        load_adrs_from_dir(&root)
    }
}

#[derive(Debug)]
pub struct OptionalRepoAdrs {
    pub records: Vec<AdrRecord>,
    pub warnings: Vec<String>,
}

/// Best-effort loader for read-only search/context when `docs/adr/` may not exist yet.
/// Still rejects symlinks inside the repo and surfaces corrupt ADR errors as explicit warnings!
pub fn load_repo_adrs_if_present(root: &RepoRoot) -> Result<OptionalRepoAdrs, String> {
    #[cfg(unix)]
    {
        match open_rel_dir_nofollow(root, &["docs", "adr"], false) {
            Ok(dir_fd) => {
                let loaded = load_adrs_from_dir(root, &dir_fd);
                Ok(OptionalRepoAdrs {
                    records: loaded.records,
                    warnings: loaded.errors,
                })
            }
            Err(DirOpenError::NotFound(_)) => Ok(OptionalRepoAdrs {
                records: Vec::new(),
                warnings: Vec::new(),
            }),
            Err(DirOpenError::Other(e)) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        if !adr_dir_path(root).is_dir() {
            return Ok(OptionalRepoAdrs {
                records: Vec::new(),
                warnings: Vec::new(),
            });
        }
        let loaded = load_adrs_from_dir(root);
        Ok(OptionalRepoAdrs {
            records: loaded.records,
            warnings: loaded.errors,
        })
    }
}

/// Validate `supersedes` / `superseded_by` referential integrity, bidirectional symmetry, and acyclicity.
pub fn validate_supersession_graph(records: &[AdrRecord]) -> Vec<String> {
    let mut errs = Vec::new();
    let by_id: BTreeMap<&str, &AdrRecord> = records.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut edges: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut active_superseder_of: BTreeMap<&str, &str> = BTreeMap::new();

    for rec in records {
        if let Some(ref old_id) = rec.supersedes {
            match by_id.get(old_id.as_str()) {
                None => errs.push(format!(
                    "{}: dangling supersedes reference '{}' (not found in docs/adr)",
                    rec.id, old_id
                )),
                Some(old_rec) => {
                    edges
                        .entry(old_id.as_str())
                        .or_default()
                        .insert(rec.id.as_str());
                    if rec.status != "proposed" {
                        if let Some(prev_sup) =
                            active_superseder_of.insert(old_id.as_str(), rec.id.as_str())
                        {
                            errs.push(format!(
                                "conflicting supersession: both '{prev_sup}' and '{}' claim to supersede '{old_id}'",
                                rec.id
                            ));
                        }
                        if old_rec.status != "superseded" {
                            errs.push(format!(
                                "asymmetric supersession: {} [{}] supersedes {}, but {} has status '{}' (expected 'superseded')",
                                rec.id, rec.status, old_id, old_id, old_rec.status
                            ));
                        }
                        if old_rec.superseded_by.as_deref() != Some(rec.id.as_str()) {
                            errs.push(format!(
                                "asymmetric supersession: {} supersedes {}, but {}.superseded_by is {:?} (expected Some(\"{}\"))",
                                rec.id, old_id, old_id, old_rec.superseded_by, rec.id
                            ));
                        }
                    }
                }
            }
        }
        if let Some(ref new_id) = rec.superseded_by {
            match by_id.get(new_id.as_str()) {
                None => errs.push(format!(
                    "{}: dangling superseded_by reference '{}' (not found in docs/adr)",
                    rec.id, new_id
                )),
                Some(new_rec) => {
                    edges
                        .entry(rec.id.as_str())
                        .or_default()
                        .insert(new_id.as_str());
                    if new_rec.status == "proposed" {
                        errs.push(format!(
                            "asymmetric supersession: {}.superseded_by references proposed ADR '{}'",
                            rec.id, new_id
                        ));
                    }
                    if new_rec.supersedes.as_deref() != Some(rec.id.as_str()) {
                        errs.push(format!(
                            "asymmetric supersession: {}.superseded_by is {}, but {}.supersedes is {:?} (expected Some(\"{}\"))",
                            rec.id, new_id, new_id, new_rec.supersedes, rec.id
                        ));
                    }
                }
            }
        }
    }

    // 3-color cycle detection
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    for &start in by_id.keys() {
        if *color.get(start).unwrap_or(&0) != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((node, next_idx)) = stack.pop() {
            let neigh: Vec<&str> = edges
                .get(node)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            if next_idx < neigh.len() {
                stack.push((node, next_idx + 1));
                let nxt = neigh[next_idx];
                match *color.get(nxt).unwrap_or(&0) {
                    0 => {
                        color.insert(nxt, 1);
                        stack.push((nxt, 0));
                    }
                    1 => errs.push(format!(
                        "supersession cycle detected involving '{node}' -> '{nxt}'"
                    )),
                    _ => {}
                }
            } else {
                color.insert(node, 2);
            }
        }
    }

    errs
}

/// Initialize `<repo>/docs/adr/` idempotently without overwriting existing ADRs.
/// Also ensures `docs/adr/.gitignore` ignores `.adr.lock` so multi-repo setups stay git-clean.
pub fn init_repo(repo: &Path) -> Result<(PathBuf, bool), String> {
    let root = open_repo_root(repo)?;
    let dir_path = adr_dir_path(&root);
    #[cfg(unix)]
    {
        let dir_fd = open_rel_dir_nofollow(&root, &["docs", "adr"], true)
            .map_err(DirOpenError::into_string)?;
        let _lock = DirFlockGuard::acquire(&dir_fd, ".adr.lock")?;

        // Ensure docs/adr/.gitignore ignores `.adr.lock`
        match read_file_in_dirfd(&dir_fd, ".gitignore", 16 * 1024)? {
            Some(existing) if existing.lines().any(|l| l.trim() == ".adr.lock") => {}
            Some(existing) => {
                let mut updated = existing;
                if !updated.ends_with('\n') && !updated.is_empty() {
                    updated.push('\n');
                }
                updated.push_str(".adr.lock\n");
                write_atomic_0644_dirfd(&dir_fd, ".gitignore", updated.as_bytes())?;
            }
            None => {
                write_atomic_0644_dirfd(&dir_fd, ".gitignore", ADR_GITIGNORE_CONTENT)?;
            }
        }

        if read_file_in_dirfd(&dir_fd, "INDEX.md", MAX_ADR_FILE_BYTES)?.is_some() {
            return Ok((dir_path, false));
        }
        let loaded = load_adrs_from_dir(&root, &dir_fd);
        if !loaded.errors.is_empty() {
            return Err(loaded.errors.join("; "));
        }
        let rendered = render_index_markdown(&loaded.records);
        write_atomic_0644_dirfd(&dir_fd, "INDEX.md", rendered.as_bytes())?;
        Ok((dir_path, true))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&dir_path).map_err(|e| e.to_string())?;
        let gi = dir_path.join(".gitignore");
        if !gi.exists() {
            fs::write(&gi, ADR_GITIGNORE_CONTENT).map_err(|e| e.to_string())?;
        }
        let idx = dir_path.join("INDEX.md");
        if idx.exists() {
            return Ok((dir_path, false));
        }
        let loaded = load_adrs_from_dir(&root);
        if !loaded.errors.is_empty() {
            return Err(loaded.errors.join("; "));
        }
        fs::write(&idx, render_index_markdown(&loaded.records)).map_err(|e| e.to_string())?;
        Ok((dir_path, true))
    }
}

#[derive(Debug)]
pub struct RenderReport {
    pub total_adrs: usize,
    pub updated_files: Vec<String>,
    pub drifted_files: Vec<String>,
}

/// Deterministically render or check Markdown parity for every ADR and `INDEX.md`.
pub fn render_repo(repo: &Path, check_only: bool) -> Result<RenderReport, Vec<String>> {
    let root = open_repo_root(repo).map_err(|e| vec![e])?;
    #[cfg(unix)]
    {
        let dir_fd = open_rel_dir_nofollow(&root, &["docs", "adr"], false)
            .map_err(|e| vec![e.into_string()])?;
        let _lock = if check_only {
            None
        } else {
            Some(DirFlockGuard::acquire(&dir_fd, ".adr.lock").map_err(|e| vec![e])?)
        };

        let loaded = load_adrs_from_dir(&root, &dir_fd);
        if !loaded.errors.is_empty() {
            return Err(loaded.errors);
        }

        let mut targets: Vec<(String, String)> = Vec::with_capacity(loaded.records.len() + 1);
        for rec in &loaded.records {
            targets.push((rec.markdown_filename(), render_adr_markdown(rec)));
        }
        targets.push(("INDEX.md".to_string(), render_index_markdown(&loaded.records)));

        let mut updated_files = Vec::new();
        let mut drifted_files = Vec::new();

        for (fname, expected) in targets {
            let existing = read_file_in_dirfd(&dir_fd, &fname, MAX_ADR_FILE_BYTES)
                .map_err(|e| vec![format!("docs/adr/{fname}: {e}")])?;
            if existing.as_deref() != Some(expected.as_str()) {
                if check_only {
                    drifted_files.push(format!("docs/adr/{fname}"));
                } else {
                    write_atomic_0644_dirfd(&dir_fd, &fname, expected.as_bytes())
                        .map_err(|e| vec![e])?;
                    updated_files.push(format!("docs/adr/{fname}"));
                }
            }
        }

        Ok(RenderReport {
            total_adrs: loaded.records.len(),
            updated_files,
            drifted_files,
        })
    }
    #[cfg(not(unix))]
    {
        let dir_path = adr_dir_path(&root);
        let loaded = load_adrs_from_dir(&root);
        if !loaded.errors.is_empty() {
            return Err(loaded.errors);
        }
        let mut targets: Vec<(String, String)> = Vec::with_capacity(loaded.records.len() + 1);
        for rec in &loaded.records {
            targets.push((rec.markdown_filename(), render_adr_markdown(rec)));
        }
        targets.push(("INDEX.md".to_string(), render_index_markdown(&loaded.records)));
        let mut updated_files = Vec::new();
        let mut drifted_files = Vec::new();
        for (fname, expected) in targets {
            let p = dir_path.join(&fname);
            let existing = fs::read_to_string(&p).ok();
            if existing.as_deref() != Some(expected.as_str()) {
                if check_only {
                    drifted_files.push(format!("docs/adr/{fname}"));
                } else {
                    fs::write(&p, expected.as_bytes()).map_err(|e| vec![e.to_string()])?;
                    updated_files.push(format!("docs/adr/{fname}"));
                }
            }
        }
        Ok(RenderReport {
            total_adrs: loaded.records.len(),
            updated_files,
            drifted_files,
        })
    }
}

/// Atomically create the next monotonic ADR (`ADR-XXXX-<slug>.json` + `.md` + `INDEX.md`).
/// When `--supersedes ADR-YYYY` is supplied on a non-proposed ADR, symmetrically updates
/// `ADR-YYYY` (`status="superseded"`, `superseded_by=new_id`) under the same lock, with rollback
/// of written/modified files if any write fails mid-flight.
pub fn create_new_adr(repo: &Path, mut draft: AdrRecord) -> Result<AdrRecord, Vec<String>> {
    // 1. Pre-validate all user-supplied fields BEFORE creating docs/adr/ or lockfile!
    let pre_errs = draft.validate_draft();
    if !pre_errs.is_empty() {
        return Err(pre_errs);
    }

    let root = open_repo_root(repo).map_err(|e| vec![e])?;
    #[cfg(unix)]
    {
        let dir_fd = open_rel_dir_nofollow(&root, &["docs", "adr"], true)
            .map_err(|e| vec![e.into_string()])?;
        let _lock = DirFlockGuard::acquire(&dir_fd, ".adr.lock").map_err(|e| vec![e])?;

        let loaded = load_adrs_from_dir(&root, &dir_fd);
        if !loaded.errors.is_empty() {
            return Err(loaded.errors);
        }

        let mut max_num: u32 = 0;
        for existing in &loaded.records {
            if let Some(n) = parse_adr_id_num(&existing.id)
                && n > max_num
            {
                max_num = n;
            }
            if existing.slug == draft.slug {
                return Err(vec![format!(
                    "duplicate slug '{}': already used by {}",
                    draft.slug, existing.id
                )]);
            }
        }

        let next_num = max_num + 1;
        if next_num > 9999 {
            return Err(vec!["ADR ID sequence exhausted (> 9999)".to_string()]);
        }
        draft.id = format!("ADR-{next_num:04}");

        let fname = draft.canonical_filename();
        let val_errs = draft.validate(Some(&fname));
        if !val_errs.is_empty() {
            return Err(val_errs);
        }

        let mut candidate_all = loaded.records;
        let mut updated_old: Option<AdrRecord> = None;

        if let Some(ref old_id) = draft.supersedes {
            let Some(pos) = candidate_all.iter().position(|r| r.id == *old_id) else {
                return Err(vec![format!(
                    "{}: supersedes target '{old_id}' not found in docs/adr",
                    draft.id
                )]);
            };
            if draft.status != "proposed" {
                let target = &candidate_all[pos];
                if target.status == "superseded" || target.superseded_by.is_some() {
                    return Err(vec![format!(
                        "{}: cannot supersede '{old_id}' because it is already superseded (superseded_by={:?})",
                        draft.id, target.superseded_by
                    )]);
                }
                let mut mutated = target.clone();
                mutated.status = "superseded".to_string();
                mutated.superseded_by = Some(draft.id.clone());
                let m_errs = mutated.validate(Some(&mutated.canonical_filename()));
                if !m_errs.is_empty() {
                    return Err(m_errs);
                }
                candidate_all[pos] = mutated.clone();
                updated_old = Some(mutated);
            }
        }

        candidate_all.push(draft.clone());
        let graph_errs = validate_supersession_graph(&candidate_all);
        if !graph_errs.is_empty() {
            return Err(graph_errs);
        }

        // Build full write plan (filename, new_bytes) + capture previous bytes for rollback.
        let mut plan: Vec<(String, Vec<u8>)> = Vec::new();
        if read_file_in_dirfd(&dir_fd, ".gitignore", 16 * 1024)
            .map_err(|e| vec![e])?
            .is_none()
        {
            plan.push((".gitignore".to_string(), ADR_GITIGNORE_CONTENT.to_vec()));
        }
        plan.push((fname, draft.to_canonical_json().into_bytes()));
        plan.push((
            draft.markdown_filename(),
            render_adr_markdown(&draft).into_bytes(),
        ));
        if let Some(ref old_rec) = updated_old {
            plan.push((
                old_rec.canonical_filename(),
                old_rec.to_canonical_json().into_bytes(),
            ));
            plan.push((
                old_rec.markdown_filename(),
                render_adr_markdown(old_rec).into_bytes(),
            ));
        }
        plan.push((
            "INDEX.md".to_string(),
            render_index_markdown(&candidate_all).into_bytes(),
        ));

        let mut backups: Vec<(String, Option<Vec<u8>>)> = Vec::with_capacity(plan.len());
        for (name, _) in &plan {
            let prev = read_file_in_dirfd(&dir_fd, name, MAX_ADR_FILE_BYTES)
                .map_err(|e| vec![e])?
                .map(String::into_bytes);
            backups.push((name.clone(), prev));
        }

        for (written_count, (name, bytes)) in plan.iter().enumerate() {
            if let Err(e) = write_atomic_0644_dirfd(&dir_fd, name, bytes) {
                // Roll back already-written files in reverse order.
                for (bname, prev) in backups[..written_count].iter().rev() {
                    match prev {
                        Some(old_bytes) => {
                            let _ = write_atomic_0644_dirfd(&dir_fd, bname, old_bytes);
                        }
                        None => unlink_in_dirfd(&dir_fd, bname),
                    }
                }
                return Err(vec![e]);
            }
        }

        Ok(draft)
    }
    #[cfg(not(unix))]
    {
        let dir_path = adr_dir_path(&root);
        fs::create_dir_all(&dir_path).map_err(|e| vec![e.to_string()])?;
        let loaded = load_adrs_from_dir(&root);
        if !loaded.errors.is_empty() {
            return Err(loaded.errors);
        }
        let max_num = loaded
            .records
            .iter()
            .filter_map(|r| parse_adr_id_num(&r.id))
            .max()
            .unwrap_or(0);
        draft.id = format!("ADR-{:04}", max_num + 1);
        let fname = draft.canonical_filename();
        let val_errs = draft.validate(Some(&fname));
        if !val_errs.is_empty() {
            return Err(val_errs);
        }
        let mut all = loaded.records;
        all.push(draft.clone());
        fs::write(dir_path.join(&fname), draft.to_canonical_json()).map_err(|e| vec![e.to_string()])?;
        fs::write(dir_path.join(draft.markdown_filename()), render_adr_markdown(&draft))
            .map_err(|e| vec![e.to_string()])?;
        fs::write(dir_path.join("INDEX.md"), render_index_markdown(&all))
            .map_err(|e| vec![e.to_string()])?;
        Ok(draft)
    }
}

#[derive(Debug)]
pub struct CheckReport {
    pub ok: bool,
    pub adr_count: usize,
    pub linked_symptoms: usize,
    pub matched_symptom_map_rows: usize,
    pub matched_alert_keys: usize,
    pub errors: Vec<String>,
}

fn contains_word_boundary(haystack_low: &str, needle_low: &str) -> bool {
    let hb = haystack_low.as_bytes();
    let nb = needle_low.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    for i in 0..=hb.len() - nb.len() {
        if &hb[i..i + nb.len()] == nb {
            let left_ok = i == 0 || !is_word(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_word(hb[i + nb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

/// Precision-checked symptom-map cross-reference matcher (avoids 3-char accidental collisions).
pub fn symptom_matches_map_row(token: &str, row: &SymptomMapRow) -> bool {
    let t = token.trim().to_ascii_lowercase();
    if t.len() < 2 {
        return false;
    }
    if row.section_slug == t {
        return true;
    }
    let primary_hay = format!("{} {} {}", row.symptom, row.check_cmd, row.hard_guard)
        .to_ascii_lowercase();
    if contains_word_boundary(&primary_hay, &t) {
        return true;
    }
    // Multi-word phrase (spaces present) matched verbatim in symptom/root_cause/hard_guard
    if t.contains(' ') {
        let full_hay = format!("{} {} {}", row.symptom, row.root_cause, row.hard_guard)
            .to_ascii_lowercase();
        return full_hay.contains(&t);
    }
    // Hyphenated/delimited slug tokens: require >= 2 distinctive tokens (>= 4 chars) ALL matching word boundaries in primary columns
    let parts: Vec<&str> = t
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| p.len() >= 4)
        .collect();
    parts.len() >= 2 && parts.iter().all(|p| contains_word_boundary(&primary_hay, p))
}

/// Comprehensive fail-closed validator for `<repo>/docs/adr/`.
pub fn check_repo(
    repo: &Path,
    symptom_map_override: Option<&Path>,
    alert_map_override: Option<&Path>,
    allow_empty: bool,
) -> CheckReport {
    let mut errors = Vec::new();
    let root = match open_repo_root(repo) {
        Ok(r) => r,
        Err(e) => {
            return CheckReport {
                ok: false,
                adr_count: 0,
                linked_symptoms: 0,
                matched_symptom_map_rows: 0,
                matched_alert_keys: 0,
                errors: vec![e],
            };
        }
    };

    #[cfg(unix)]
    let (loaded, opt_dir_fd) = match open_rel_dir_nofollow(&root, &["docs", "adr"], false) {
        Ok(dir_fd) => {
            let l = load_adrs_from_dir(&root, &dir_fd);
            (l, Some(dir_fd))
        }
        Err(e) => (
            LoadedRepoAdrs {
                records: Vec::new(),
                errors: vec![e.into_string()],
            },
            None,
        ),
    };
    #[cfg(not(unix))]
    let loaded = load_repo_adrs(repo);

    errors.extend(loaded.errors);

    if loaded.records.is_empty() && !allow_empty && errors.is_empty() {
        errors.push(
            "docs/adr contains 0 ADR JSON records (pass --allow-empty to allow)".to_string(),
        );
    }

    // Supersession graph referential integrity + bidirectional symmetry + cycle checks
    errors.extend(validate_supersession_graph(&loaded.records));

    // Deterministic Markdown parity check (strictly via dirfd nofollow)
    #[cfg(unix)]
    if let Some(ref dir_fd) = opt_dir_fd {
        for rec in &loaded.records {
            let md_name = rec.markdown_filename();
            let expected = render_adr_markdown(rec);
            match read_file_in_dirfd(dir_fd, &md_name, MAX_ADR_FILE_BYTES) {
                Ok(Some(actual)) if actual == expected => {}
                Ok(Some(_)) => errors.push(format!(
                    "docs/adr/{md_name}: markdown drift from canonical JSON (run `pure-adr render`)"
                )),
                Ok(None) => errors.push(format!(
                    "docs/adr/{md_name}: missing rendered markdown (run `pure-adr render`)"
                )),
                Err(e) => errors.push(format!("docs/adr/{md_name}: {e}")),
            }
        }
        let has_idx = adr_dir_path(&root).join("INDEX.md").exists();
        if !loaded.records.is_empty() || has_idx {
            let expected_idx = render_index_markdown(&loaded.records);
            match read_file_in_dirfd(dir_fd, "INDEX.md", MAX_ADR_FILE_BYTES) {
                Ok(Some(actual)) if actual == expected_idx => {}
                Ok(Some(_)) => errors.push(
                    "docs/adr/INDEX.md: drift from canonical ADR JSONs (run `pure-adr render`)"
                        .to_string(),
                ),
                Ok(None) => errors.push(
                    "docs/adr/INDEX.md: missing rendered index (run `pure-adr render`)".to_string(),
                ),
                Err(e) => errors.push(format!("docs/adr/INDEX.md: {e}")),
            }
        }
    }

    // Validate coo/specs/adr-schema.v1.json via nofollow read inside repo_fd if present
    match read_rel_file_nofollow(
        &root,
        &["coo", "specs", "adr-schema.v1.json"],
        MAX_ADR_FILE_BYTES,
    ) {
        Ok(Some(spec_raw)) => {
            if let Err(spec_errs) =
                validate_schema_spec_json(&spec_raw, "coo/specs/adr-schema.v1.json")
            {
                errors.extend(spec_errs);
            }
        }
        Ok(None) => {}
        Err(e) => errors.push(format!("coo/specs/adr-schema.v1.json: {e}")),
    }

    // Bidirectional Symptom-Map & Alert-Map cross-check (with wildcard alert-key resolution)
    let symptom_rows: Vec<SymptomMapRow> =
        match load_symptom_map_for_repo(&root, symptom_map_override) {
            Ok(rows) => rows,
            Err(e) => {
                errors.push(e);
                Vec::new()
            }
        };

    let (has_alert_map, alert_entries): (bool, Vec<AlertEntry>) =
        match load_alert_map_for_repo(&root, alert_map_override) {
            Ok(pair) => pair,
            Err(e) => {
                errors.push(e);
                (true, Vec::new())
            }
        };

    let mut linked_symptoms = 0usize;
    let mut matched_symptom_map_rows = 0usize;
    let mut matched_alert_keys = 0usize;

    for rec in &loaded.records {
        for sym in &rec.symptoms {
            linked_symptoms += 1;
            let mut sym_matched_alert = false;
            let mut sym_matched_map = false;

            let mut explicit_alerts = Vec::new();
            let mut explicit_symptoms = Vec::new();

            if let Some(k) = sym.id.strip_prefix("alert:") {
                explicit_alerts.push(k);
            } else if let Some(tok) = sym.id.strip_prefix("symptom:") {
                explicit_symptoms.push(tok);
            }

            if let Some(ref sref) = sym.symptom_ref {
                if let Some(k) = sref.strip_prefix("alert:") {
                    explicit_alerts.push(k);
                } else if let Some(tok) = sref.strip_prefix("symptom:") {
                    explicit_symptoms.push(tok);
                } else {
                    errors.push(format!(
                        "{}: symptom_ref '{}' has unsupported scheme (expected alert: or symptom:)",
                        rec.id, sref
                    ));
                }
            }

            for ak in explicit_alerts {
                let ak_norm = ak.trim();
                if ak_norm.is_empty() {
                    errors.push(format!("{}: empty alert: reference", rec.id));
                } else if !has_alert_map {
                    errors.push(format!(
                        "{}: alert reference 'alert:{ak}' requires alert-map.json (not found)",
                        rec.id
                    ));
                } else if resolve_alert_entry(&alert_entries, ak_norm).is_none() {
                    errors.push(format!(
                        "{}: unresolved alert reference 'alert:{ak}' not found in alert-map.json",
                        rec.id
                    ));
                } else {
                    sym_matched_alert = true;
                }
            }

            for st in explicit_symptoms {
                let st_norm = st.trim();
                if st_norm.is_empty() {
                    errors.push(format!("{}: empty symptom: reference", rec.id));
                } else if symptom_rows.is_empty() {
                    errors.push(format!(
                        "{}: symptom reference 'symptom:{st}' requires SYMPTOM-MAP.md (not found or empty)",
                        rec.id
                    ));
                } else if !symptom_rows
                    .iter()
                    .any(|r| symptom_matches_map_row(st_norm, r))
                {
                    errors.push(format!(
                        "{}: unresolved symptom reference 'symptom:{st}' not found in SYMPTOM-MAP.md",
                        rec.id
                    ));
                } else {
                    sym_matched_map = true;
                }
            }

            // Passive cross-match accounting for non-prefixed symptom IDs (no double counting)
            if !sym.id.starts_with("alert:") && !sym.id.starts_with("symptom:") {
                if !sym_matched_alert && resolve_alert_entry(&alert_entries, &sym.id).is_some() {
                    sym_matched_alert = true;
                }
                if !sym_matched_map
                    && symptom_rows
                        .iter()
                        .any(|r| symptom_matches_map_row(&sym.id, r))
                {
                    sym_matched_map = true;
                }
            }

            if sym_matched_alert {
                matched_alert_keys += 1;
            }
            if sym_matched_map {
                matched_symptom_map_rows += 1;
            }
        }
    }

    CheckReport {
        ok: errors.is_empty(),
        adr_count: loaded.records.len(),
        linked_symptoms,
        matched_symptom_map_rows,
        matched_alert_keys,
        errors,
    }
}
