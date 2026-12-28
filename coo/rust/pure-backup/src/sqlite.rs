//! Zero-crate dynamic loader for `libsqlite3` (`.so.0` on Linux, `.dylib` on macOS) via `dlopen`/`dlsym`.
//! Provides online WAL-safe backup (`sqlite3_backup_*`) and `PRAGMA integrity_check`.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::Duration;

const RTLD_NOW: c_int = 2;
const SQLITE_OK: c_int = 0;
const SQLITE_BUSY: c_int = 5;
const SQLITE_LOCKED: c_int = 6;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_URI: c_int = 0x0000_0040;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

type FnOpenV2 = unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
type FnCloseV2 = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnBusyTimeout = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnErrmsg = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnBackupInit = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *const c_char) -> *mut c_void;
type FnBackupStep = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnBackupFinish = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnPrepareV2 = unsafe extern "C" fn(*mut c_void, *const c_char, c_int, *mut *mut c_void, *mut *const c_char) -> c_int;
type FnStep = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnColumnText = unsafe extern "C" fn(*mut c_void, c_int) -> *const c_char;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnExec = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *mut c_void, *mut *mut c_char) -> c_int;
type FnFree = unsafe extern "C" fn(*mut c_void);

pub struct SqliteApi {
    _handle: *mut c_void,
    open_v2: FnOpenV2,
    close_v2: FnCloseV2,
    busy_timeout: FnBusyTimeout,
    errmsg: FnErrmsg,
    backup_init: FnBackupInit,
    backup_step: FnBackupStep,
    backup_finish: FnBackupFinish,
    prepare_v2: FnPrepareV2,
    step: FnStep,
    column_text: FnColumnText,
    finalize: FnFinalize,
    exec: FnExec,
    free: FnFree,
}

unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
    let c_name = CString::new(name).map_err(|_| format!("invalid symbol name {name}"))?;
    unsafe {
        let ptr = dlsym(handle, c_name.as_ptr());
        if ptr.is_null() {
            let err = dlerror();
            let msg = if err.is_null() {
                "missing symbol".to_string()
            } else {
                CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            return Err(format!("dlsym({name}) failed: {msg}"));
        }
        Ok(std::mem::transmute_copy::<*mut c_void, T>(&ptr))
    }
}

impl SqliteApi {
    pub fn load() -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        let candidates = [
            "libsqlite3.dylib",
            "/usr/lib/libsqlite3.dylib",
            "/opt/homebrew/opt/sqlite/lib/libsqlite3.dylib",
            "/usr/local/opt/sqlite/lib/libsqlite3.dylib",
        ];
        #[cfg(not(target_os = "macos"))]
        let candidates = [
            "libsqlite3.so.0",
            "libsqlite3.so",
            "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
            "/usr/lib/aarch64-linux-gnu/libsqlite3.so.0",
        ];
        let mut handle: *mut c_void = ptr::null_mut();
        for cand in candidates {
            let c = CString::new(cand).unwrap();
            let h = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
            if !h.is_null() {
                handle = h;
                break;
            }
        }
        if handle.is_null() {
            let msg = unsafe {
                let err = dlerror();
                if err.is_null() {
                    "not found".to_string()
                } else {
                    CStr::from_ptr(err).to_string_lossy().into_owned()
                }
            };
            return Err(format!("failed to load libsqlite3: {msg}"));
        }
        unsafe {
            Ok(Self {
                _handle: handle,
                open_v2: load_sym(handle, "sqlite3_open_v2")?,
                close_v2: load_sym(handle, "sqlite3_close_v2")?,
                busy_timeout: load_sym(handle, "sqlite3_busy_timeout")?,
                errmsg: load_sym(handle, "sqlite3_errmsg")?,
                backup_init: load_sym(handle, "sqlite3_backup_init")?,
                backup_step: load_sym(handle, "sqlite3_backup_step")?,
                backup_finish: load_sym(handle, "sqlite3_backup_finish")?,
                prepare_v2: load_sym(handle, "sqlite3_prepare_v2")?,
                step: load_sym(handle, "sqlite3_step")?,
                column_text: load_sym(handle, "sqlite3_column_text")?,
                finalize: load_sym(handle, "sqlite3_finalize")?,
                exec: load_sym(handle, "sqlite3_exec")?,
                free: load_sym(handle, "sqlite3_free")?,
            })
        }
    }

    fn err_text(&self, db: *mut c_void) -> String {
        if db.is_null() {
            return "null sqlite handle".to_string();
        }
        unsafe {
            let p = (self.errmsg)(db);
            if p.is_null() {
                "unknown sqlite error".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        }
    }

    fn open(&self, path_or_uri: &str, flags: c_int, timeout_ms: c_int) -> Result<*mut c_void, String> {
        let c_path = CString::new(path_or_uri).map_err(|_| "invalid db path".to_string())?;
        let mut db: *mut c_void = ptr::null_mut();
        let rc = unsafe { (self.open_v2)(c_path.as_ptr(), &mut db, flags, ptr::null()) };
        if rc != SQLITE_OK {
            let msg = self.err_text(db);
            if !db.is_null() {
                unsafe { (self.close_v2)(db) };
            }
            return Err(format!("sqlite3_open_v2({path_or_uri}) rc={rc}: {msg}"));
        }
        unsafe { (self.busy_timeout)(db, timeout_ms) };
        Ok(db)
    }

    /// Runs `PRAGMA integrity_check` read-only with `immutable=1` (no stray `-wal`/`-shm`).
    pub fn integrity_check(&self, db_path: &Path) -> Result<String, String> {
        if !db_path.is_file() {
            return Err(format!("SQLite DB missing: {}", db_path.display()));
        }
        let canon = std::fs::canonicalize(db_path)
            .map_err(|e| format!("cannot resolve {}: {e}", db_path.display()))?;
        let uri = format!("file:{}?mode=ro&immutable=1", percent_encode_path(&canon));
        let db = self.open(&uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, 10_000)?;
        let res = (|| -> Result<Vec<String>, String> {
            let sql = CString::new("PRAGMA integrity_check").unwrap();
            let mut stmt: *mut c_void = ptr::null_mut();
            let rc = unsafe { (self.prepare_v2)(db, sql.as_ptr(), -1, &mut stmt, ptr::null_mut()) };
            if rc != SQLITE_OK {
                return Err(format!("prepare failed rc={rc}: {}", self.err_text(db)));
            }
            let mut rows = Vec::new();
            loop {
                let s_rc = unsafe { (self.step)(stmt) };
                if s_rc == SQLITE_ROW {
                    let tp = unsafe { (self.column_text)(stmt, 0) };
                    let val = if tp.is_null() {
                        String::new()
                    } else {
                        unsafe { CStr::from_ptr(tp).to_string_lossy().into_owned() }
                    };
                    rows.push(val);
                } else if s_rc == SQLITE_DONE {
                    break;
                } else {
                    let msg = self.err_text(db);
                    unsafe { (self.finalize)(stmt) };
                    return Err(format!("PRAGMA integrity_check error rc={s_rc}: {msg}"));
                }
            }
            unsafe { (self.finalize)(stmt) };
            Ok(rows)
        })();
        unsafe { (self.close_v2)(db) };
        let rows = res?;
        if rows != vec!["ok".to_string()] {
            return Err(format!(
                "PRAGMA integrity_check failed for {}: {rows:?}",
                db_path.display()
            ));
        }
        Ok("ok".to_string())
    }

    /// Performs an online WAL-safe backup (256 pages per step) from `src_db` to `dst_db`.
    pub fn backup_online(&self, src_db: &Path, dst_db: &Path) -> Result<(), String> {
        if !src_db.is_file() {
            return Err(format!("Source SQLite DB not found: {}", src_db.display()));
        }
        let canon = std::fs::canonicalize(src_db)
            .map_err(|e| format!("cannot resolve {}: {e}", src_db.display()))?;
        let src_uri = format!("file:{}?mode=ro", percent_encode_path(&canon));
        let src = self.open(&src_uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, 15_000)?;
        let dst_s = dst_db.to_string_lossy().into_owned();
        let dst = match self.open(&dst_s, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 15_000) {
            Ok(d) => d,
            Err(e) => {
                unsafe { (self.close_v2)(src) };
                return Err(e);
            }
        };

        let main_c = CString::new("main").unwrap();
        let bk = unsafe { (self.backup_init)(dst, main_c.as_ptr(), src, main_c.as_ptr()) };
        if bk.is_null() {
            let msg = self.err_text(dst);
            unsafe {
                (self.close_v2)(dst);
                (self.close_v2)(src);
            }
            return Err(format!("sqlite3_backup_init failed: {msg}"));
        }

        let mut step_rc: c_int;
        loop {
            step_rc = unsafe { (self.backup_step)(bk, 256) };
            if step_rc == SQLITE_OK || step_rc == SQLITE_BUSY || step_rc == SQLITE_LOCKED {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            break;
        }
        let fin_rc = unsafe { (self.backup_finish)(bk) };
        let dst_err = self.err_text(dst);
        unsafe {
            (self.close_v2)(dst);
            (self.close_v2)(src);
        }
        if step_rc != SQLITE_DONE || fin_rc != SQLITE_OK {
            return Err(format!(
                "sqlite3_backup failed step_rc={step_rc} fin_rc={fin_rc}: {dst_err}"
            ));
        }
        Ok(())
    }

    /// Executes SQL statements against a writable DB (used by self-tests).
    pub fn exec_sql(&self, db_path: &Path, sql: &str) -> Result<(), String> {
        let p = db_path.to_string_lossy().into_owned();
        let db = self.open(&p, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 10_000)?;
        let c_sql = CString::new(sql).map_err(|_| "invalid sql".to_string())?;
        let mut err_p: *mut c_char = ptr::null_mut();
        let rc = unsafe { (self.exec)(db, c_sql.as_ptr(), ptr::null_mut(), ptr::null_mut(), &mut err_p) };
        let err_msg = if !err_p.is_null() {
            let s = unsafe { CStr::from_ptr(err_p).to_string_lossy().into_owned() };
            unsafe { (self.free)(err_p.cast::<c_void>()) };
            s
        } else {
            self.err_text(db)
        };
        unsafe { (self.close_v2)(db) };
        if rc != SQLITE_OK {
            return Err(format!("sqlite3_exec failed rc={rc}: {err_msg}"));
        }
        Ok(())
    }
}

fn percent_encode_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
