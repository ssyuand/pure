use pure_backup::sqlite::SqliteApi;
use pure_backup::{RETAIN_DAILY_DAYS, RETAIN_RECENT_COUNT, apply_retention};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-backup-ret-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_fake_home(root: &Path, conv_id: &str) {
    let sq = SqliteApi::load().expect("libsqlite3 required for backup test");
    let ag = root.join(".gemini/antigravity-cli");
    let asst = root.join(".local/state/assistant");
    fs::create_dir_all(ag.join("conversations")).unwrap();
    fs::create_dir_all(ag.join("brain").join(conv_id).join(".system_generated/logs")).unwrap();
    fs::create_dir_all(&asst).unwrap();
    fs::write(
        ag.join("brain")
            .join(conv_id)
            .join(".system_generated/logs/transcript.jsonl"),
        "{}\n",
    )
    .unwrap();
    fs::write(asst.join("MEMORY.md"), "mem").unwrap();
    sq.exec_sql(
        &ag.join("conversations").join(format!("{conv_id}.db")),
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t(v) VALUES('x');",
    )
    .unwrap();
    sq.exec_sql(
        &ag.join("conversation_summaries.db"),
        "PRAGMA journal_mode=WAL; CREATE TABLE s(k TEXT, v TEXT); INSERT INTO s VALUES('a','b');",
    )
    .unwrap();
}

fn list_snapshot_dirs(dest: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dest.join("snapshots"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn default_retention_constants_are_8_recent_and_7_daily() {
    assert_eq!(RETAIN_RECENT_COUNT, 8);
    assert_eq!(RETAIN_DAILY_DAYS, 7);
}

#[test]
fn apply_retention_with_new_defaults_keeps_8_recent_7_daily_and_protected() {
    let dir = temp_dir("defaults");
    for idx in 0..20 {
        let hh = idx / 4;
        let mm = (idx % 4) * 15;
        fs::create_dir_all(dir.join(format!("20261229-{hh:02}{mm:02}00"))).unwrap();
    }
    for day in 14..=28 {
        fs::create_dir_all(dir.join(format!("202612{day:02}-120000"))).unwrap();
    }
    fs::create_dir_all(dir.join("20261101-000000")).unwrap();

    let removed = apply_retention(
        &dir,
        Some("20261101-000000"),
        RETAIN_RECENT_COUNT,
        RETAIN_DAILY_DAYS,
    );
    let remaining = list_snapshot_dirs_flat(&dir);
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(remaining.len(), 15);
    assert_eq!(removed.len(), 21);
    assert!(remaining.contains(&"20261101-000000".to_string()));
    assert!(remaining.contains(&"20261223-120000".to_string()));
    assert!(!remaining.contains(&"20261222-120000".to_string()));
}

fn list_snapshot_dirs_flat(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn apply_retention_with_zero_daily_days_keeps_only_recent_and_protected() {
    let dir = temp_dir("zero-days");
    for name in [
        "20261229-100000",
        "20261229-090000",
        "20261229-080000",
        "20261228-120000",
        "20261227-120000",
        "20261101-000000",
    ] {
        fs::create_dir_all(dir.join(name)).unwrap();
    }

    let removed = apply_retention(&dir, Some("20261101-000000"), 2, 0);
    let remaining = list_snapshot_dirs_flat(&dir);
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        remaining,
        vec!["20261101-000000", "20261229-090000", "20261229-100000"]
    );
    assert_eq!(removed.len(), 3);
}

#[test]
fn cli_help_documents_retain_flags() {
    let bin = env!("CARGO_BIN_EXE_chief-context-backup");
    let out = Command::new(bin).arg("--help").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("--retain-recent"));
    assert!(stdout.contains("--retain-days"));
}

#[test]
fn cli_rejects_invalid_retain_flags_and_env_values() {
    let bin = env!("CARGO_BIN_EXE_chief-context-backup");
    let root = temp_dir("bad-args");
    let conv_id = "test-conv-bad";
    setup_fake_home(&root, conv_id);
    let dest = root.join("backups");

    for (flag, val) in [
        ("--retain-recent", "0"),
        ("--retain-recent", "-1"),
        ("--retain-recent", "abc"),
        ("--retain-recent", "+2"),
        ("--retain-recent", ""),
        ("--retain-days", "-1"),
        ("--retain-days", "abc"),
        ("--retain-days", "+1"),
        ("--retain-days", ""),
    ] {
        let out = Command::new(bin)
            .env("HOME", &root)
            .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
            .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
            .args([
                "--conv-id",
                conv_id,
                "--dest",
                dest.to_str().unwrap(),
                "--no-remote",
                flag,
                val,
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected failure for {flag} {val:?}, got exit {:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for (var, val) in [
        ("CHIEF_BACKUP_RETAIN_RECENT", "0"),
        ("CHIEF_BACKUP_RETAIN_RECENT", "-2"),
        ("CHIEF_BACKUP_RETAIN_RECENT", "xyz"),
        ("CHIEF_BACKUP_RETAIN_DAYS", "-1"),
        ("CHIEF_BACKUP_RETAIN_DAYS", "xyz"),
    ] {
        let out = Command::new(bin)
            .env("HOME", &root)
            .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
            .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
            .env(var, val)
            .args([
                "--conv-id",
                conv_id,
                "--dest",
                dest.to_str().unwrap(),
                "--no-remote",
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected failure for {var}={val:?}, got exit {:?}",
            out.status.code()
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_default_env_and_flag_precedence_prune_while_protecting_latest() {
    let bin = env!("CARGO_BIN_EXE_chief-context-backup");
    let root = temp_dir("cli-prune");
    let conv_id = "test-conv-cli";
    setup_fake_home(&root, conv_id);
    let dest = root.join("backups");
    let snaps = dest.join("snapshots");

    // 10 snapshots on same past day + 1 new snapshot from run => 11 total before pruning.
    for mm in 0..10 {
        fs::create_dir_all(snaps.join(format!("20250110-12{mm:02}00"))).unwrap();
    }

    // 1. Default retention (8 recent + 7 daily): keeps 8 total (new + 7 newest from 20250110).
    let out_def = Command::new(bin)
        .env("HOME", &root)
        .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
        .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .output()
        .unwrap();
    assert!(
        out_def.status.success(),
        "default backup failed: {}",
        String::from_utf8_lossy(&out_def.stderr)
    );
    let after_def = list_snapshot_dirs(&dest);
    assert_eq!(after_def.len(), 8, "expected 8 kept by default: {after_def:?}");
    assert!(dest.join("latest").is_dir());

    // 2. Env override: retain_recent=4, retain_days=0 keeps 4 total.
    let out_env = Command::new(bin)
        .env("HOME", &root)
        .env("CHIEF_BACKUP_RETAIN_RECENT", "4")
        .env("CHIEF_BACKUP_RETAIN_DAYS", "0")
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .output()
        .unwrap();
    assert!(
        out_env.status.success(),
        "env backup failed: {}",
        String::from_utf8_lossy(&out_env.stderr)
    );
    let after_env = list_snapshot_dirs(&dest);
    assert_eq!(after_env.len(), 4, "expected 4 kept by env: {after_env:?}");
    assert!(dest.join("latest").is_dir());

    // 3. CLI overrides env: env=10/10, CLI=--retain-recent 2 --retain-days 0 keeps 2 total.
    let out_cli = Command::new(bin)
        .env("HOME", &root)
        .env("CHIEF_BACKUP_RETAIN_RECENT", "10")
        .env("CHIEF_BACKUP_RETAIN_DAYS", "10")
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
            "--retain-recent",
            "2",
            "--retain-days",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        out_cli.status.success(),
        "cli backup failed: {}",
        String::from_utf8_lossy(&out_cli.stderr)
    );
    let after_cli = list_snapshot_dirs(&dest);
    assert_eq!(after_cli.len(), 2, "expected 2 kept by CLI: {after_cli:?}");
    assert!(dest.join("latest").is_dir());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn python_fallback_matches_retention_defaults_and_rejects_invalid_overrides() {
    let py_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../bin/chief-context-backup");
    let help = Command::new("python3")
        .arg("-B")
        .arg(&py_script)
        .arg("--help")
        .output()
        .unwrap();
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help.status.success());
    assert!(help_out.contains("--retain-recent"));
    assert!(help_out.contains("--retain-days"));

    let py_code = r#"
import datetime as dt, importlib.machinery, importlib.util, sys, tempfile
from pathlib import Path
p = sys.argv[1]
loader = importlib.machinery.SourceFileLoader('ccb', p)
spec = importlib.util.spec_from_loader('ccb', loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
assert mod.RETAIN_RECENT_COUNT == 8, mod.RETAIN_RECENT_COUNT
assert mod.RETAIN_DAILY_DAYS == 7, mod.RETAIN_DAILY_DAYS
with tempfile.TemporaryDirectory() as td:
    rd = Path(td)
    base = dt.date(2026, 12, 29)
    for i in range(20):
        (rd / f'{base.strftime("%Y%m%d")}-{i//4:02d}{(i%4)*15:02d}00').mkdir()
    for off in range(1, 15):
        d = base - dt.timedelta(days=off)
        (rd / f'{d.strftime("%Y%m%d")}-120000').mkdir()
    removed = mod.apply_retention(rd)
    kept = [x for x in rd.iterdir() if x.is_dir()]
    assert len(kept) == 14, f'kept={len(kept)}'
    assert len(removed) == 20, f'removed={len(removed)}'
"#;
    let check = Command::new("python3")
        .arg("-B")
        .arg("-c")
        .arg(py_code)
        .arg(&py_script)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "python parity check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );

    let bad = Command::new("python3")
        .arg("-B")
        .arg(&py_script)
        .args(["--retain-recent", "0"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[test]
fn rust_cli_supports_equals_flags_and_strict_exit_2_on_invalid_values() {
    let bin = env!("CARGO_BIN_EXE_chief-context-backup");
    let root = temp_dir("equals-flags");
    let conv_id = "test-conv-eq";
    setup_fake_home(&root, conv_id);
    let dest = root.join("backups");
    let snaps = dest.join("snapshots");

    for mm in 0..6 {
        fs::create_dir_all(snaps.join(format!("20250110-12{mm:02}00"))).unwrap();
    }

    // Positive: --retain-recent=2 --retain-days=0 keeps 2 snapshots (new + 1 newest).
    let out_ok = Command::new(bin)
        .env("HOME", &root)
        .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
        .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
            "--retain-recent=2",
            "--retain-days=0",
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "--retain-recent=2 --retain-days=0 failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(list_snapshot_dirs(&dest).len(), 2);

    // Positive: huge valid retain_days (i64::MAX) does not overflow or panic.
    let out_max = Command::new(bin)
        .env("HOME", &root)
        .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
        .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
            "--retain-recent=1",
            "--retain-days=9223372036854775807",
        ])
        .output()
        .unwrap();
    assert!(
        out_max.status.success(),
        "i64::MAX retain_days failed: {}",
        String::from_utf8_lossy(&out_max.stderr)
    );

    // Negative: exact exit code 2 and stderr flag name on invalid =val and space-separated forms.
    for (arg, needle) in [
        ("--retain-recent=", "--retain-recent"),
        ("--retain-recent=0", "--retain-recent"),
        ("--retain-recent=-1", "--retain-recent"),
        ("--retain-recent=abc", "--retain-recent"),
        ("--retain-days=", "--retain-days"),
        ("--retain-days=-1", "--retain-days"),
        ("--retain-days=abc", "--retain-days"),
        ("--retain-days=9223372036854775808", "--retain-days"),
    ] {
        let out = Command::new(bin)
            .env("HOME", &root)
            .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
            .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
            .args([
                "--conv-id",
                conv_id,
                "--dest",
                dest.to_str().unwrap(),
                "--no-remote",
                arg,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "arg={arg} stderr={stderr}");
        assert!(stderr.contains(needle), "arg={arg} missing {needle} in stderr={stderr}");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn python_fallback_handles_overflow_negative_recent_and_exit_2() {
    let py_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../bin/chief-context-backup");
    let root = temp_dir("py-overflow");
    let conv_id = "test-conv-py-bad";
    setup_fake_home(&root, conv_id);
    let dest = root.join("backups");

    for (args, needle) in [
        (vec!["--retain-recent", "0"], "--retain-recent"),
        (vec!["--retain-recent="], "--retain-recent"),
        (vec!["--retain-recent", "-1"], "--retain-recent"),
        (vec!["--retain-days", "-1"], "--retain-days"),
        (vec!["--retain-days="], "--retain-days"),
        (vec!["--retain-days=9223372036854775808"], "--retain-days"),
        (
            vec!["--retain-days", "99999999999999999999"],
            "--retain-days",
        ),
    ] {
        let out = Command::new("python3")
            .arg("-B")
            .arg(&py_script)
            .env("HOME", &root)
            .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
            .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
            .args([
                "--conv-id",
                conv_id,
                "--dest",
                dest.to_str().unwrap(),
                "--no-remote",
            ])
            .args(&args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "args={args:?} stderr={stderr}");
        assert!(
            stderr.contains(needle),
            "args={args:?} missing {needle} in stderr={stderr}"
        );
    }

    let py_huge_digits = "9".repeat(5000);
    let out_huge = Command::new("python3")
        .arg("-B")
        .arg(&py_script)
        .env("HOME", &root)
        .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
        .env_remove("CHIEF_BACKUP_RETAIN_DAYS")
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .arg(format!("--retain-days={py_huge_digits}"))
        .output()
        .unwrap();
    let stderr_huge = String::from_utf8_lossy(&out_huge.stderr);
    assert_eq!(out_huge.status.code(), Some(2), "huge stderr={stderr_huge}");
    assert!(stderr_huge.contains("--retain-days"));
    let _ = fs::remove_dir_all(&root);

    let py_edge = r#"
import importlib.machinery, importlib.util, sys, tempfile
from pathlib import Path
p = sys.argv[1]
loader = importlib.machinery.SourceFileLoader('ccb_edge', p)
spec = importlib.util.spec_from_loader('ccb_edge', loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

# retain_days = i64::MAX must clamp to date.min without OverflowError.
with tempfile.TemporaryDirectory() as td:
    rd = Path(td)
    (rd / '20261229-100000').mkdir()
    (rd / '20261228-100000').mkdir()
    removed = mod.apply_retention(rd, retain_recent=1, retain_days=(1 << 63) - 1)
    assert removed == [], f'unexpected removed={removed}'

# retain_recent <= 0 must keep 0 recent snapshots (not slice from end).
with tempfile.TemporaryDirectory() as td:
    rd = Path(td)
    (rd / '20261229-100000').mkdir()
    (rd / '20261229-090000').mkdir()
    (rd / '20261228-100000').mkdir()
    removed = mod.apply_retention(rd, protected_name='20261228-100000', retain_recent=-1, retain_days=0)
    kept = sorted(x.name for x in rd.iterdir() if x.is_dir())
    assert kept == ['20261228-100000'], f'kept={kept}'
    assert len(removed) == 2, f'removed={removed}'
"#;
    let check_edge = Command::new("python3")
        .arg("-B")
        .arg("-c")
        .arg(py_edge)
        .arg(&py_script)
        .output()
        .unwrap();
    assert!(
        check_edge.status.success(),
        "python edge check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&check_edge.stdout),
        String::from_utf8_lossy(&check_edge.stderr)
    );
}
