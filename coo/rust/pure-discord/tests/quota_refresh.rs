use pure_discord::quick_cmd::{
    QUOTA_REFRESH_TIMEOUT_SECS, QUOTA_REFRESH_TTL_SECS, parse_quota_summary,
    render_quota_at, render_quota_with_refresh_at,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-qref-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn write_exec_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected 0600 on {}, got {mode:o}", path.display());
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

fn file_mtime_secs(path: &Path) -> f64 {
    fs::symlink_metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

#[test]
fn parse_quota_summary_parses_tsv_strips_ansi_and_rejects_garbage_and_secrets() {
    let sample_tsv = [
        "Gemini Models\tWeekly Limit Remaining\t74%\t2027-01-03T14:08:18Z",
        "Gemini Models\tFive Hour Limit Remaining\t85%\t2026-12-30T05:46:08Z",
        "Claude and GPT models\tWeekly Limit Remaining\t78%\t2027-01-02T15:47:16Z",
        "Claude and GPT models\tFive Hour Limit Remaining\t100%\t",
    ]
    .join("\n");
    assert_eq!(
        parse_quota_summary(&sample_tsv).as_deref(),
        Some("Gemini 5h 85% · 7d 74%  │  Claude/GPT 5h 100% · 7d 78%")
    );

    // Identical Claude/GPT 5h and 7d collapse to match pure-hub / tmux-hub.
    let ansi_sample = concat!(
        "\x1b[32mGemini Five Hour Remaining: 84%\x1b[0m\n",
        "\x1b[32mGemini Weekly Remaining: 62%\x1b[0m\n",
        "Claude Five Hour Remaining: 100%\n",
        "Claude Weekly Remaining: 100%\n",
    );
    assert_eq!(
        parse_quota_summary(ansi_sample).as_deref(),
        Some("Gemini 5h 84% · 7d 62%  │  Claude/GPT 100%")
    );

    // Rejects empty, garbage, out-of-range, negative, decimal, and embedded percentages.
    assert_eq!(parse_quota_summary(""), None);
    assert_eq!(parse_quota_summary("error: auth expired\n"), None);
    assert_eq!(parse_quota_summary("Gemini Five Hour 150%\n"), None);
    assert_eq!(parse_quota_summary("Gemini Weekly 9999%\n"), None);
    assert_eq!(parse_quota_summary("Gemini Five Hour -10%\n"), None);
    assert_eq!(parse_quota_summary("Gemini Five Hour +10%\n"), None);
    assert_eq!(parse_quota_summary("Gemini Five Hour 99.5%\n"), None);
    assert_eq!(parse_quota_summary("Gemini Five Hour url=foo50%20bar\n"), None);

    // Separate Claude and GPT lines render individually only when both exist and differ.
    let separate_diff = [
        "Claude Models\tFive Hour Limit Remaining\t80%\t",
        "Claude Models\tWeekly Limit Remaining\t70%\t",
        "GPT Models\tFive Hour Limit Remaining\t60%\t",
        "GPT Models\tWeekly Limit Remaining\t50%\t",
    ]
    .join("\n");
    assert_eq!(
        parse_quota_summary(&separate_diff).as_deref(),
        Some("Claude 5h 80% · 7d 70%  │  GPT 5h 60% · 7d 50%")
    );
    let separate_equal = [
        "Claude Models\tFive Hour Limit Remaining\t90%\t",
        "Claude Models\tWeekly Limit Remaining\t75%\t",
        "GPT Models\tFive Hour Limit Remaining\t90%\t",
        "GPT Models\tWeekly Limit Remaining\t75%\t",
    ]
    .join("\n");
    assert_eq!(
        parse_quota_summary(&separate_equal).as_deref(),
        Some("Claude/GPT 5h 90% · 7d 75%")
    );
    let gpt_only = "GPT Models\tFive Hour Limit Remaining\t88%\t\n";
    assert_eq!(
        parse_quota_summary(gpt_only).as_deref(),
        Some("Claude/GPT 5h 88%")
    );

    // Secrets, fake emails, and CGNAT IPs on stdout lines must never appear in summary.
    let fake_sk = ["sk", "-agy0123456789abcdef0123"].concat();
    let fake_email = ["user", "@", "example.test"].concat();
    let fake_ip = ["100", "64", "9", "9"].join(".");
    let noisy = format!(
        "account={fake_email} key={fake_sk} host={fake_ip}\nGemini Five Hour Remaining: 70% {fake_sk} {fake_email}\nGemini Weekly Remaining: 50% {fake_ip}\n"
    );
    let parsed = parse_quota_summary(&noisy).unwrap();
    assert_eq!(parsed, "Gemini 5h 70% · 7d 50%");
    assert!(!parsed.contains(&fake_sk));
    assert!(!parsed.contains(&fake_email));
    assert!(!parsed.contains(&fake_ip));
}

#[cfg(unix)]
#[test]
fn fresh_cache_returns_immediately_without_invoking_agy() {
    assert_eq!(QUOTA_REFRESH_TTL_SECS, 300.0);
    assert_eq!(QUOTA_REFRESH_TIMEOUT_SECS, 8);

    let dir = temp_dir("fresh");
    let cache = dir.join("agy-usage-cache.txt");
    let marker = dir.join("invoked");
    let shim = dir.join("fake-agy");
    write_exec_script(
        &shim,
        &format!("touch '{}'\nexit 0", marker.display()),
    );
    fs::write(&cache, "Gemini 5h 91% · 7d 75%  │  Claude/GPT 5h 98% · 7d 78%\n").unwrap();
    let now_s = file_mtime_secs(&cache) + 60.0;

    let out = render_quota_with_refresh_at(
        &cache,
        Some(&shim),
        now_s,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(!marker.exists(), "fresh cache must NOT invoke agy");
    assert!(out.starts_with("額度："), "out={out}");
    assert!(out.contains("Gemini 5h 91% · 7d 75%"), "out={out}");
    assert!(!out.contains("過期"), "fresh cache flagged stale: {out}");
    assert!(
        pure_reply_lint::lint_text(&out, "quota_refresh_fresh").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out, "quota_refresh_fresh")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn missing_and_stale_cache_refresh_atomically_0600_and_sanitize_env() {
    let dir = temp_dir("refresh-ok");
    let state_dir = dir.join("state");
    let cache = state_dir.join("agy-usage-cache.txt");
    let env_report = dir.join("env-report.txt");
    let args_report = dir.join("args-report.txt");
    let stdin_report = dir.join("stdin-report.txt");
    let shim = dir.join("fake-agy");
    write_exec_script(
        &shim,
        &format!(
            concat!(
                "printf '%s|%s' \"${{GEMINI_API_KEY:-UNSET}}\" \"${{GEMINI_BACKUP_API_KEY:-UNSET}}\" > '{env_rep}'\n",
                "printf '%s' \"$*\" > '{args_rep}'\n",
                "cat > '{stdin_rep}'\n",
                "printf 'Gemini Models\\tWeekly Limit Remaining\\t74%%\\t2027-01-03T14:08:18Z\\n'\n",
                "printf 'Gemini Models\\tFive Hour Limit Remaining\\t85%%\\t2026-12-30T05:46:08Z\\n'\n",
                "printf 'Claude and GPT models\\tWeekly Limit Remaining\\t78%%\\t2027-01-02T15:47:16Z\\n'\n",
                "printf 'Claude and GPT models\\tFive Hour Limit Remaining\\t99%%\\t\\n'\n",
            ),
            env_rep = env_report.display(),
            args_rep = args_report.display(),
            stdin_rep = stdin_report.display(),
        ),
    );

    // 1. Missing cache creates parent dir + writes 0600 atomically with zero temp leftovers.
    let out_miss = render_quota_with_refresh_at(
        &cache,
        Some(&shim),
        now_secs(),
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_miss.contains("Gemini 5h 85% · 7d 74%"), "out={out_miss}");
    assert!(out_miss.contains("Claude/GPT 5h 99% · 7d 78%"), "out={out_miss}");
    assert!(!out_miss.contains("過期"), "out={out_miss}");
    assert_mode_0600(&cache);
    assert_eq!(
        fs::read_to_string(&cache).unwrap(),
        "Gemini 5h 85% · 7d 74%  │  Claude/GPT 5h 99% · 7d 78%\n"
    );
    assert_eq!(fs::read_to_string(&env_report).unwrap(), "UNSET|UNSET");
    assert_eq!(
        fs::read_to_string(&args_report).unwrap(),
        "--settings {\"modelProvider\":\"\"} usage"
    );
    assert_eq!(fs::read_to_string(&stdin_report).unwrap(), "");
    let entries: Vec<_> = fs::read_dir(&state_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["agy-usage-cache.txt".to_string()]);
    assert!(
        pure_reply_lint::lint_text(&out_miss, "quota_refresh_missing_ok").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out_miss, "quota_refresh_missing_ok")
    );

    // 2. Stale cache refreshes to new reading.
    fs::write(&cache, "Gemini 5h 11% · 7d 22%\n").unwrap();
    let stale_now = file_mtime_secs(&cache) + QUOTA_REFRESH_TTL_SECS + 15.0;
    let out_stale = render_quota_with_refresh_at(
        &cache,
        Some(&shim),
        stale_now,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_stale.contains("Gemini 5h 85% · 7d 74%"), "out={out_stale}");
    assert!(!out_stale.contains("過期"), "out={out_stale}");
    assert_mode_0600(&cache);
    assert_eq!(
        fs::read_to_string(&cache).unwrap(),
        "Gemini 5h 85% · 7d 74%  │  Claude/GPT 5h 99% · 7d 78%\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn future_mtime_cache_is_treated_as_stale() {
    let dir = temp_dir("future-mtime");
    let cache = dir.join("agy-usage-cache.txt");
    fs::write(&cache, "Gemini 5h 33% · 7d 44%\n").unwrap();
    let future_now = file_mtime_secs(&cache) - 3600.0;

    // With working shim -> refreshes cache.
    let ok_shim = dir.join("ok-agy");
    write_exec_script(
        &ok_shim,
        "printf 'Gemini Models\\tFive Hour Limit Remaining\\t88%%\\t\\n'\nprintf 'Gemini Models\\tWeekly Limit Remaining\\t66%%\\t\\n'",
    );
    let out_ok = render_quota_with_refresh_at(
        &cache,
        Some(&ok_shim),
        future_now,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_ok.contains("Gemini 5h 88% · 7d 66%"), "out={out_ok}");
    assert_eq!(fs::read_to_string(&cache).unwrap(), "Gemini 5h 88% · 7d 66%\n");

    // With failing shim -> preserves cache and annotates time anomaly + failure.
    fs::write(&cache, "Gemini 5h 33% · 7d 44%\n").unwrap();
    let fail_shim = dir.join("fail-agy");
    write_exec_script(&fail_shim, "exit 1");
    let out_fail = render_quota_with_refresh_at(
        &cache,
        Some(&fail_shim),
        future_now,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_fail.contains("Gemini 5h 33% · 7d 44%"), "out={out_fail}");
    assert!(out_fail.contains("時間異常") || out_fail.contains("過期"), "out={out_fail}");
    assert!(out_fail.contains("失敗"), "out={out_fail}");
    assert_eq!(fs::read_to_string(&cache).unwrap(), "Gemini 5h 33% · 7d 44%\n");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn hung_agy_times_out_kills_process_and_falls_back_to_stale_cache() {
    let dir = temp_dir("timeout");
    let cache = dir.join("agy-usage-cache.txt");
    let pidfile = dir.join("shim.pid");
    let grandchild_pidfile = dir.join("grandchild.pid");
    let old_content = "Gemini 5h 55% · 7d 65%\n";
    fs::write(&cache, old_content).unwrap();
    let stale_now = file_mtime_secs(&cache) + QUOTA_REFRESH_TTL_SECS + 1800.0;

    let shim = dir.join("hang-agy");
    write_exec_script(
        &shim,
        &format!(
            "echo $$ > '{}'\nsleep 30 &\necho $! > '{}'\nsleep 30\n",
            pidfile.display(),
            grandchild_pidfile.display()
        ),
    );

    let start = Instant::now();
    let out = render_quota_with_refresh_at(
        &cache,
        Some(&shim),
        stale_now,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_millis(600),
    );
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(3),
        "timed-out agy hung too long: {elapsed:?}"
    );
    assert!(out.contains("Gemini 5h 55% · 7d 65%"), "out={out}");
    assert!(out.contains("過期"), "expected stale note: {out}");
    assert!(out.contains("逾時"), "expected timeout note: {out}");
    assert_eq!(fs::read_to_string(&cache).unwrap(), old_content);
    assert!(
        pure_reply_lint::lint_text(&out, "quota_refresh_timeout").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out, "quota_refresh_timeout")
    );

    // Ensure spawned shim PID and background grandchild PID are gone (killed and reaped).
    let shim_pid_s = fs::read_to_string(&pidfile).unwrap_or_default();
    let gc_pid_s = fs::read_to_string(&grandchild_pidfile).unwrap_or_default();
    assert!(!shim_pid_s.trim().is_empty(), "shim pidfile not written");
    assert!(!gc_pid_s.trim().is_empty(), "grandchild pidfile not written");
    for (label, pid_s) in [("shim", shim_pid_s.trim()), ("grandchild", gc_pid_s.trim())] {
        let mut dead = false;
        let check_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < check_deadline {
            let proc_dir = PathBuf::from("/proc").join(pid_s);
            if !proc_dir.exists() {
                dead = true;
                break;
            }
            // Wait briefly for kernel process teardown after SIGKILL.
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(dead, "{label} pid {pid_s} still alive after timeout");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn stdout_overflow_fails_fast_without_timeout_and_preserves_cache() {
    let dir = temp_dir("stdout-overflow");
    let cache = dir.join("agy-usage-cache.txt");
    let old_content = "Gemini 5h 48% · 7d 72%\n";
    fs::write(&cache, old_content).unwrap();
    let stale_now = file_mtime_secs(&cache) + QUOTA_REFRESH_TTL_SECS + 600.0;

    // Emit >128 KiB (larger than Linux 64 KiB pipe buffer) followed by valid quota line.
    let shim = dir.join("flood-agy");
    write_exec_script(
        &shim,
        "head -c 163840 /dev/zero | tr '\\0' 'x'\nprintf '\\nGemini Five Hour Remaining: 99%%\\n'\n",
    );

    let start = Instant::now();
    let out = render_quota_with_refresh_at(
        &cache,
        Some(&shim),
        stale_now,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(8),
    );
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "stdout overflow stalled instead of failing fast: {elapsed:?}"
    );
    assert!(out.contains("Gemini 5h 48% · 7d 72%"), "out={out}");
    assert!(out.contains("過期"), "out={out}");
    assert!(out.contains("失敗"), "expected failure (not timeout): {out}");
    assert!(!out.contains("逾時"), "stdout overflow hit timeout: {out}");
    assert_eq!(fs::read_to_string(&cache).unwrap(), old_content);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn failed_empty_garbage_or_secret_agy_output_preserves_cache() {
    let dir = temp_dir("invalid-out");
    let cache = dir.join("agy-usage-cache.txt");
    let old_content = "Gemini 5h 42% · 7d 71%\n";
    let fake_sk = ["sk", "-bad0123456789abcdef0123"].concat();

    for (name, script) in [
        ("nonzero", "printf 'Gemini Five Hour 99%%\\n'\nexit 2".to_string()),
        ("empty", "exit 0".to_string()),
        ("garbage", "printf 'not quota data\\n'\nexit 0".to_string()),
        ("secret_only", format!("printf 'token={fake_sk}\\n'\nexit 0")),
    ] {
        fs::write(&cache, old_content).unwrap();
        let stale_now = file_mtime_secs(&cache) + QUOTA_REFRESH_TTL_SECS + 600.0;
        let shim = dir.join(format!("shim-{name}"));
        write_exec_script(&shim, &script);

        let out = render_quota_with_refresh_at(
            &cache,
            Some(&shim),
            stale_now,
            QUOTA_REFRESH_TTL_SECS,
            Duration::from_secs(5),
        );
        assert!(out.contains("Gemini 5h 42% · 7d 71%"), "case={name} out={out}");
        assert!(out.contains("過期"), "case={name} out={out}");
        assert!(out.contains("失敗"), "case={name} out={out}");
        assert!(!out.contains(&fake_sk), "case={name} secret leaked: {out}");
        assert_eq!(
            fs::read_to_string(&cache).unwrap(),
            old_content,
            "case={name} overwrote existing valid cache"
        );
    }

    // Missing cache + missing binary returns clear non-crashing error.
    let absent = dir.join("absent.txt");
    let out_none = render_quota_with_refresh_at(
        &absent,
        None,
        now_secs(),
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_none.contains("額度"), "out={out_none}");
    assert!(out_none.contains("尚未建立"), "out={out_none}");
    assert!(out_none.contains("重新整理"), "out={out_none}");
    assert!(
        pure_reply_lint::lint_text(&out_none, "quota_refresh_missing_err").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out_none, "quota_refresh_missing_err")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn refuses_symlink_and_fifo_without_blocking_or_clobbering_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    let dir = temp_dir("special-files");
    let marker = dir.join("invoked");
    let shim = dir.join("ok-agy");
    write_exec_script(
        &shim,
        &format!(
            "touch '{}'\nprintf 'Gemini Five Hour 90%%\\n'\n",
            marker.display()
        ),
    );

    // 1. Symlink to valid decoy file: refuse read & write, do not invoke shim, preserve decoy.
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, "Gemini 5h 12% · 7d 34%\n").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();
    let sym = dir.join("sym-cache.txt");
    symlink(&decoy, &sym).unwrap();
    let out_sym = render_quota_with_refresh_at(
        &sym,
        Some(&shim),
        now_secs() + 9999.0,
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_sym.contains("讀取額度快取失敗"), "out={out_sym}");
    assert!(out_sym.contains("符號連結"), "out={out_sym}");
    assert!(!marker.exists(), "symlink target must not trigger agy refresh");
    assert_eq!(fs::read_to_string(&decoy).unwrap(), "Gemini 5h 12% · 7d 34%\n");
    assert_eq!(fs::metadata(&decoy).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(fs::symlink_metadata(&sym).unwrap().file_type().is_symlink());
    // Pure read-only path must also refuse live symlink.
    let out_sym_ro = render_quota_at(&sym, now_secs());
    assert!(out_sym_ro.contains("讀取額度快取失敗"), "ro out={out_sym_ro}");

    // 2. Symlink parent directory: refuse without writing inside decoy dir.
    let decoy_dir = dir.join("decoy-dir");
    fs::create_dir_all(&decoy_dir).unwrap();
    let sym_dir = dir.join("sym-dir");
    symlink(&decoy_dir, &sym_dir).unwrap();
    let out_sdir = render_quota_with_refresh_at(
        &sym_dir.join("agy-usage-cache.txt"),
        Some(&shim),
        now_secs(),
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_sdir.contains("讀取額度快取失敗"), "out={out_sdir}");
    assert!(!decoy_dir.join("agy-usage-cache.txt").exists());
    assert!(!marker.exists());

    // 3. Dangling symlink: refuse without creating target.
    let dangling_target = dir.join("nowhere.txt");
    let dangling = dir.join("dangling.txt");
    symlink(&dangling_target, &dangling).unwrap();
    let out_dan = render_quota_with_refresh_at(
        &dangling,
        Some(&shim),
        now_secs(),
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(out_dan.contains("讀取額度快取失敗"), "out={out_dan}");
    assert!(!dangling_target.exists());
    assert!(!marker.exists());

    // 4. FIFO: must refuse immediately without blocking.
    let fifo = dir.join("fifo-cache.txt");
    let mk = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(mk.success(), "mkfifo failed");
    let start = Instant::now();
    let out_fifo = render_quota_with_refresh_at(
        &fifo,
        Some(&shim),
        now_secs(),
        QUOTA_REFRESH_TTL_SECS,
        Duration::from_secs(5),
    );
    assert!(start.elapsed() < Duration::from_secs(1), "FIFO blocked!");
    assert!(out_fifo.contains("讀取額度快取失敗"), "out={out_fifo}");
    assert!(!marker.exists());
    let out_fifo_ro = render_quota_at(&fifo, now_secs());
    assert!(out_fifo_ro.contains("讀取額度快取失敗"), "ro out={out_fifo_ro}");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn concurrent_quota_refresh_coalesces_to_single_subprocess() {
    use std::sync::{Arc, Barrier};

    let dir = temp_dir("singleflight");
    let cache = dir.join("agy-usage-cache.txt");
    let counter = dir.join("invocations.log");
    let shim = dir.join("slow-agy");
    write_exec_script(
        &shim,
        &format!(
            "printf 'x\\n' >> '{}'\nsleep 0.25\nprintf 'Gemini Models\\tFive Hour Limit Remaining\\t91%%\\t2027-01-01T00:00:00Z\\n'\n",
            counter.display()
        ),
    );

    const N: usize = 6;
    let barrier = Arc::new(Barrier::new(N));
    let mut handles = Vec::with_capacity(N);
    let now = now_secs();
    for _ in 0..N {
        let barrier = Arc::clone(&barrier);
        let cache = cache.clone();
        let shim = shim.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            render_quota_with_refresh_at(
                &cache,
                Some(&shim),
                now,
                QUOTA_REFRESH_TTL_SECS,
                Duration::from_secs(5),
            )
        }));
    }

    let replies: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let count = fs::read_to_string(&counter).unwrap_or_default().lines().count();
    assert_eq!(count, 1, "expected exactly 1 subprocess invocation, got {count}");
    for reply in &replies {
        assert!(reply.contains("額度：") && reply.contains("91%"), "unexpected reply={reply}");
    }
    assert_mode_0600(&cache);

    let _ = fs::remove_dir_all(&dir);
}
