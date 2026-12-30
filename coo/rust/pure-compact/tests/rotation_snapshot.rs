use pure_compact::rotate::{
    ActiveFiles, DEFAULT_MAX_ROTATION_DB_BYTES, DEFAULT_MAX_ROTATION_STEPS, MAX_ACTIVE_FILES,
    MAX_DEAD_ENDS, MAX_SNAPSHOT_BYTES, RotateOptions, build_rotate_snapshot, collect_active_files,
    evaluate_rotation_gate, format_rotate_output, read_dead_ends, write_snapshot_only,
};
use pure_compact::{CompactOptions, CompactStatus, DEFAULT_READY_REGEX, execute_auto_compact};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let d = env::temp_dir().join(format!(
        "pure-compact-int-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@example.invalid"]);
    git(repo, &["config", "user.name", "Test User"]);
}

fn base_opts(root: &Path, repo: &Path, dead_ends_path: &Path, out_path: &Path) -> RotateOptions {
    let conv_file = root.join("conv-id");
    if !conv_file.exists() {
        fs::write(&conv_file, "conv-test-rot-1\n").unwrap();
    }
    RotateOptions {
        home_dir: root.to_path_buf(),
        pure_repo: repo.to_path_buf(),
        inbox_path: root.join("missing-inbox.jsonl"),
        health_path: root.join("missing-health.json"),
        tasks_path: root.join("missing-tasks.jsonl"),
        dead_ends_path: dead_ends_path.to_path_buf(),
        conv_id_file: conv_file,
        backup_bin: root.join("missing-backup"),
        out_path: out_path.to_path_buf(),
        docs_dir: root.join("missing-docs"),
        max_rotation_db_bytes: DEFAULT_MAX_ROTATION_DB_BYTES,
        max_rotation_steps: DEFAULT_MAX_ROTATION_STEPS,
        apply: false,
        run_systemctl: false,
        now_s: 1_798_000_000.0,
    }
}

#[test]
fn active_files_from_git_dirty_untracked_head_deduped_sorted_and_bounded() {
    let root = temp_dir("active-git");
    let repo = root.join("repo");
    init_git_repo(&repo);

    // HEAD commit touches alpha.rs and shared.rs (shared.rs will also be dirty to test dedup)
    fs::write(repo.join("shared.rs"), "v1\n").unwrap();
    fs::write(repo.join("alpha.rs"), "a1\n").unwrap();
    git(&repo, &["add", "shared.rs", "alpha.rs"]);
    git(&repo, &["commit", "-m", "initial"]);

    // Modify shared.rs (appears in both HEAD diff-tree and git status)
    fs::write(repo.join("shared.rs"), "v2\n").unwrap();
    // Add untracked file including a synthetic token to verify redaction
    let fake_sk = ["sk-", "ant-", "api03-", "ABCDEF1234567890abcdef1234567890"].concat();
    fs::write(repo.join(format!("note-{fake_sk}.txt")), "u\n").unwrap();
    fs::write(repo.join("zeta.rs"), "z\n").unwrap();

    let active: ActiveFiles = collect_active_files(&repo, MAX_ACTIVE_FILES);
    assert!(active.available);
    assert_eq!(active.omitted, 0);
    // Deduped: shared.rs appears exactly once
    assert_eq!(
        active.files.iter().filter(|f| f.as_str() == "shared.rs").count(),
        1,
        "shared.rs must be deduped: {:?}",
        active.files
    );
    assert!(active.files.contains(&"alpha.rs".to_string()));
    assert!(active.files.contains(&"zeta.rs".to_string()));
    // Secret token in filename must be redacted
    assert!(
        active.files.iter().all(|f| !f.contains(&fake_sk)),
        "token leaked in active files: {:?}",
        active.files
    );
    // Sorted order
    let mut sorted = active.files.clone();
    sorted.sort();
    assert_eq!(active.files, sorted, "active files must be sorted");

    let out_path = root.join("handoff-snapshot.md");
    let report_small = build_rotate_snapshot(&base_opts(
        &root,
        &repo,
        &root.join("missing-dead-ends.md"),
        &out_path,
    ));
    assert!(report_small.snapshot.contains("## Active Files"));
    assert!(report_small.snapshot.contains("shared.rs"));
    assert!(report_small.snapshot.contains("alpha.rs"));
    assert!(report_small.snapshot.contains("zeta.rs"));
    assert!(!report_small.snapshot.contains(&fake_sk));

    // Bound check: add more untracked files than cap
    for i in 0..20 {
        fs::write(repo.join(format!("extra_{i:02}.txt")), "x\n").unwrap();
    }
    let bounded = collect_active_files(&repo, 5);
    assert!(bounded.available);
    assert_eq!(bounded.files.len(), 5);
    assert!(bounded.omitted >= 15, "expected omitted>=15, got {}", bounded.omitted);

    let report = build_rotate_snapshot(&base_opts(
        &root,
        &repo,
        &root.join("missing-dead-ends.md"),
        &out_path,
    ));
    assert!(report.snapshot.contains("## Active Files"));
    assert!(report.snapshot.contains("alpha.rs"));
    assert!(report.snapshot.contains("more active files"));
    assert!(!report.snapshot.contains(&fake_sk));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn active_files_non_git_dir_and_unborn_repo_fallback() {
    let root = temp_dir("active-fallback");
    let non_git = root.join("plain-dir");
    fs::create_dir_all(&non_git).unwrap();

    let missing = collect_active_files(&non_git, MAX_ACTIVE_FILES);
    assert!(!missing.available);
    assert!(missing.files.is_empty());

    let out_path = root.join("snap1.md");
    let rep1 = build_rotate_snapshot(&base_opts(
        &root,
        &non_git,
        &root.join("missing-dead-ends.md"),
        &out_path,
    ));
    assert!(rep1.snapshot.contains("## Active Files"));
    assert!(rep1.snapshot.contains("[unavailable]"));
    assert!(rep1.snapshot_bytes <= MAX_SNAPSHOT_BYTES);

    // Unborn git repo (no HEAD commit yet) with one untracked file
    let unborn = root.join("unborn-repo");
    init_git_repo(&unborn);
    fs::write(unborn.join("draft.md"), "hello\n").unwrap();
    let unborn_active = collect_active_files(&unborn, MAX_ACTIVE_FILES);
    assert!(unborn_active.available);
    assert_eq!(unborn_active.files, vec!["draft.md".to_string()]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dead_ends_absent_present_overlong_symlink_and_secret_redacted() {
    let root = temp_dir("dead-ends");
    let out_path = root.join("handoff-snapshot.md");

    // 1. Absent file -> omitted cleanly
    let absent = root.join("does-not-exist.md");
    assert!(read_dead_ends(&absent, MAX_DEAD_ENDS).is_empty());
    let rep_absent = build_rotate_snapshot(&base_opts(&root, &root.join("no-repo"), &absent, &out_path));
    assert!(
        !rep_absent.snapshot.contains("## Dead Ends"),
        "Dead Ends section must be omitted when absent"
    );

    // 2. Empty / comment-only file -> omitted cleanly
    let comments_only = root.join("comments.md");
    fs::write(&comments_only, "# Dead Ends\n\n  \n<!-- note -->\n").unwrap();
    assert!(read_dead_ends(&comments_only, MAX_DEAD_ENDS).is_empty());

    // 3. Symlink -> ignored safely
    #[cfg(unix)]
    {
        let target = root.join("real-secret.md");
        fs::write(&target, "- should not be followed\n").unwrap();
        let link = root.join("dead-ends-link.md");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_dead_ends(&link, MAX_DEAD_ENDS).is_empty());
    }

    // 4. Overlong > 64 KiB file with duplicates, > limit lines, CJK text, and secrets
    let fake_sk = ["sk-", "ant-", "api03-", "ZYXWVU9876543210zyxwvu9876543210"].concat();
    let fake_aq = ["AQ.", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].concat();
    let dead_file = root.join("dead-ends.md");
    let mut body = String::from("# Tried and failed\n");
    for i in 0..900 {
        body.push_str(&format!("- old attempt {i}: {}\n", "filler ".repeat(12)));
    }
    body.push_str("- duplicate entry\n");
    body.push_str("- duplicate entry\n");
    body.push_str(&format!("- latest token leak {fake_sk} {fake_aq}\n"));
    body.push_str(&format!("- 失敗紀錄：{}\n", "中文測試".repeat(60)));
    fs::write(&dead_file, body).unwrap();

    let entries = read_dead_ends(&dead_file, 3);
    assert_eq!(entries.len(), 3, "must cap to requested limit: {entries:?}");
    assert!(entries.iter().all(|e| !e.contains(&fake_sk)));
    assert!(entries.iter().all(|e| !e.contains(&fake_aq)));
    assert!(entries.iter().any(|e| e.contains("duplicate entry")));
    assert!(entries.iter().any(|e| e.contains("失敗紀錄：")));

    let rep = build_rotate_snapshot(&base_opts(&root, &root.join("no-repo"), &dead_file, &out_path));
    assert!(rep.snapshot.contains("## Dead Ends"));
    assert!(!rep.snapshot.contains(&fake_sk));
    assert!(!rep.snapshot.contains(&fake_aq));
    assert!(!rep.snapshot.contains("old attempt 0"));
    assert!(rep.snapshot_bytes <= MAX_SNAPSHOT_BYTES);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn snapshot_cjk_extreme_overflow_respects_4096_bytes_utf8_and_priority() {
    let root = temp_dir("cjk-overflow");
    let repo = root.join("repo");
    init_git_repo(&repo);
    for i in 0..16 {
        fs::write(repo.join(format!("檔案_{i:02}_{}.rs", "模組".repeat(12))), "fn main(){}\n").unwrap();
    }

    let tasks = root.join("tasks.jsonl");
    let mut tbody = String::new();
    for i in 0..15 {
        tbody.push_str(&format!(
            "{{\"op\":\"add\",\"id\":\"task-{i:02}\",\"status\":\"open\",\"repo\":\"pure\",\"title\":\"任務{i} {}\"}}\n",
            "長標題內容".repeat(30)
        ));
    }
    fs::write(&tasks, tbody).unwrap();

    let dead = root.join("dead-ends.md");
    let mut dbody = String::new();
    for i in 0..12 {
        dbody.push_str(&format!("- 死胡同{i} {}\n", "嘗試失敗原因".repeat(25)));
    }
    fs::write(&dead, dbody).unwrap();

    let inbox = root.join("inbox.jsonl");
    let mut ibody = String::new();
    for i in 0..6 {
        ibody.push_str(&format!(
            "{{\"ts\":\"2026-12-29T00:0{i}:00Z\",\"author\":\"負責人\",\"content\":\"訊息{i} {}\"}}\n",
            "詳細訊息".repeat(80)
        ));
    }
    fs::write(&inbox, ibody).unwrap();

    let docs = root.join("docs");
    fs::create_dir_all(&docs).unwrap();
    for i in 0..20 {
        fs::write(docs.join(format!("doc_{i:02}_{}.md", "說明".repeat(10))), "# doc\n").unwrap();
    }

    let out_path = root.join("handoff-snapshot.md");
    let mut opts = base_opts(&root, &repo, &dead, &out_path);
    opts.tasks_path = tasks;
    opts.inbox_path = inbox;
    opts.docs_dir = docs;

    let report = build_rotate_snapshot(&opts);
    assert!(
        report.snapshot_bytes <= MAX_SNAPSHOT_BYTES,
        "CJK snapshot exceeded 4096 B: {}",
        report.snapshot_bytes
    );
    assert_eq!(report.snapshot.len(), report.snapshot_bytes);
    assert!(std::str::from_utf8(report.snapshot.as_bytes()).is_ok());
    // Higher-priority sections must stay ahead of lower-priority tail
    let header_pos = report.snapshot.find("# Chief Handoff Snapshot").expect("header missing");
    let tasks_pos = report.snapshot.find("## Open Tasks").expect("tasks missing");
    let active_pos = report.snapshot.find("## Active Files").expect("active files missing");
    assert!(header_pos < tasks_pos && tasks_pos < active_pos);
    if let Some(dead_pos) = report.snapshot.find("## Dead Ends") {
        assert!(active_pos < dead_pos);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn write_snapshot_only_rejects_symlink_output_path() {
    let root = temp_dir("symlink-out");
    #[cfg(unix)]
    {
        let decoy = root.join("decoy.txt");
        fs::write(&decoy, "do-not-touch\n").unwrap();
        let link = root.join("handoff-snapshot.md");
        std::os::unix::fs::symlink(&decoy, &link).unwrap();

        let opts = base_opts(
            &root,
            &root.join("no-repo"),
            &root.join("missing-dead-ends.md"),
            &link,
        );
        let err = write_snapshot_only(&opts).expect_err("must reject symlink output path");
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "do-not-touch\n");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn evaluate_rotation_gate_thresholds_and_disabled() {
    // Below both thresholds
    let g_ok = evaluate_rotation_gate(10 * 1024 * 1024, 400, 50 * 1024 * 1024, 1000);
    assert!(!g_ok.rotation_needed);
    assert_eq!(g_ok.reason, "below_thresholds");

    // DB exceeded (73.4 MiB >= 50 MiB)
    let db_73_4 = (73.4_f64 * 1_048_576.0).round() as u64;
    let g_db = evaluate_rotation_gate(db_73_4, 400, 50 * 1024 * 1024, 1000);
    assert!(g_db.rotation_needed);
    assert_eq!(g_db.reason, "db_bytes=73.4MiB>=50MiB");

    // Steps exceeded (4133 >= 1000)
    let g_step = evaluate_rotation_gate(10 * 1024 * 1024, 4133, 50 * 1024 * 1024, 1000);
    assert!(g_step.rotation_needed);
    assert_eq!(g_step.reason, "step=4133>=1000");

    // Both exceeded at exact boundary
    let g_both = evaluate_rotation_gate(50 * 1024 * 1024, 1000, 50 * 1024 * 1024, 1000);
    assert!(g_both.rotation_needed);
    assert!(g_both.reason.contains("db_bytes=50MiB>=50MiB"));
    assert!(g_both.reason.contains("step=1000>=1000"));

    // Disabled thresholds (0)
    let g_dis_both = evaluate_rotation_gate(db_73_4, 4133, 0, 0);
    assert!(!g_dis_both.rotation_needed);
    assert_eq!(g_dis_both.reason, "thresholds_disabled");

    let g_dis_db = evaluate_rotation_gate(db_73_4, 400, 0, 1000);
    assert!(!g_dis_db.rotation_needed);
    assert_eq!(g_dis_db.reason, "below_thresholds");

    let g_dis_step = evaluate_rotation_gate(10 * 1024 * 1024, 4133, 50 * 1024 * 1024, 0);
    assert!(!g_dis_step.rotation_needed);
    assert_eq!(g_dis_step.reason, "below_thresholds");
}

#[test]
fn rotate_output_and_compact_status_expose_rotation_telemetry() {
    let root = temp_dir("telemetry");
    let conv_id = "conv-telemetry-1";
    let conv_file = root.join(".local/state/assistant/chief-conversation-id");
    fs::create_dir_all(conv_file.parent().unwrap()).unwrap();
    fs::write(&conv_file, format!("{conv_id}\n")).unwrap();

    let agy_dir = root.join(".gemini/antigravity-cli");
    let logs = agy_dir.join("brain").join(conv_id).join(".system_generated/logs");
    fs::create_dir_all(&logs).unwrap();
    fs::create_dir_all(agy_dir.join("conversations")).unwrap();
    fs::write(agy_dir.join("conversations").join(format!("{conv_id}.db")), vec![0u8; 2 * 1024 * 1024]).unwrap();
    fs::write(
        logs.join("transcript.jsonl"),
        "{\"type\":\"STEP\",\"step_index\":1500}\n",
    )
    .unwrap();

    let out_path = root.join("handoff-snapshot.md");
    let mut opts = base_opts(&root, &root.join("no-repo"), &root.join("missing-dead-ends.md"), &out_path);
    opts.conv_id_file = conv_file;
    opts.max_rotation_steps = 1000;

    let report = build_rotate_snapshot(&opts);
    assert_eq!(report.step_count, 1500);
    assert!(report.rotation_gate.rotation_needed);
    assert_eq!(report.rotation_gate.reason, "step=1500>=1000");
    assert!(report.snapshot.contains("rotation_needed: true (step=1500>=1000)"));

    let rendered = format_rotate_output(&report, false);
    assert!(rendered.contains("rotation_needed: true (step=1500>=1000)"));
    assert!(rendered.contains("step_count: 1500"));

    // Verify CompactStatus JSON serializes rotation telemetry cleanly
    let status = CompactStatus {
        timestamp_utc: "2026-12-29T00:00:00Z".to_string(),
        ok: true,
        action: "dry_run".to_string(),
        reason: "dry_run_ready".to_string(),
        socket: "test-sock".to_string(),
        session: "test-sess".to_string(),
        pane_id: Some("%1".to_string()),
        idle_mins_threshold: 15.0,
        compact_flag_active: false,
        last_discord_age_mins: None,
        busy_children: Vec::new(),
        backup_ok: None,
        backup_rc: None,
        disk_compact_ok: None,
        disk_compact_rc: None,
        disk_compact_note: None,
        snapshot_refreshed: None,
        snapshot_note: None,
        rotation_needed: Some(true),
        rotation_reason: Some("step=1500>=1000".to_string()),
        rotation_db_bytes: Some(2 * 1024 * 1024),
        rotation_step_count: Some(1500),
        compact_sent: false,
        last_compact_ts: None,
        error: None,
    };
    let json = status.to_json();
    assert!(json.contains("\"rotation_needed\":true"), "json={json}");
    assert!(json.contains("\"rotation_reason\":\"step=1500>=1000\""), "json={json}");
    assert!(json.contains("\"rotation_db_bytes\":2097152"), "json={json}");
    assert!(json.contains("\"rotation_step_count\":1500"), "json={json}");

    // Verify dry-run populates rotation telemetry without sending /compact
    let fake_tmux = root.join("fake-tmux");
    let pane_text = root.join("pane.txt");
    fs::write(&pane_text, "Ready\n? for shortcuts\n").unwrap();
    pure_compact::write_exec_script(
        &fake_tmux,
        &format!(
            "#!/bin/sh\ncase \"$*\" in\n  *has-session*) exit 0;;\n  *list-panes*) echo '%1|999999|0'; exit 0;;\n  *capture-pane*) cat '{}'; exit 0;;\nesac\nexit 0\n",
            pane_text.display()
        ),
    );

    let copts = CompactOptions {
        socket: "test-sock".to_string(),
        session: "test-sess".to_string(),
        idle_mins: 15.0,
        dry_run: true,
        inbox_path: root.join("missing-inbox.jsonl"),
        flag_path: root.join("missing-flag"),
        status_path: root.join("state/status.json"),
        snapshot_path: out_path,
        backup_bin: root.join("missing-backup").to_string_lossy().into_owned(),
        agy_bin: None,
        tmux_bin: fake_tmux.to_string_lossy().into_owned(),
        ready_pattern: DEFAULT_READY_REGEX.to_string(),
        skip_systemd_check: true,
        proc_root: root.join("no-proc"),
        now_s: 1_798_000_000.0,
    };
    let (rc, st) = execute_auto_compact(&copts);
    assert_eq!(rc, 0);
    assert_eq!(st.reason, "dry_run_ready");
    assert!(st.rotation_needed.is_some(), "dry-run must report rotation_needed");
    assert!(st.rotation_reason.is_some(), "dry-run must report rotation_reason");
    assert!(!st.compact_sent);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dead_ends_and_active_files_replace_control_chars_with_space_before_redaction() {
    let root = temp_dir("ctrl-redact");
    let fake_sk = ["sk-", "ant-", "api03-", "CTRL1234567890abcdef1234567890"].concat();
    let fake_aq = ["AQ.", "CtrlAbCdEfGhIjKlMnOpQrStUvWxYz012345"].concat();
    let fake_jwt = [
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiJjdHJsIn0",
        "c2lnbmF0dXJlMTIzNDU2Nzg5MA",
    ]
    .join(".");
    let fake_bot = [
        "MTIzNDU2Nzg5MDEyMzQ1Njc4",
        "GhIjKl",
        "MnOpQrStUvWxYz0123456789abcdef",
    ]
    .join(".");

    let dead = root.join("dead-ends.md");
    let content = format!(
        "- foo\tbar\n\
         - key\t{fake_sk}\n\
         - Bearer\t{fake_jwt}\n\
         - Bot\t{fake_bot}\n\
         - tok\t{fake_aq}\n"
    );
    fs::write(&dead, content).unwrap();

    let entries = read_dead_ends(&dead, MAX_DEAD_ENDS);
    assert!(
        entries.iter().any(|e| e == "foo bar"),
        "control char must become space, got: {entries:?}"
    );
    for (label, secret) in [
        ("sk-", fake_sk.as_str()),
        ("AQ.", fake_aq.as_str()),
        ("Bearer", "eyJhbGciOiJIUzI1NiJ9"),
        ("Bot", "MTIzNDU2Nzg5MDEyMzQ1Njc4"),
    ] {
        assert!(
            entries.iter().all(|e| !e.contains(secret)),
            "{label} leaked through control-char stripping: {entries:?}"
        );
    }
    assert!(entries.iter().any(|e| e.contains("[REDACTED_API_KEY]")));
    assert!(entries.iter().any(|e| e.contains("Bearer [REDACTED]")));
    assert!(entries.iter().any(|e| e.contains("Bot [REDACTED]")));
    assert!(entries.iter().any(|e| e.contains("[REDACTED_TOKEN]")));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn active_files_porcelain_z_handles_rename_with_arrow_spaces_and_quotes() {
    let root = temp_dir("porcelain-z");
    let repo = root.join("repo");
    init_git_repo(&repo);

    let orig = "old name \"a\".txt";
    let dest = "new -> name \"b\".txt";
    fs::write(repo.join(orig), "content\n").unwrap();
    git(&repo, &["add", orig]);
    git(&repo, &["commit", "-m", "add orig"]);
    git(&repo, &["mv", orig, dest]);

    let active = collect_active_files(&repo, MAX_ACTIVE_FILES);
    assert!(active.available);
    assert!(
        active.files.contains(&dest.to_string()),
        "expected renamed dest {:?} in {:?}",
        dest,
        active.files
    );
    assert!(
        active.files.contains(&orig.to_string()),
        "expected HEAD orig {:?} in {:?}",
        orig,
        active.files
    );
    assert_eq!(
        active.files.len(),
        2,
        "must not leak stray source/quote tokens: {:?}",
        active.files
    );

    // Commit the rename and verify diff-tree -z returns exact unquoted paths (both old and new touched by rename)
    git(&repo, &["commit", "-m", "rename with arrow"]);
    let after = collect_active_files(&repo, MAX_ACTIVE_FILES);
    assert!(after.available);
    assert_eq!(after.files, vec![dest.to_string(), orig.to_string()]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn execute_rotate_apply_rejects_symlink_output_path_before_backup() {
    let root = temp_dir("apply-symlink-out");
    #[cfg(unix)]
    {
        let decoy = root.join("decoy.txt");
        fs::write(&decoy, "untouched\n").unwrap();
        let link = root.join("handoff-snapshot.md");
        std::os::unix::fs::symlink(&decoy, &link).unwrap();

        let marker = root.join("backup-ran");
        let backup = root.join("backup.sh");
        pure_compact::write_exec_script(
            &backup,
            &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        );

        let mut opts = base_opts(
            &root,
            &root.join("no-repo"),
            &root.join("missing-dead-ends.md"),
            &link,
        );
        opts.backup_bin = backup;
        opts.apply = true;

        let err = pure_compact::rotate::execute_rotate(&opts)
            .expect_err("execute_rotate --apply must reject symlink output path");
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert!(!marker.exists(), "backup must not run when output path is a symlink");
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched\n");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn snapshot_tracks_review_status_separately_and_orders_before_open() {
    let root = temp_dir("review-status");
    let tasks = root.join("tasks.jsonl");
    let body = [
        r#"{"op":"add","id":"t-back","status":"backlog","repo":"pure","title":"Queued"}"#,
        r#"{"op":"add","id":"t-open","status":"open","repo":"pure","title":"Active"}"#,
        r#"{"op":"add","id":"t-rev","status":"backlog","repo":"pure","title":"Pending review"}"#,
        r#"{"op":"set","id":"t-rev","status":"open"}"#,
        r#"{"op":"set","id":"t-rev","status":"review"}"#,
        r#"{"op":"add","id":"t-blk","status":"blocked_owner","repo":"app","title":"Need owner"}"#,
        r#"{"op":"add","id":"t-done","status":"open","repo":"pure","title":"Finished"}"#,
        r#"{"op":"set","id":"t-done","status":"done","evidence":"ok"}"#,
    ]
    .join("\n")
        + "\n";
    fs::write(&tasks, body).unwrap();

    let out_path = root.join("handoff-snapshot.md");
    let mut opts = base_opts(
        &root,
        &root.join("no-repo"),
        &root.join("missing-dead-ends.md"),
        &out_path,
    );
    opts.tasks_path = tasks;

    let rep = build_rotate_snapshot(&opts);
    assert!(
        rep.snapshot.contains("## Open Tasks (open=2 review=1 blocked_owner=1)"),
        "unexpected header in snapshot:\n{}",
        rep.snapshot
    );
    assert!(rep.snapshot.contains("[review] t-rev (pure): Pending review"));
    assert!(!rep.snapshot.contains("t-done"));

    let i_blk = rep.snapshot.find("[blocked_owner] t-blk").unwrap();
    let i_rev = rep.snapshot.find("[review] t-rev").unwrap();
    let i_open = rep.snapshot.find("[open] t-open").unwrap();
    let i_back = rep.snapshot.find("[backlog] t-back").unwrap();
    assert!(i_blk < i_rev && i_rev < i_open && i_open < i_back);

    let _ = fs::remove_dir_all(&root);
}
