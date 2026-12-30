use pure_discord::config::Config;
use pure_discord::daemon::{HealthTelemetry, MessageAction, process_message_create};
use pure_discord::discord::{KeepAliveTransport, SecretToken};
use pure_discord::json;
use pure_discord::quick_cmd::{
    LedgerRead, QuickCmd, load_tasks_ledger, parse_quick_cmd, record_quick_cmd_echo,
    render_quick_cmd, render_status, render_tasks, send_reply_with, spawn_reply,
    take_quick_cmd_echo,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-qcmd-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_cfg(dir: &std::path::Path) -> Config {
    let mut cfg = Config::with_channel_id(dir, "555666777".to_string());
    cfg.owner_user_id = "111222333".to_string();
    cfg.allowed_user_ids.insert("111222333".to_string());
    cfg
}

#[test]
fn parse_quick_cmd_matches_exact_commands_only() {
    for (input, expected) in [
        ("task", QuickCmd::Task),
        ("!task", QuickCmd::Task),
        ("TASK", QuickCmd::Task),
        ("!Task", QuickCmd::Task),
        ("  task \n", QuickCmd::Task),
        ("\t!TASK  ", QuickCmd::Task),
        ("status", QuickCmd::Status),
        ("!status", QuickCmd::Status),
        ("STATUS", QuickCmd::Status),
        (" !Status ", QuickCmd::Status),
    ] {
        assert_eq!(parse_quick_cmd(input), Some(expected), "input={input:?}");
    }

    for neg in [
        "",
        "   ",
        "task list",
        "my task",
        "task?",
        "!tasks",
        "what is status",
        "status!",
        "status check",
        "!status now",
        "!!task",
        "task\nstatus",
    ] {
        assert_eq!(parse_quick_cmd(neg), None, "neg={neg:?}");
    }
}

#[test]
fn render_tasks_replays_groups_order_redacts_and_passes_lint() {
    let dir = temp_dir("replay");
    let ledger = dir.join("tasks.jsonl");
    let fake_key = ["sk", "-fake0123456789abcdef0123"].concat();
    let lines = [
        r#"{"op":"add","id":"t-done","title":"Should vanish","status":"open","repo":"pure","ts":"2026-12-29T01:00:00Z"}"#.to_string(),
        r#"{"op":"set","id":"t-done","status":"done","evidence":"abc1234","ts":"2026-12-29T02:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-drop","title":"Dropped task","status":"backlog","repo":"pure","ts":"2026-12-29T01:05:00Z"}"#.to_string(),
        r#"{"op":"set","id":"t-drop","status":"dropped","evidence":"no longer needed","ts":"2026-12-29T02:05:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-block-2","title":"Second blocked","status":"blocked_owner","repo":"hermes","ts":"2026-12-29T04:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-block-1","title":"First blocked","status":"blocked_owner","repo":"","ts":"2026-12-29T03:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-back-2","title":"Second backlog","status":"backlog","repo":"pure","ts":"2026-12-29T05:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-back-1","title":"First backlog","status":"backlog","repo":"pure","ts":"2026-12-29T04:30:00Z"}"#.to_string(),
        format!(
            r#"{{"op":"add","id":"t-open","title":"Fix leak {fake_key}","status":"backlog","repo":"pure","ts":"2026-12-29T06:00:00Z"}}"#
        ),
        r#"{"op":"set","id":"t-open","status":"open","ts":"2026-12-29T06:10:00Z"}"#.to_string(),
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let out = render_tasks(&ledger);
    assert!(out.contains("正在做（1 件）"), "out={out}");
    assert!(out.contains("排隊中（2 件）"), "out={out}");
    assert!(out.contains("等你決定（2 件）"), "out={out}");
    assert!(!out.contains("Should vanish"), "out={out}");
    assert!(!out.contains("Dropped task"), "out={out}");
    assert!(!out.contains(&fake_key), "secret leaked in out={out}");
    assert!(out.contains("[REDACTED"), "missing redaction marker in out={out}");
    assert!(!out.contains("（）"), "empty repo parens in out={out}");
    assert!(out.contains("• First blocked\n"), "out={out}");
    assert!(out.contains("• Second blocked（hermes）"), "out={out}");

    // Group order and creation order within each group.
    let i_open = out.find("正在做（1 件）").unwrap();
    let i_back = out.find("排隊中（2 件）").unwrap();
    let i_b1 = out.find("First backlog").unwrap();
    let i_b2 = out.find("Second backlog").unwrap();
    let i_blk = out.find("等你決定（2 件）").unwrap();
    let i_k1 = out.find("First blocked").unwrap();
    let i_k2 = out.find("Second blocked").unwrap();
    assert!(i_open < i_back && i_b1 < i_b2 && i_back < i_blk && i_k1 < i_k2);

    // Must avoid robotic pipe tables and truncated task IDs.
    assert!(!out.contains('|'), "unexpected pipe table in out={out}");
    assert!(!out.contains("t-open"), "task id leaked in out={out}");

    let lint_issues = pure_reply_lint::lint_text(&out, "quick_cmd_task");
    assert!(lint_issues.is_empty(), "lint issues: {lint_issues:?}\nout={out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_tasks_handles_zero_open_missing_corrupt_and_dangling_symlink() {
    let dir = temp_dir("edges");

    let missing = dir.join("missing.jsonl");
    assert_eq!(render_tasks(&missing), "帳本尚未建立（無任務）。");

    let zero_open = dir.join("zero-open.jsonl");
    fs::write(
        &zero_open,
        r#"{"op":"add","id":"b1","title":"Queued item","status":"backlog","repo":"pure","ts":"2026-12-29T01:00:00Z"}"#,
    )
    .unwrap();
    let out_zero = render_tasks(&zero_open);
    assert!(out_zero.starts_with("目前無執行中任務。"), "out={out_zero}");
    assert!(out_zero.contains("排隊中（1 件）"), "out={out_zero}");
    assert!(!out_zero.contains("等你決定"), "out={out_zero}");

    let corrupt = dir.join("corrupt.jsonl");
    fs::write(
        &corrupt,
        "{\"op\":\"add\",\"id\":\"a\",\"title\":\"ok\",\"status\":\"open\"}\n{bad-json\n",
    )
    .unwrap();
    let out_err = render_tasks(&corrupt);
    assert!(out_err.contains("讀取 tasks.jsonl 失敗"), "out={out_err}");
    assert!(out_err.contains("第 2 行"), "out={out_err}");

    let non_obj = dir.join("non-obj.jsonl");
    fs::write(&non_obj, "[1,2,3]\n").unwrap();
    assert!(matches!(load_tasks_ledger(&non_obj), LedgerRead::Error(_)));

    #[cfg(unix)]
    {
        let dangling = dir.join("dangling.jsonl");
        std::os::unix::fs::symlink(dir.join("nowhere.jsonl"), &dangling).unwrap();
        let out_sym = render_tasks(&dangling);
        assert!(out_sym.contains("讀取 tasks.jsonl 失敗"), "out={out_sym}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_tasks_truncates_safely_within_1800_chars() {
    let dir = temp_dir("trunc");
    let ledger = dir.join("tasks.jsonl");
    let mut raw = String::new();
    for i in 0..80 {
        let status = if i == 0 { "open" } else { "backlog" };
        raw.push_str(&format!(
            r#"{{"op":"add","id":"t-{i:03}","title":"任務項目編號 {i:03} 這是一段測試標題用來確認長度截斷行為正常","status":"{status}","repo":"pure","ts":"2026-12-29T01:{min:02}:{sec:02}Z"}}"#,
            min = i / 60,
            sec = i % 60
        ));
        raw.push('\n');
    }
    fs::write(&ledger, raw).unwrap();

    let out = render_tasks(&ledger);
    assert!(
        out.chars().count() <= 1800,
        "len={} > 1800",
        out.chars().count()
    );
    assert!(out.contains("…其餘 "), "missing truncation suffix: {out}");
    assert!(out.ends_with(" 件"), "bad truncation suffix: {out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_status_reports_healthy_degraded_and_ledger_errors() {
    let dir = temp_dir("status");
    let ledger = dir.join("tasks.jsonl");
    fs::write(
        &ledger,
        [
            r#"{"op":"add","id":"o1","title":"Open","status":"open","repo":"pure","ts":"2026-12-29T01:00:00Z"}"#,
            r#"{"op":"add","id":"b1","title":"Back","status":"backlog","repo":"pure","ts":"2026-12-29T01:01:00Z"}"#,
            r#"{"op":"add","id":"k1","title":"Blk","status":"blocked_owner","repo":"hermes","ts":"2026-12-29T01:02:00Z"}"#,
        ]
        .join("\n"),
    )
    .unwrap();

    let mut health = HealthTelemetry::new(1000.0);
    health.state = "READY".to_string();
    health.heartbeat_ms = Some(42);
    health.reconnects = 1;
    health.missed_acks = 0;
    health.listener_alive = true;
    health.deaf = false;
    health.reply_lag_samples = vec![1.2, 2.4, 3.8];

    let ok_out = render_status(&health, &ledger);
    assert!(ok_out.contains("READY"), "out={ok_out}");
    assert!(ok_out.contains("監聽正常"), "out={ok_out}");
    assert!(ok_out.contains("42ms"), "out={ok_out}");
    assert!(ok_out.contains("p50"), "out={ok_out}");
    assert!(ok_out.contains("p95"), "out={ok_out}");
    assert!(ok_out.contains("進行中 1"), "out={ok_out}");
    assert!(ok_out.contains("排隊 1"), "out={ok_out}");
    assert!(ok_out.contains("等你決定 1"), "out={ok_out}");
    assert!(ok_out.lines().count() <= 6, "too many lines: {ok_out}");
    let lint_issues = pure_reply_lint::lint_text(&ok_out, "quick_cmd_status");
    assert!(lint_issues.is_empty(), "lint issues: {lint_issues:?}\nout={ok_out}");

    // Degraded + zero lag + corrupt ledger.
    let corrupt = dir.join("corrupt.jsonl");
    fs::write(&corrupt, "{oops\n").unwrap();
    let mut bad_health = HealthTelemetry::new(1000.0);
    bad_health.state = "READY".to_string();
    bad_health.listener_alive = false;
    bad_health.deaf = true;
    bad_health.missed_acks = 2;

    let bad_out = render_status(&bad_health, &corrupt);
    assert!(bad_out.contains("監聽異常"), "out={bad_out}");
    assert!(bad_out.contains("失聰"), "out={bad_out}");
    assert!(bad_out.contains("尚無樣本"), "out={bad_out}");
    assert!(bad_out.contains("讀取失敗"), "out={bad_out}");
    assert!(bad_out.contains("漏 ACK：2"), "out={bad_out}");

    // Missing ledger via render_quick_cmd dispatcher.
    let miss_out = render_quick_cmd(QuickCmd::Status, &health, &dir.join("absent.jsonl"));
    assert!(miss_out.contains("帳本尚未建立"), "out={miss_out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn process_message_create_intercepts_quick_cmd_without_appending_inbox() {
    let dir = temp_dir("dispatch");
    let cfg = make_cfg(&dir);

    let msg_task = json::parse(
        r#"{"id":"10001","channel_id":"555666777","author":{"id":"111222333","username":"syuan","bot":false},"content":"!task"}"#,
    )
    .unwrap();
    match process_message_create(&cfg, &msg_task, "bot-99").unwrap() {
        MessageAction::QuickCmd(QuickCmd::Task, rec) => assert_eq!(rec.id, "10001"),
        other => panic!("expected QuickCmd::Task, got {other:?}"),
    }
    assert!(!cfg.inbox_file.exists(), "quick_cmd must NOT write inbox.jsonl");

    // Wrong channel, bot, webhook, unauthorized user must still be ignored.
    let wrong_ch = json::parse(
        r#"{"id":"10002","channel_id":"999","author":{"id":"111222333","bot":false},"content":"task"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &wrong_ch, "bot-99").unwrap(),
        MessageAction::IgnoredChannel
    );
    let from_bot = json::parse(
        r#"{"id":"10003","channel_id":"555666777","author":{"id":"bot-99","bot":true},"content":"status"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &from_bot, "bot-99").unwrap(),
        MessageAction::IgnoredBot
    );
    let unallowed = json::parse(
        r#"{"id":"10004","channel_id":"555666777","author":{"id":"888888","bot":false},"content":"status"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &unallowed, "bot-99").unwrap(),
        MessageAction::IgnoredUnallowedUser
    );
    let from_wh = json::parse(
        r#"{"id":"10005","channel_id":"555666777","webhook_id":"wh-1","author":{"id":"111222333"},"content":"task"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &from_wh, "bot-99").unwrap(),
        MessageAction::IgnoredWebhook
    );
    assert!(!cfg.inbox_file.exists());

    // Attachment with caption "task" must still enqueue normally.
    let with_att = json::parse(
        r#"{"id":"10006","channel_id":"555666777","author":{"id":"111222333","bot":false},"content":"task","attachments":[{"filename":"shot.png","content_type":"image/png"}]}"#,
    )
    .unwrap();
    assert!(matches!(
        process_message_create(&cfg, &with_att, "bot-99").unwrap(),
        MessageAction::Enqueued(_)
    ));

    // Normal sentence containing "task" must still enqueue normally.
    let sentence = json::parse(
        r#"{"id":"10007","channel_id":"555666777","author":{"id":"111222333","bot":false},"content":"task list please"}"#,
    )
    .unwrap();
    assert!(matches!(
        process_message_create(&cfg, &sentence, "bot-99").unwrap(),
        MessageAction::Enqueued(_)
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_tasks_sanitizes_control_chars_before_redaction_and_caps_repo() {
    let dir = temp_dir("ctrl-redact");
    let ledger = dir.join("tasks.jsonl");
    let fake_tok = "tok0123456789abcdef012345";
    let fake_sk = ["sk", "-tab0123456789abcdef0123"].concat();
    let long_repo = "r".repeat(90);
    let content = [
        format!(
            r#"{{"op":"add","id":"c1","title":"Check Bearer\u000b{fake_tok}","status":"open","repo":"{long_repo}","ts":"2026-12-29T01:00:00Z"}}"#
        ),
        format!(
            r#"{{"op":"add","id":"c2","title":"Check Bot\u000b{fake_tok}","status":"backlog","repo":"pure","ts":"2026-12-29T01:01:00Z"}}"#
        ),
        format!(
            r#"{{"op":"add","id":"c3","title":"key\t{fake_sk}","status":"backlog","repo":"pure","ts":"2026-12-29T01:02:00Z"}}"#
        ),
    ]
    .join("\n");
    fs::write(&ledger, content + "\n").unwrap();

    let out = render_tasks(&ledger);
    assert!(!out.contains(fake_tok), "token leaked in out={out}");
    assert!(!out.contains(&fake_sk), "sk leaked in out={out}");
    assert!(!out.contains('\x0b'), "vertical tab leaked in out={out}");
    assert!(!out.contains('\t'), "tab leaked in out={out}");
    assert!(!out.contains(&long_repo), "oversized repo not truncated: {out}");
    assert!(out.contains("[REDACTED"), "missing redaction marker: {out}");
    assert!(out.chars().count() <= 1800, "len={} > 1800", out.chars().count());
    assert!(out.contains("正在做（1 件）"), "leading header lost: {out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_tasks_ledger_rejects_oversized_file() {
    let dir = temp_dir("oversized");
    let ledger = dir.join("huge.jsonl");
    let line = format!(
        r#"{{"op":"add","id":"x","title":"{}","status":"backlog"}}"#,
        "a".repeat(200)
    );
    let mut buf = String::with_capacity(2 * 1024 * 1024 + 4096);
    while buf.len() <= 2 * 1024 * 1024 {
        buf.push_str(&line);
        buf.push('\n');
    }
    fs::write(&ledger, buf).unwrap();

    let out = render_tasks(&ledger);
    assert!(out.contains("讀取 tasks.jsonl 失敗"), "out={out}");
    assert!(out.contains("上限"), "expected size cap message, out={out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn quick_cmd_echo_tracker_consumes_once_and_bounds_to_32() {
    assert!(!take_quick_cmd_echo(""));
    assert!(!take_quick_cmd_echo("   "));
    assert!(!take_quick_cmd_echo("unrelated-bot-msg"));

    record_quick_cmd_echo("echo-single-1");
    assert!(take_quick_cmd_echo("echo-single-1"));
    assert!(!take_quick_cmd_echo("echo-single-1"));

    for i in 0..35 {
        record_quick_cmd_echo(&format!("echo-cap-{i}"));
    }
    for i in 0..3 {
        assert!(
            !take_quick_cmd_echo(&format!("echo-cap-{i}")),
            "oldest echo-cap-{i} should have been evicted"
        );
    }
    for i in 3..35 {
        assert!(
            take_quick_cmd_echo(&format!("echo-cap-{i}")),
            "echo-cap-{i} should still be retained"
        );
    }
}

#[test]
fn spawn_reply_skips_when_is_test_gw() {
    let dir = temp_dir("test-gw-skip");
    let cfg = make_cfg(&dir);
    let fake_tok = SecretToken::new(
        [
            "MTIzNDU2Nzg5MDEyMzQ1Njc4",
            "GhIjKl",
            "MnOpQrStUvWxYz0123456789",
        ]
        .join("."),
    )
    .unwrap();
    let tr = Arc::new(KeepAliveTransport::new());
    let health = HealthTelemetry::new(1000.0);

    assert!(!spawn_reply(
        &cfg,
        &fake_tok,
        &tr,
        QuickCmd::Task,
        &health,
        "12345",
        true
    ));
    // Empty reply_to must also skip cleanly even when is_test_gw is false.
    assert!(!spawn_reply(
        &cfg,
        &fake_tok,
        &tr,
        QuickCmd::Task,
        &health,
        "   ",
        false
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn send_reply_with_tracks_echo_pre_send_and_rolls_back_on_error() {
    // Empty/whitespace reply_to fails without calling send_fn.
    let mut called = false;
    assert!(send_reply_with("  ", |_| {
        called = true;
        Ok(())
    })
    .is_err());
    assert!(!called);

    // Pre-send tracking: echo ID is already present while send_fn is executing.
    let mut seen_during_send = false;
    let res = send_reply_with(" pre-send-1 ", |rt| {
        assert_eq!(rt, "pre-send-1");
        seen_during_send = take_quick_cmd_echo("pre-send-1");
        // Re-record to simulate normal path where echo arrives after HTTP finishes.
        record_quick_cmd_echo(rt);
        Ok(())
    });
    assert!(res.is_ok());
    assert!(seen_during_send, "echo ID must be recorded BEFORE send_fn runs");
    assert!(take_quick_cmd_echo("pre-send-1"));
    assert!(!take_quick_cmd_echo("pre-send-1"));

    // Rollback on Err: ID is removed so future unrelated echoes are not affected.
    let err_res = send_reply_with("rollback-1", |rt| {
        assert_eq!(rt, "rollback-1");
        Err("simulated HTTP 500".to_string())
    });
    assert!(err_res.is_err());
    assert!(
        !take_quick_cmd_echo("rollback-1"),
        "failed send must roll back pre-recorded echo ID"
    );
}

#[test]
fn render_status_sanitizes_health_state() {
    let dir = temp_dir("state-sanitize");
    let fake_tok = "tok0123456789abcdef012345";
    let mut health = HealthTelemetry::new(1000.0);
    health.state = format!("READY\x0bBearer\x0b{fake_tok}");
    let out = render_status(&health, &dir.join("absent.jsonl"));
    assert!(!out.contains(fake_tok), "token leaked in state: {out}");
    assert!(!out.contains('\x0b'), "ctrl char leaked in state: {out}");
    assert!(out.contains("READY"), "out={out}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_tasks_and_status_include_review_and_non_default_priority() {
    let dir = temp_dir("review-prio");
    let ledger = dir.join("tasks.jsonl");
    let lines = [
        r#"{"op":"add","id":"r1","title":"Check PR 3","status":"backlog","repo":"pure","priority":"p2","ts":"2026-12-29T01:00:00Z"}"#,
        r#"{"op":"set","id":"r1","status":"open","ts":"2026-12-29T01:05:00Z"}"#,
        r#"{"op":"set","id":"r1","status":"review","priority":"p1","ts":"2026-12-29T01:10:00Z"}"#,
        r#"{"op":"add","id":"b-p0","title":"Hotfix now","status":"backlog","repo":"pure","priority":"p0","ts":"2026-12-29T02:00:00Z"}"#,
        r#"{"op":"add","id":"b-p2","title":"Normal item","status":"backlog","repo":"pure","priority":"p2","ts":"2026-12-29T03:00:00Z"}"#,
        r#"{"op":"add","id":"k-p3","title":"Low priority ask","status":"blocked_owner","repo":"","priority":"p3","ts":"2026-12-29T04:00:00Z"}"#,
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let out = render_tasks(&ledger);
    assert!(!out.contains("目前無執行中任務。"), "review holds WIP: {out}");
    assert!(out.contains("待審查（1 件）"), "out={out}");
    assert!(out.contains("• [p1] Check PR 3（pure）"), "out={out}");
    assert!(out.contains("• [p0] Hotfix now（pure）"), "out={out}");
    assert!(out.contains("• Normal item（pure）"), "out={out}");
    assert!(!out.contains("[p2]"), "default p2 must stay hidden: {out}");
    assert!(out.contains("• [p3] Low priority ask"), "out={out}");

    let i_rev = out.find("待審查（1 件）").unwrap();
    let i_back = out.find("排隊中（2 件）").unwrap();
    let i_blk = out.find("等你決定（1 件）").unwrap();
    assert!(i_rev < i_back && i_back < i_blk);

    let lint_issues = pure_reply_lint::lint_text(&out, "quick_cmd_task_review");
    assert!(lint_issues.is_empty(), "lint issues: {lint_issues:?}\nout={out}");

    let mut health = HealthTelemetry::new(1000.0);
    health.state = "READY".to_string();
    let st_out = render_status(&health, &ledger);
    assert!(st_out.contains("進行中 0"), "st_out={st_out}");
    assert!(st_out.contains("待審查 1"), "st_out={st_out}");
    assert!(st_out.contains("排隊 2"), "st_out={st_out}");
    assert!(st_out.contains("等你決定 1"), "st_out={st_out}");

    let _ = fs::remove_dir_all(&dir);
}
